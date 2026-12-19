import { describe, expect, test } from "bun:test";
import { ServiceProvider } from "./service-provider";
import { idpMetadataFile } from "../test/fixtures/metadata";
import { SP } from "../test/fixtures/keys";
import { stripPemHeaders } from "./metadata-lib";
import { Namespace, childElements, parseXml } from "./xml";
import { ACS_URL, SP_ENTITY_ID, signedResponse } from "../test/fixtures/responses";

describe("ServiceProvider.verifyResponse", () => {
  test("verifies against the IdP's metadata", async () => {
    const sp = new ServiceProvider({ entityId: SP_ENTITY_ID, acsUrl: ACS_URL, idpMetadata: await idpMetadataFile() });
    expect((await sp.verifyResponse(signedResponse())).outcome).toBe("accepted");
  });

  test("says it can't verify without metadata, or when it fails to load", async () => {
    const none = new ServiceProvider({ entityId: SP_ENTITY_ID, acsUrl: ACS_URL });
    expect(await none.verifyResponse(signedResponse())).toMatchObject({ outcome: "not-verified", reason: expect.stringContaining("--idp-metadata") });
    const missing = new ServiceProvider({ entityId: SP_ENTITY_ID, acsUrl: ACS_URL, idpMetadata: "/nonexistent/md.xml" });
    expect(await missing.verifyResponse(signedResponse())).toMatchObject({ outcome: "not-verified", reason: expect.stringContaining("not found") });
  });
});

describe("SP-initiated sign-on and InResponseTo", () => {
  const sp = async () => new ServiceProvider({ entityId: SP_ENTITY_ID, acsUrl: ACS_URL, idpMetadata: await idpMetadataFile() });

  test("startLogin builds an AuthnRequest for each binding and remembers its ID", async () => {
    const provider = await sp();
    const post = await provider.startLogin("POST", "/after-login");
    expect(post).toMatchObject({ binding: "POST", destination: "https://idp.test/sso", form: { RelayState: "/after-login" } });
    const xml = Buffer.from(post.form!.SAMLRequest!, "base64").toString("utf8");
    expect(xml).toContain(`ID="${post.id}"`);
    expect(xml).toContain(`AssertionConsumerServiceURL="${ACS_URL}"`);
    expect(xml).toContain(`<saml:Issuer>${SP_ENTITY_ID}</saml:Issuer>`);

    const redirect = await provider.startLogin("GET");
    expect(new URL(redirect.url!).searchParams.get("SAMLRequest")).toBeTruthy();
    expect(provider.requests.list().map((p) => p.id).sort()).toEqual([post.id, redirect.id].sort());
  });

  test("a Response answering a sent request is verified against its ID, once", async () => {
    const provider = await sp();
    const { id } = await provider.startLogin("POST");
    const response = signedResponse({ inResponseTo: id });
    const first = await provider.receiveResponse(response);
    expect(first.outcome).toBe("accepted");
    // The same Response again is a replay: its ID was answered.
    const replay = await provider.receiveResponse(response);
    expect(replay.outcome).toBe("rejected");
    expect(replay).toMatchObject({ checks: [{ id: "response-in-response-to", ok: false, detail: expect.stringContaining("unsolicited") }] });
  });

  test("a Response naming a request never sent is refused unread", async () => {
    const provider = await sp();
    const result = await provider.receiveResponse(signedResponse({ inResponseTo: "_never_sent" }));
    expect(result).toMatchObject({ outcome: "rejected", checks: [{ id: "response-in-response-to", ok: false }] });
    if (result.outcome !== "not-verified") expect(result.checks).toHaveLength(1);
  });

  test("a Response with no InResponseTo is IdP-initiated: verified without that check", async () => {
    const provider = await sp();
    const result = await provider.receiveResponse(signedResponse({ inResponseTo: undefined }));
    expect(result.outcome).toBe("accepted");
  });

  test("the ID is used up even when the Response is rejected", async () => {
    const provider = await sp();
    const { id } = await provider.startLogin("POST");
    const tampered = signedResponse({ inResponseTo: id }).replace(">ada@example.com</saml:NameID>", ">eve@example.com</saml:NameID>");
    expect((await provider.receiveResponse(tampered)).outcome).toBe("rejected");
    expect(provider.requests.awaits(id)).toBe(false);
  });
});

describe("SP metadata", () => {
  const read = (xml: string) => parseXml(xml).documentElement;

  test("names the ACS and SLO URLs, and is in the metadata namespace", () => {
    const sp = new ServiceProvider({ entityId: SP_ENTITY_ID, acsUrl: ACS_URL, sloUrl: "http://localhost:3000/slo" });
    const root = read(sp.metadata());
    expect(root.namespaceURI).toBe(Namespace.METADATA);
    expect(root.getAttribute("entityID")).toBe(SP_ENTITY_ID);
    const [descriptor] = childElements(root, Namespace.METADATA, "SPSSODescriptor");
    expect(descriptor!.getAttribute("AuthnRequestsSigned")).toBe("false");
    expect(childElements(descriptor!, Namespace.METADATA, "AssertionConsumerService")[0]!.getAttribute("Location")).toBe(ACS_URL);
    expect(childElements(descriptor!, Namespace.METADATA, "SingleLogoutService").map((e) => e.getAttribute("Location"))).toContain(
      "http://localhost:3000/slo",
    );
    expect(childElements(descriptor!, Namespace.METADATA, "KeyDescriptor")).toEqual([]);
  });

  test("the SLO URL defaults to the ACS URL", () => {
    expect(new ServiceProvider({ entityId: SP_ENTITY_ID, acsUrl: ACS_URL }).sloUrl).toBe(ACS_URL);
  });

  test("carries the signing certificate, and AuthnRequestsSigned when signing is on", () => {
    const signing = { certificate: SP.certificate, privateKey: SP.privateKey };
    const unsigned = read(new ServiceProvider({ entityId: SP_ENTITY_ID, acsUrl: ACS_URL, signing }).metadata());
    const [descriptor] = childElements(unsigned, Namespace.METADATA, "SPSSODescriptor");
    expect(descriptor!.getAttribute("AuthnRequestsSigned")).toBe("false");
    const [key] = childElements(descriptor!, Namespace.METADATA, "KeyDescriptor");
    expect(key!.getAttribute("use")).toBe("signing");
    expect(key!.textContent!.replace(/\s+/g, "")).toBe(stripPemHeaders(SP.certificate));

    const signed = read(new ServiceProvider({ entityId: SP_ENTITY_ID, acsUrl: ACS_URL, signing, sign: true }).metadata());
    expect(childElements(signed, Namespace.METADATA, "SPSSODescriptor")[0]!.getAttribute("AuthnRequestsSigned")).toBe("true");
  });
});

describe("request signing", () => {
  const signing = { certificate: SP.certificate, privateKey: SP.privateKey };
  const sp = async (sign: boolean | undefined, wantAuthnRequestsSigned = false, withKey = true) =>
    new ServiceProvider({
      entityId: SP_ENTITY_ID,
      acsUrl: ACS_URL,
      idpMetadata: await idpMetadataFile({ wantAuthnRequestsSigned }),
      signing: withKey ? signing : undefined,
      sign,
    });
  const isSigned = (message: { form?: { SAMLRequest?: string } }) =>
    Buffer.from(message.form!.SAMLRequest!, "base64").toString("utf8").includes("<ds:Signature");

  test("--sign signs, --no-sign doesn't, whatever the IdP asks", async () => {
    expect(isSigned(await (await sp(true)).startLogin("POST"))).toBe(true);
    expect(isSigned(await (await sp(false, true)).startLogin("POST"))).toBe(false);
  });

  test("unset, it follows the IdP's WantAuthnRequestsSigned", async () => {
    expect(isSigned(await (await sp(undefined, true)).startLogin("POST"))).toBe(true);
    expect(isSigned(await (await sp(undefined, false)).startLogin("POST"))).toBe(false);
  });

  test("--sign without a key is an error", async () => {
    expect((await sp(true, false, false)).startLogin("POST")).rejects.toThrow(/no certificate and key/);
  });
});
