import { describe, expect, test } from "bun:test";
import { ServiceProvider } from "./service-provider";
import { idpMetadataFile } from "../test/fixtures/metadata";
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
