import { describe, expect, test } from "bun:test";
import { createSign } from "node:crypto";
import { inflateRawSync } from "node:zlib";
import { parseRedirectQuery, verifyLogoutMessage, verifyRedirectSignature, type LogoutCheckId, type LogoutExpectations, type LogoutVerification } from "./logout";
import { ServiceProvider } from "./service-provider";
import { prepareLogoutRequest, prepareLogoutResponse } from "./sp-requests";
import { Namespace, childElements, parseXml } from "./xml";
import { verifyElementSignature } from "./xml-signature";
import { ATTACKER, IDP, IDP_NEXT, SP } from "../test/fixtures/keys";
import { idpMetadataFile } from "../test/fixtures/metadata";
import { ACS_URL, IDP_ENTITY_ID, SP_ENTITY_ID, signedResponse } from "../test/fixtures/responses";

const SLO_URL = "http://localhost:3000/receive";
const failed = (result: LogoutVerification): LogoutCheckId[] => result.checks.filter((c) => !c.ok).map((c) => c.id);

/** A LogoutRequest as the IdP sends it: signed with the IdP's key. */
const idpLogoutRequest = (binding: "POST" | "GET" = "POST", signing: typeof IDP | null = IDP) =>
  prepareLogoutRequest(
    { issuer: IDP_ENTITY_ID, nameId: "ada@example.com", nameIdFormat: "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress" },
    { binding, destination: SLO_URL, signing: signing ?? undefined, id: "_idp_logout_1" },
  );

/** A LogoutResponse as the IdP sends it, answering `inResponseTo`. */
const idpLogoutResponse = (inResponseTo: string, statusCode?: string, binding: "POST" | "GET" = "POST") =>
  prepareLogoutResponse({ issuer: IDP_ENTITY_ID, inResponseTo, statusCode }, { binding, destination: SLO_URL, signing: IDP, id: "_idp_logout_response_1" });

const expected = (overrides: Partial<LogoutExpectations> = {}): LogoutExpectations => ({
  idpCertificates: [IDP.certificate],
  sloUrl: SLO_URL,
  awaiting: (id) => id === "_sp_logout_1",
  ...overrides,
});

describe("an IdP's LogoutRequest over HTTP-POST", () => {
  const { xml } = idpLogoutRequest();

  test("is accepted signed with a certificate the metadata publishes, current or next", () => {
    expect(verifyLogoutMessage(xml, expected())).toMatchObject({
      outcome: "accepted",
      kind: "LogoutRequest",
      id: "_idp_logout_1",
      nameId: "ada@example.com",
    });
    expect(verifyLogoutMessage(xml, expected({ idpCertificates: [IDP_NEXT.certificate, IDP.certificate] })).outcome).toBe("accepted");
  });

  test("is rejected signed with another key, unsigned, or altered", () => {
    expect(failed(verifyLogoutMessage(xml, expected({ idpCertificates: [ATTACKER.certificate] })))).toEqual(["logout-signature"]);
    expect(failed(verifyLogoutMessage(idpLogoutRequest("POST", null).xml, expected()))).toEqual(["logout-signature"]);
    const altered = xml.replace(">ada@example.com<", ">grace@example.com<");
    expect(altered).not.toBe(xml);
    expect(failed(verifyLogoutMessage(altered, expected()))).toEqual(["logout-signature"]);
  });

  test("is rejected when its signature covers another element (wrapping)", () => {
    const signature = xml.match(/<ds:Signature[\s\S]*<\/ds:Signature>/)![0];
    const wrapped = `<samlp:LogoutRequest xmlns:samlp="${Namespace.PROTOCOL}" xmlns:saml="${Namespace.ASSERTION}" ID="_evil" Version="2.0" IssueInstant="2026-01-01T00:00:00Z" Destination="${SLO_URL}"><saml:Issuer>${IDP_ENTITY_ID}</saml:Issuer>${signature}<samlp:Extensions>${xml.replace(signature, "")}</samlp:Extensions><saml:NameID>grace@example.com</saml:NameID></samlp:LogoutRequest>`;
    expect(failed(verifyLogoutMessage(wrapped, expected()))).toEqual(["logout-signature"]);
  });

  test("is rejected addressed to another SLO URL", () => {
    expect(failed(verifyLogoutMessage(xml, expected({ sloUrl: "https://other.test/slo" })))).toEqual(["logout-destination"]);
  });

  test("is rejected when it isn't a logout message, or has a DOCTYPE", () => {
    expect(failed(verifyLogoutMessage(signedResponse(), expected()))).toEqual(["logout-root-element"]);
    expect(failed(verifyLogoutMessage(`<!DOCTYPE x [<!ENTITY e "e">]>${xml}`, expected()))).toEqual(["xml-safety"]);
  });
});

describe("an IdP's LogoutResponse", () => {
  test("is accepted answering a LogoutRequest the SP awaits", () => {
    expect(verifyLogoutMessage(idpLogoutResponse("_sp_logout_1").xml, expected())).toMatchObject({
      outcome: "accepted",
      kind: "LogoutResponse",
      inResponseTo: "_sp_logout_1",
    });
  });

  test("is rejected answering a request the SP doesn't await", () => {
    expect(failed(verifyLogoutMessage(idpLogoutResponse("_sp_logout_2").xml, expected()))).toEqual(["logout-in-response-to"]);
  });

  test("is rejected with a status other than Success", () => {
    const { xml } = idpLogoutResponse("_sp_logout_1", "urn:oasis:names:tc:SAML:2.0:status:Responder");
    expect(failed(verifyLogoutMessage(xml, expected()))).toEqual(["logout-status"]);
  });
});

describe("HTTP-Redirect logout messages: the signature is over the query", () => {
  const rawQuery = (url: string) => new URL(url).search.slice(1);
  const xmlOf = (url: string) =>
    inflateRawSync(Buffer.from(new URL(url).searchParams.get("SAMLRequest") ?? new URL(url).searchParams.get("SAMLResponse")!, "base64")).toString("utf8");

  test("a signed query verifies", () => {
    const { message } = idpLogoutRequest("GET");
    const result = verifyLogoutMessage(xmlOf(message.url!), expected({ rawQuery: rawQuery(message.url!) }));
    expect(result.outcome).toBe("accepted");
    expect(result.checks.find((c) => c.id === "logout-signature")?.detail).toContain("HTTP-Redirect query signed");
    const response = idpLogoutResponse("_sp_logout_1", undefined, "GET").message;
    expect(verifyLogoutMessage(xmlOf(response.url!), expected({ rawQuery: rawQuery(response.url!) })).outcome).toBe("accepted");
  });

  test("an unsigned, altered, or SHA-1-signed query is rejected", () => {
    const { message } = idpLogoutRequest("GET");
    const query = rawQuery(message.url!);
    const xml = xmlOf(message.url!);
    const unsigned = query.replace(/&SigAlg=.*$/, "");
    expect(failed(verifyLogoutMessage(xml, expected({ rawQuery: unsigned })))).toEqual(["logout-signature"]);
    expect(failed(verifyLogoutMessage(xml, expected({ rawQuery: `${query.split("&SigAlg")[0]}&RelayState=x&SigAlg${query.split("&SigAlg")[1]}` })))).toEqual([
      "logout-signature",
    ]);
    expect(failed(verifyLogoutMessage(xml, expected({ rawQuery: query, idpCertificates: [ATTACKER.certificate] })))).toEqual(["logout-signature"]);

    const sha1Alg = encodeURIComponent("http://www.w3.org/2000/09/xmldsig#rsa-sha1");
    const octets = `${unsigned}&SigAlg=${sha1Alg}`;
    const sha1 = `${octets}&Signature=${encodeURIComponent(createSign("RSA-SHA1").update(octets).sign(IDP.privateKey, "base64"))}`;
    const result = verifyLogoutMessage(xml, expected({ rawQuery: sha1 }));
    expect(failed(result)).toEqual(["logout-signature"]);
    expect(result.checks.find((c) => c.id === "logout-signature")?.detail).toContain("SHA-1 is refused");
  });
});

describe("ServiceProvider logout", () => {
  const sp = async (sign?: boolean) =>
    new ServiceProvider({
      entityId: SP_ENTITY_ID,
      acsUrl: ACS_URL,
      sloUrl: SLO_URL,
      idpMetadata: await idpMetadataFile(),
      signing: { certificate: SP.certificate, privateKey: SP.privateKey },
      sign,
    });

  test("SP-initiated: the LogoutRequest names the signed-on subject, with its Format and SessionIndex, signed when on", async () => {
    const provider = await sp(true);
    await provider.receiveResponse(signedResponse({ inResponseTo: undefined, sp: { entityId: SP_ENTITY_ID, assertionConsumerServiceURL: ACS_URL } }));
    const { xml, message, signed } = await provider.startLogout("POST");
    expect(signed).toBe(true);
    expect(message.destination).toBe("https://idp.test/slo");
    const document = parseXml(xml);
    const root = document.documentElement;
    expect(root.localName).toBe("LogoutRequest");
    expect(root.getAttribute("Destination")).toBe("https://idp.test/slo");
    const [nameId] = childElements(root, Namespace.ASSERTION, "NameID");
    expect(nameId!.textContent).toBe("ada@example.com");
    expect(nameId!.getAttribute("Format")).toBe("urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress");
    expect(childElements(root, Namespace.PROTOCOL, "SessionIndex")[0]!.textContent).toBe("_session_1");
    expect(verifyElementSignature(xml, document, root, [SP.certificate]).status).toBe("valid");
    expect(provider.logouts.awaits(message.id)).toBe(true);
  });

  test("SP-initiated: the IdP's LogoutResponse is accepted once", async () => {
    const provider = await sp(false);
    const { message, signed } = await provider.startLogout("GET", { nameId: "ada@example.com" });
    expect(signed).toBe(false);
    expect(message.url).toStartWith("https://idp.test/slo?SAMLRequest=");
    const answer = prepareLogoutResponse(
      { issuer: IDP_ENTITY_ID, inResponseTo: message.id },
      { binding: "POST", destination: SLO_URL, signing: IDP },
    ).xml;
    expect((await provider.receiveLogout(answer)).outcome).toBe("accepted");
    const replay = await provider.receiveLogout(answer);
    expect(replay.outcome).toBe("rejected");
    expect(failed(replay as LogoutVerification)).toEqual(["logout-in-response-to"]);
  });

  test("SP-initiated: refuses without a NameID", async () => {
    expect((await sp()).startLogout("POST")).rejects.toThrow(/NameID/);
  });

  test("IdP-initiated: an accepted LogoutRequest is answered with a signed Success LogoutResponse", async () => {
    const provider = await sp(true);
    const verification = await provider.receiveLogout(idpLogoutRequest().xml);
    expect(verification.outcome).toBe("accepted");
    const { xml, message } = await provider.answerLogout(verification as LogoutVerification, "POST");
    expect(message.destination).toBe("https://idp.test/slo");
    expect(message.form?.SAMLResponse).toBeTruthy();
    const document = parseXml(xml);
    const root = document.documentElement;
    expect(root.localName).toBe("LogoutResponse");
    expect(root.getAttribute("InResponseTo")).toBe("_idp_logout_1");
    expect(xml).toContain("urn:oasis:names:tc:SAML:2.0:status:Success");
    expect(verifyElementSignature(xml, document, root, [SP.certificate]).status).toBe("valid");
  });

  test("IdP-initiated: a rejected LogoutRequest isn't answered", async () => {
    const provider = await sp();
    const verification = await provider.receiveLogout(idpLogoutRequest("POST", ATTACKER).xml);
    expect(verification.outcome).toBe("rejected");
    expect(provider.answerLogout(verification as LogoutVerification)).rejects.toThrow(/accepted/);
  });
});

describe("HTTP-Redirect query parsing (signature bypass)", () => {
  const signedQuery = () => new URL(idpLogoutRequest("GET").message.url!).search.slice(1);
  const forged = prepareLogoutRequest(
    { issuer: IDP_ENTITY_ID, nameId: "grace@example.com" },
    { binding: "GET", destination: SLO_URL, id: "_forged" },
  ).message.url!;
  const forgedValue = new URL(forged).search.slice(1).split("&")[0]!.split("=")[1]!;
  const detail = (result: LogoutVerification) => result.checks.find((c) => c.id === "logout-signature")?.detail ?? "";

  test("a percent-encoded SAMLRequest name in front of a signed query is refused, saying why", () => {
    const attack = `SAML%52equest=${forgedValue}&${signedQuery()}`;
    // A URL decoder reads the forged message...
    expect(new URLSearchParams(attack).get("SAMLRequest")).not.toBe(new URLSearchParams(signedQuery()).get("SAMLRequest"));
    const forgedXml = inflateRawSync(Buffer.from(new URLSearchParams(attack).get("SAMLRequest")!, "base64")).toString("utf8");
    // ...but the signature check refuses the query.
    const result = verifyLogoutMessage(forgedXml, expected({ rawQuery: attack }));
    expect(failed(result)).toEqual(["logout-signature"]);
    expect(detail(result)).toContain('"SAML%52equest" is percent-encoded and decodes to "SAMLRequest"');
  });

  test("a parameter given twice, or both SAMLRequest and SAMLResponse, is refused", () => {
    const query = signedQuery();
    expect(verifyRedirectSignature(`SAMLRequest=${forgedValue}&${query}`, [IDP.certificate])).toMatchObject({
      status: "invalid",
      reason: "SAMLRequest appears 2 times in the query; it must appear once",
    });
    expect(verifyRedirectSignature(`SAMLResponse=${forgedValue}&${query}`, [IDP.certificate])).toMatchObject({
      status: "invalid",
      reason: expect.stringContaining("both SAMLRequest and SAMLResponse"),
    });
  });

  test("the message is read from the segment the signature covers", () => {
    const query = signedQuery();
    expect(parseRedirectQuery(query).message?.raw).toBe(query.split("&")[0]);
  });
});
