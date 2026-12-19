import { describe, expect, test } from "bun:test";
import { verifySamlResponse, type CheckId, type ResponseExpectations, type ResponseVerification } from "./sp-verifier";
import { DIGEST_ALGORITHMS, SIGNATURE_ALGORITHMS, TRANSFORMS } from "./xml-signature";
import { ATTACKER, IDP, IDP_NEXT } from "../test/fixtures/keys";
import {
  ACS_URL,
  IDP_ENTITY_ID,
  REQUEST_ID,
  SP_ENTITY_ID,
  rawSign,
  signedResponse,
  unsignedResponse,
} from "../test/fixtures/responses";

const expected: ResponseExpectations = {
  idpEntityId: IDP_ENTITY_ID,
  idpCertificates: [IDP.certificate],
  audience: SP_ENTITY_ID,
  acsUrl: ACS_URL,
  inResponseTo: REQUEST_ID,
};

const failed = (result: ResponseVerification): CheckId[] => result.checks.filter((c) => !c.ok).map((c) => c.id);
const verify = (xml: string, overrides: Partial<ResponseExpectations> = {}) => verifySamlResponse(xml, { ...expected, ...overrides });

/** Expect REJECTED, with `id` among the failures. */
function rejectedFor(result: ResponseVerification, id: CheckId) {
  expect(result.outcome).toBe("rejected");
  expect(failed(result)).toContain(id);
}

describe("positive controls", () => {
  test("accepts a Response signed by saml-tool's IdP side, and reads the subject", () => {
    const result = verify(signedResponse());
    expect(failed(result)).toEqual([]);
    expect(result.outcome).toBe("accepted");
    expect(result.signedElement).toBe("Response");
    expect(result.subject).toMatchObject({
      nameId: "ada@example.com",
      nameIdFormat: "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress",
      sessionIndex: "_session_1",
    });
    expect(result.attributes).toEqual({ email: ["ada@example.com"], groups: ["users", "admins"] });
    // One row per check, every one passing.
    expect(result.checks.map((c) => c.id)).toEqual([
      "xml-safety",
      "response-root-element",
      "response-namespace",
      "signature-present",
      "signature-valid",
      "issuer",
      "response-destination",
      "response-in-response-to",
      "status-success",
      "assertion-present",
      "assertion-namespace",
      "subject-name-id",
      "subject-confirmation",
      "conditions-window",
      "audience-restriction",
      "authn-statement",
      "authn-context-class-ref",
      "attribute-structure",
    ]);
  });

  test("accepts a signed Assertion in an unsigned Response, and both signed", () => {
    expect(verify(signedResponse({ signing: { signResponse: false, signAssertion: true } })).signedElement).toBe("Assertion");
    expect(verify(signedResponse({ signing: { signResponse: true, signAssertion: true } })).outcome).toBe("accepted");
  });

  test("accepts any of the metadata's certificates (key rotation)", () => {
    const result = verify(signedResponse(), { idpCertificates: [IDP_NEXT.certificate, IDP.certificate] });
    expect(result.outcome).toBe("accepted");
    expect(result.checks.find((c) => c.id === "signature-valid")?.detail).toContain("certificate [1]");
  });

  test("accepts RSA-SHA384 and RSA-SHA512 with matching digests", () => {
    for (const [signatureAlgorithm, digestAlgorithm] of [
      [SIGNATURE_ALGORITHMS.RSA_SHA384, DIGEST_ALGORITHMS.SHA384],
      [SIGNATURE_ALGORITHMS.RSA_SHA512, DIGEST_ALGORITHMS.SHA512],
    ]) {
      const xml = rawSign(unsignedResponse(), { element: "Response", id: "_resp_1", signatureAlgorithm, digestAlgorithm });
      expect(failed(verify(xml))).toEqual([]);
    }
  });

  test("an IdP-initiated Response skips the InResponseTo check", () => {
    const result = verify(signedResponse({ inResponseTo: undefined }), { inResponseTo: undefined });
    expect(result.outcome).toBe("accepted");
    expect(result.checks.find((c) => c.id === "response-in-response-to")).toMatchObject({ ok: true, skipped: true });
  });
});

describe("signature negative controls", () => {
  test("unsigned", () => {
    rejectedFor(verify(unsignedResponse()), "signature-present");
  });

  test("signed with another key", () => {
    rejectedFor(verify(signedResponse(), { idpCertificates: [ATTACKER.certificate] }), "signature-valid");
    rejectedFor(verify(signedResponse(), { idpCertificates: [] }), "signature-valid");
  });

  test("tampered after signing", () => {
    const tampered = signedResponse().replace(">ada@example.com</saml:NameID>", ">root@example.com</saml:NameID>");
    expect(tampered).toContain("root@example.com");
    rejectedFor(verify(tampered), "signature-valid");
  });

  test("RSA-SHA1 signature, or SHA-1 digest", () => {
    const sha1Sig = rawSign(unsignedResponse(), {
      element: "Response",
      id: "_resp_1",
      signatureAlgorithm: "http://www.w3.org/2000/09/xmldsig#rsa-sha1",
    });
    const sha1Digest = rawSign(unsignedResponse(), {
      element: "Response",
      id: "_resp_1",
      digestAlgorithm: "http://www.w3.org/2000/09/xmldsig#sha1",
    });
    for (const xml of [sha1Sig, sha1Digest]) {
      const result = verify(xml);
      rejectedFor(result, "signature-valid");
      expect(result.checks.find((c) => c.id === "signature-valid")?.detail).toContain("SHA-1 is refused");
    }
  });

  test("a transform other than enveloped + exclusive c14n", () => {
    const inclusive = rawSign(unsignedResponse(), {
      element: "Response",
      id: "_resp_1",
      transforms: [TRANSFORMS.ENVELOPED, "http://www.w3.org/TR/2001/REC-xml-c14n-20010315"],
    });
    rejectedFor(verify(inclusive), "signature-valid");
  });

  test("a signature whose Reference isn't the signed element's own ID", () => {
    const signed = signedResponse();
    rejectedFor(verify(signed.replace('ID="_resp_1"', 'ID="_resp_other"')), "signature-valid");
  });
});

describe("message negative controls", () => {
  test("DOCTYPE, XXE and billion laughs are refused before parsing", () => {
    const body = signedResponse();
    for (const prolog of [
      '<!DOCTYPE r [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>',
      '<!DOCTYPE r [<!ENTITY a "aaaaaaaaaa"><!ENTITY b "&a;&a;&a;&a;&a;&a;&a;&a;&a;&a;">]>',
      "<!DOCTYPE samlp:Response>",
    ]) {
      const result = verify(prolog + body);
      expect(result.outcome).toBe("rejected");
      expect(result.checks).toEqual([expect.objectContaining({ id: "xml-safety", ok: false })]);
    }
  });

  test("not XML, or not a Response", () => {
    rejectedFor(verify("not xml"), "xml-safety");
    rejectedFor(verify('<samlp:LogoutResponse xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol"/>'), "response-root-element");
  });

  test("expired, or not yet valid", () => {
    const xml = signedResponse();
    rejectedFor(verify(xml, { now: new Date(Date.now() + 10 * 60_000) }), "conditions-window");
    rejectedFor(verify(xml, { now: new Date(Date.now() - 10 * 60_000) }), "conditions-window");
    // Within the 60 s skew either side, still fine.
    expect(failed(verify(xml, { now: new Date(Date.now() - 100_000) }))).toEqual([]);
  });

  test("wrong audience", () => {
    rejectedFor(verify(signedResponse(), { audience: "https://other-sp.test/metadata" }), "audience-restriction");
  });

  test("wrong Recipient", () => {
    const xml = rawSign(unsignedResponse().replace(`Recipient="${ACS_URL}"`, 'Recipient="https://attacker.test/acs"'), {
      element: "Response",
      id: "_resp_1",
    });
    const result = verify(xml);
    expect(failed(result)).toEqual(["subject-confirmation"]);
  });

  test("wrong Destination", () => {
    const xml = rawSign(unsignedResponse().replace(`Destination="${ACS_URL}"`, 'Destination="https://attacker.test/acs"'), {
      element: "Response",
      id: "_resp_1",
    });
    expect(failed(verify(xml))).toEqual(["response-destination"]);
  });

  test("wrong Issuer", () => {
    expect(failed(verify(signedResponse(), { idpEntityId: "https://other-idp.test/saml" }))).toEqual(["issuer"]);
  });

  test("status not Success", () => {
    const result = verify(signedResponse({ statusCode: "urn:oasis:names:tc:SAML:2.0:status:Responder" }));
    expect(failed(result)).toEqual(["status-success"]);
  });

  test("answering another AuthnRequest", () => {
    expect(failed(verify(signedResponse({ inResponseTo: "_other_request" })))).toContain("response-in-response-to");
  });

  test("an AttributeStatement without the Attribute wrapper", () => {
    const xml = rawSign(
      unsignedResponse({ attributes: { email: "ada@example.com" } }).replace(
        /<saml:Attribute Name="email"[^>]*>([\s\S]*?)<\/saml:Attribute>/,
        "$1",
      ),
      { element: "Response", id: "_resp_1" },
    );
    expect(failed(verify(xml))).toEqual(["attribute-structure"]);
  });

  test("a misnamespaced Assertion is a namespace failure, not a missing one", () => {
    const xml = signedResponse().replace(
      'xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" xmlns:xs',
      'xmlns:saml="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:xs',
    );
    const checks = failed(verify(xml));
    expect(checks).toContain("assertion-namespace");
    expect(checks).not.toContain("assertion-present");
  });
});

describe("signature wrapping (XSW)", () => {
  const assertionSigned = () => signedResponse({ signing: { signResponse: false, signAssertion: true } });
  const assertionOf = (xml: string) => xml.match(/<saml:Assertion[\s\S]*<\/saml:Assertion>/)![0];
  const withoutSignature = (xml: string) => xml.replace(/<ds:Signature[\s\S]*?<\/ds:Signature>/, "");
  const evil = (assertion: string) => assertion.replace(">ada@example.com</saml:NameID>", ">root@example.com</saml:NameID>");
  const extensions = (inner: string) => `<samlp:Extensions>${inner}</samlp:Extensions>`;

  test("the signed Assertion moved aside, an unsigned one in its place", () => {
    const xml = assertionSigned();
    const original = assertionOf(xml);
    const forged = evil(withoutSignature(original)).replace('ID="_assn_1"', 'ID="_assn_evil"');
    const wrapped = xml.replace(original, extensions(original) + forged);
    const result = verify(wrapped);
    rejectedFor(result, "signature-present");
    expect(result.checks.find((c) => c.id === "signature-present")?.detail).toContain("1 elsewhere");
  });

  test("a duplicate ID: the forged Assertion carries the signed one's ID and signature", () => {
    const xml = assertionSigned();
    const original = assertionOf(xml);
    const wrapped = xml.replace(original, extensions(original) + evil(original));
    const result = verify(wrapped);
    rejectedFor(result, "signature-valid");
    expect(result.checks.find((c) => c.id === "signature-valid")?.detail).toContain("duplicate IDs");
  });

  test("a dangling reference: the signature names an element that isn't there", () => {
    const xml = assertionSigned();
    const original = assertionOf(xml);
    const wrapped = xml.replace(original, evil(original).replace('ID="_assn_1"', 'ID="_assn_evil"'));
    rejectedFor(verify(wrapped), "signature-valid");
  });

  test("a wrapper root around the signed Response", () => {
    const xml = signedResponse();
    const forgedAssertion = evil(assertionOf(xml));
    const wrapper = `<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_evil" Version="2.0" IssueInstant="${new Date().toISOString()}" Destination="${ACS_URL}" InResponseTo="${REQUEST_ID}"><saml:Issuer>${IDP_ENTITY_ID}</saml:Issuer>${extensions(xml)}<samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status>${forgedAssertion}</samlp:Response>`;
    rejectedFor(verify(wrapper), "signature-present");
  });

  test("a wrapper root that copies the Response's signature (XSW1)", () => {
    const xml = signedResponse();
    const signature = xml.match(/<ds:Signature[\s\S]*?<\/ds:Signature>/)![0];
    const forged = evil(withoutSignature(xml))
      .replace('ID="_resp_1"', 'ID="_evil"')
      .replace("</saml:Issuer>", `</saml:Issuer>${signature}${extensions(xml)}`);
    const result = verify(forged);
    rejectedFor(result, "signature-valid");
    expect(result.checks.find((c) => c.id === "signature-valid")?.detail).toContain("not <samlp:Response>'s own ID");
  });

  test("two Assertions in one Response", () => {
    const xml = assertionSigned();
    const original = assertionOf(xml);
    rejectedFor(verify(xml.replace(original, original + evil(withoutSignature(original)).replace('ID="_assn_1"', 'ID="_x"'))), "assertion-present");
  });
});
