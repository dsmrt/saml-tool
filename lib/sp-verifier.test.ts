import { describe, expect, test } from "bun:test";
import { verifySamlResponse, type CheckId, type ResponseExpectations, type ResponseVerification } from "./sp-verifier";
import { DIGEST_ALGORITHMS, SIGNATURE_ALGORITHMS } from "./xml-signature";
import { IDP, IDP_NEXT } from "../test/fixtures/keys";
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

describe("other rejections (see test/controls.test.ts for the full set of controls)", () => {
  test("not XML, or not a Response", () => {
    rejectedFor(verify("not xml"), "xml-safety");
    rejectedFor(verify('<samlp:LogoutResponse xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol"/>'), "response-root-element");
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

describe("review regressions", () => {
  const resign = (xml: string) => rawSign(xml, { element: "Response", id: "_resp_1" });

  test('attributes named "constructor", "toString" or "__proto__" are ordinary attributes, not a crash', () => {
    const attributes = JSON.parse('{"constructor":"c","toString":"t","__proto__":"p"}');
    const result = verify(signedResponse({ attributes }));
    expect(failed(result)).toEqual([]);
    expect(Object.hasOwn(result.attributes!, "__proto__")).toBe(true);
    expect(result.attributes!["constructor"]).toEqual(["c"]);
    expect(result.attributes!["toString"]).toEqual(["t"]);
    expect(Object.getPrototypeOf(result.attributes)).toBe(Object.prototype);
  });

  test("Conditions with only NotOnOrAfter, or only NotBefore, or neither, is accepted (both are optional)", () => {
    for (const drop of [/ NotBefore="[^"]+"/, / NotOnOrAfter="[^"]+"/]) {
      const xml = resign(unsignedResponse().replace(/<saml:Conditions[^>]*>/, (tag) => tag.replace(drop, "")));
      const result = verify(xml);
      expect(failed(result)).toEqual([]);
      expect(result.checks.find((c) => c.id === "conditions-window")?.detail).toMatch(/no Not(Before|OnOrAfter)/);
    }
    const bare = resign(unsignedResponse().replace(/<saml:Conditions[^>]*>/, "<saml:Conditions>"));
    expect(failed(verify(bare))).toEqual([]);
  });

  test("a Conditions bound that's present but malformed, or passed, says which", () => {
    const malformed = resign(unsignedResponse().replace(/(<saml:Conditions[^>]*)NotBefore="[^"]+"/, '$1NotBefore="yesterday"'));
    const result = verify(malformed);
    expect(failed(result)).toEqual(["conditions-window"]);
    expect(result.checks.find((c) => c.id === "conditions-window")?.detail).toBe('Conditions/@NotBefore="yesterday" is not a valid xs:dateTime');
    const later = verify(signedResponse(), { now: new Date(Date.now() + 10 * 60_000) });
    expect(later.checks.find((c) => c.id === "conditions-window")?.detail).toMatch(/^expired: NotOnOrAfter=/);
  });

  test("an Assertion answering a request can't arrive as IdP-initiated", () => {
    // Signed Assertion, root InResponseTo stripped, and no request expected.
    const xml = signedResponse({ signing: { signResponse: false, signAssertion: true } }).replace(/ InResponseTo="[^"]+"/, "");
    const result = verify(xml, { inResponseTo: undefined });
    expect(failed(result)).toEqual(["subject-confirmation"]);
    expect(result.checks.find((c) => c.id === "subject-confirmation")?.detail).toContain(
      `SubjectConfirmationData/@InResponseTo="${REQUEST_ID}" says this Assertion answers an AuthnRequest, but it arrived as IdP-initiated`,
    );
  });

  test("an expected request that neither the Response nor its Assertion names is rejected", () => {
    const xml = signedResponse({ inResponseTo: undefined });
    const result = verify(xml);
    expect(result.checks.find((c) => c.id === "subject-confirmation")?.detail).toContain(
      `neither the Response nor SubjectConfirmationData carries InResponseTo; expected "${REQUEST_ID}"`,
    );
  });
});
