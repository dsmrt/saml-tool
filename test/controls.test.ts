/**
 * The verifier's controls. Negative: each broken Response must be REJECTED
 * for the right check id. Positive: Responses signed by saml-tool's own IdP
 * side, and by xmlsec1 when it's installed, must be ACCEPTED. Without both,
 * a verdict about a real IdP would say nothing.
 */
import { describe, expect, test } from "bun:test";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { ServiceProvider } from "../lib/service-provider";
import { verifySamlResponse, type CheckId, type ResponseExpectations, type ResponseVerification } from "../lib/sp-verifier";
import { TRANSFORMS } from "../lib/xml-signature";
import { ATTACKER, IDP } from "./fixtures/keys";
import { idpMetadataFile } from "./fixtures/metadata";
import { ACS_URL, IDP_ENTITY_ID, REQUEST_ID, SP_ENTITY_ID, rawSign, signedResponse, unsignedResponse } from "./fixtures/responses";

const expectations: ResponseExpectations = {
  idpEntityId: IDP_ENTITY_ID,
  idpCertificates: [IDP.certificate],
  audience: SP_ENTITY_ID,
  acsUrl: ACS_URL,
  inResponseTo: REQUEST_ID,
};

const failedIds = (result: { checks: readonly { id: string; ok: boolean }[] }) => result.checks.filter((c) => !c.ok).map((c) => c.id);
const detailOf = (result: ResponseVerification, id: CheckId) => result.checks.find((c) => c.id === id)?.detail ?? "";

/** Re-signs the Response (by its root ID) after `edit`, so only the edit is wrong. */
const resigned = (edit: (xml: string) => string, overrides = {}) => rawSign(edit(unsignedResponse(overrides)), { element: "Response", id: "_resp_1" });

// XSW building blocks
const assertionSigned = () => signedResponse({ signing: { signResponse: false, signAssertion: true } });
const assertionOf = (xml: string) => xml.match(/<saml:Assertion[\s\S]*<\/saml:Assertion>/)![0];
const withoutSignature = (xml: string) => xml.replace(/<ds:Signature[\s\S]*?<\/ds:Signature>/, "");
const forge = (assertion: string) => assertion.replace(">ada@example.com</saml:NameID>", ">root@example.com</saml:NameID>");
const extensions = (inner: string) => `<samlp:Extensions>${inner}</samlp:Extensions>`;

interface NegativeControl {
  readonly name: string;
  readonly xml: () => string;
  readonly expected?: Partial<ResponseExpectations>;
  readonly check: CheckId;
  /** Text the failing check's detail must contain. */
  readonly detail?: string;
}

const NEGATIVE: NegativeControl[] = [
  { name: "unsigned", xml: () => unsignedResponse(), check: "signature-present" },
  { name: "signed with another key", xml: () => signedResponse(), expected: { idpCertificates: [ATTACKER.certificate] }, check: "signature-valid" },
  {
    name: "tampered after signing",
    xml: () => signedResponse().replace(">ada@example.com</saml:NameID>", ">root@example.com</saml:NameID>"),
    check: "signature-valid",
  },
  {
    name: "RSA-SHA1 signature",
    xml: () => rawSign(unsignedResponse(), { element: "Response", id: "_resp_1", signatureAlgorithm: "http://www.w3.org/2000/09/xmldsig#rsa-sha1" }),
    check: "signature-valid",
    detail: "SHA-1 is refused",
  },
  {
    name: "SHA-1 digest",
    xml: () => rawSign(unsignedResponse(), { element: "Response", id: "_resp_1", digestAlgorithm: "http://www.w3.org/2000/09/xmldsig#sha1" }),
    check: "signature-valid",
    detail: "SHA-1 is refused",
  },
  {
    name: "XPath transform",
    xml: () =>
      signedResponse().replace(
        `<ds:Transform Algorithm="${TRANSFORMS.EXC_C14N}"/>`,
        `<ds:Transform Algorithm="http://www.w3.org/TR/1999/REC-xpath-19991116"><ds:XPath>not(ancestor-or-self::saml:Assertion)</ds:XPath></ds:Transform><ds:Transform Algorithm="${TRANSFORMS.EXC_C14N}"/>`,
      ),
    check: "signature-valid",
    detail: "REC-xpath",
  },
  {
    name: "a transform other than enveloped + exclusive c14n",
    xml: () =>
      rawSign(unsignedResponse(), {
        element: "Response",
        id: "_resp_1",
        transforms: [TRANSFORMS.ENVELOPED, "http://www.w3.org/TR/2001/REC-xml-c14n-20010315"],
      }),
    check: "signature-valid",
  },
  {
    name: "XSW: the signed Assertion moved aside, a forged one in its place",
    xml: () => {
      const xml = assertionSigned();
      const original = assertionOf(xml);
      return xml.replace(original, extensions(original) + forge(withoutSignature(original)).replace('ID="_assn_1"', 'ID="_assn_evil"'));
    },
    check: "signature-present",
  },
  {
    name: "XSW: a duplicate ID (the forged Assertion carries the signed one's ID and signature)",
    xml: () => {
      const xml = assertionSigned();
      const original = assertionOf(xml);
      return xml.replace(original, extensions(original) + forge(original));
    },
    check: "signature-valid",
    detail: "duplicate IDs",
  },
  {
    name: "XSW: a dangling reference",
    xml: () => {
      const xml = assertionSigned();
      const original = assertionOf(xml);
      return xml.replace(original, forge(original).replace('ID="_assn_1"', 'ID="_assn_evil"'));
    },
    check: "signature-valid",
  },
  {
    name: "XSW: a wrapper root around the signed Response",
    xml: () => {
      const xml = signedResponse();
      return `<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_evil" Version="2.0" IssueInstant="${new Date().toISOString()}" Destination="${ACS_URL}" InResponseTo="${REQUEST_ID}"><saml:Issuer>${IDP_ENTITY_ID}</saml:Issuer>${extensions(xml)}<samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status>${forge(assertionOf(xml))}</samlp:Response>`;
    },
    check: "signature-present",
  },
  {
    name: "XSW: a wrapper root that copies the Response's signature",
    xml: () => {
      const xml = signedResponse();
      const signature = xml.match(/<ds:Signature[\s\S]*?<\/ds:Signature>/)![0];
      return forge(withoutSignature(xml))
        .replace('ID="_resp_1"', 'ID="_evil"')
        .replace("</saml:Issuer>", `</saml:Issuer>${signature}${extensions(xml)}`);
    },
    check: "signature-valid",
    detail: "not <samlp:Response>'s own ID",
  },
  {
    name: "XSW: two Assertions",
    xml: () => {
      const xml = assertionSigned();
      const original = assertionOf(xml);
      return xml.replace(original, original + forge(withoutSignature(original)).replace('ID="_assn_1"', 'ID="_x"'));
    },
    check: "assertion-present",
  },
  {
    name: "DOCTYPE",
    xml: () => `<!DOCTYPE samlp:Response>${signedResponse()}`,
    check: "xml-safety",
  },
  {
    name: "XXE",
    xml: () => `<!DOCTYPE r [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>${signedResponse().replace("ada@example.com</saml:NameID>", "&xxe;</saml:NameID>")}`,
    check: "xml-safety",
  },
  {
    name: "billion laughs",
    xml: () =>
      `<!DOCTYPE r [<!ENTITY a "lol"><!ENTITY b "&a;&a;&a;&a;&a;&a;&a;&a;&a;&a;"><!ENTITY c "&b;&b;&b;&b;&b;&b;&b;&b;&b;&b;">]>${signedResponse().replace("ada@example.com</saml:NameID>", "&c;</saml:NameID>")}`,
    check: "xml-safety",
  },
  { name: "expired", xml: () => signedResponse(), expected: { now: new Date(Date.now() + 10 * 60_000) }, check: "conditions-window" },
  { name: "not yet valid", xml: () => signedResponse(), expected: { now: new Date(Date.now() - 10 * 60_000) }, check: "conditions-window" },
  { name: "wrong audience", xml: () => signedResponse(), expected: { audience: "https://other-sp.test/metadata" }, check: "audience-restriction" },
  {
    name: "wrong Recipient",
    xml: () => resigned((xml) => xml.replace(`Recipient="${ACS_URL}"`, 'Recipient="https://attacker.test/acs"')),
    check: "subject-confirmation",
  },
  {
    name: "wrong Destination",
    xml: () => resigned((xml) => xml.replace(`Destination="${ACS_URL}"`, 'Destination="https://attacker.test/acs"')),
    check: "response-destination",
  },
  { name: "wrong Issuer", xml: () => signedResponse({ idp: { entityId: "https://other-idp.test/saml", certificate: IDP.certificate, privateKey: IDP.privateKey } }), check: "issuer" },
  { name: "status not Success", xml: () => signedResponse({ statusCode: "urn:oasis:names:tc:SAML:2.0:status:Requester" }), check: "status-success" },
  { name: "answering another AuthnRequest", xml: () => signedResponse({ inResponseTo: "_another_request" }), check: "response-in-response-to" },
];

describe("negative controls: REJECTED for the right check", () => {
  for (const control of NEGATIVE) {
    test(control.name, () => {
      const result = verifySamlResponse(control.xml(), { ...expectations, ...control.expected });
      expect(result.outcome).toBe("rejected");
      expect(failedIds(result)).toContain(control.check);
      if (control.detail) expect(detailOf(result, control.check)).toContain(control.detail);
    });
  }
});

describe("negative controls at the ACS: unsolicited and replayed InResponseTo", () => {
  const sp = async () => new ServiceProvider({ entityId: SP_ENTITY_ID, acsUrl: ACS_URL, idpMetadata: await idpMetadataFile() });

  test("unsolicited: an InResponseTo this SP never sent", async () => {
    const result = await (await sp()).receiveResponse(signedResponse({ inResponseTo: "_never_sent" }));
    expect(result.outcome).toBe("rejected");
    expect(failedIds(result as ResponseVerification)).toEqual(["response-in-response-to"]);
  });

  test("replayed: an InResponseTo already answered", async () => {
    const provider = await sp();
    const { id } = await provider.startLogin("POST");
    const response = signedResponse({ inResponseTo: id });
    expect((await provider.receiveResponse(response)).outcome).toBe("accepted");
    const replay = await provider.receiveResponse(response);
    expect(replay.outcome).toBe("rejected");
    expect(failedIds(replay as ResponseVerification)).toEqual(["response-in-response-to"]);
    expect(detailOf(replay as ResponseVerification, "response-in-response-to")).toContain("already answered");
  });
});

describe("positive controls: ACCEPTED", () => {
  for (const [name, signing] of [
    ["the Response signed, not the Assertion", { signResponse: true, signAssertion: false }],
    ["the Assertion signed", { signResponse: false, signAssertion: true }],
    ["both signed", { signResponse: true, signAssertion: true }],
  ] as const) {
    test(`saml-tool's IdP side: ${name}`, () => {
      const result = verifySamlResponse(signedResponse({ signing }), expectations);
      expect(failedIds(result)).toEqual([]);
      expect(result.outcome).toBe("accepted");
    });
  }

  const xmlsec1 = Bun.which("xmlsec1");
  test.skipIf(!xmlsec1)("signed by xmlsec1 (skipped when xmlsec1 isn't installed)", async () => {
    const dir = mkdtempSync(join(tmpdir(), "saml-tool-xmlsec-"));
    const template = unsignedResponse().replace(
      "</saml:Issuer>",
      `</saml:Issuer><ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:SignedInfo><ds:CanonicalizationMethod Algorithm="${TRANSFORMS.EXC_C14N}"/><ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/><ds:Reference URI="#_resp_1"><ds:Transforms><ds:Transform Algorithm="${TRANSFORMS.ENVELOPED}"/><ds:Transform Algorithm="${TRANSFORMS.EXC_C14N}"/></ds:Transforms><ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/><ds:DigestValue></ds:DigestValue></ds:Reference></ds:SignedInfo><ds:SignatureValue></ds:SignatureValue><ds:KeyInfo><ds:X509Data/></ds:KeyInfo></ds:Signature>`,
    );
    const input = join(dir, "template.xml");
    const output = join(dir, "signed.xml");
    await Bun.write(input, template);
    await Bun.$`${xmlsec1!} --sign --privkey-pem ${IDP.keyPath},${IDP.certPath} --id-attr:ID urn:oasis:names:tc:SAML:2.0:protocol:Response --output ${output} ${input}`.quiet();
    const signed = await Bun.file(output).text();
    expect(signed).not.toBe(template);
    const result = verifySamlResponse(signed, expectations);
    expect(failedIds(result)).toEqual([]);
  });
});
