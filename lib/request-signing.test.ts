import { describe, expect, test } from "bun:test";
import { createVerify } from "node:crypto";
import { inflateRawSync } from "node:zlib";
import { prepareAuthnRequest } from "./sp-requests";
import { verifyElementSignature, SIGNATURE_ALGORITHMS } from "./xml-signature";
import { Namespace, childElements, parseXml } from "./xml";
import { config as exampleConfig } from "../examples/example-config";
import { ATTACKER, SP } from "../test/fixtures/keys";

const DESTINATION = "https://idp.test/saml/app_1/login";

describe("HTTP-POST: enveloped signature on the AuthnRequest", () => {
  const { xml, message, signed } = prepareAuthnRequest(exampleConfig, { binding: "POST", destination: DESTINATION, relayState: "/x", signing: SP });
  const document = parseXml(xml);
  const root = document.documentElement;

  test("verifies against the SP certificate, in the strict SAML shape", () => {
    expect(signed).toBe(true);
    expect(verifyElementSignature(xml, document, root, [SP.certificate])).toMatchObject({
      status: "valid",
      signatureAlgorithm: SIGNATURE_ALGORITHMS.RSA_SHA256,
    });
    expect(verifyElementSignature(xml, document, root, [ATTACKER.certificate]).status).toBe("invalid");
  });

  test("references the root's ID with exclusive c14n, right after Issuer", () => {
    expect(xml).toContain(`<ds:Reference URI="#${message.id}">`);
    expect(xml).toContain('<ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/>');
    const children = Array.from(root.childNodes).filter((n) => n.nodeType === 1) as Element[];
    expect(children.map((c) => c.localName).slice(0, 2)).toEqual(["Issuer", "Signature"]);
    expect(childElements(root, Namespace.DSIG, "Signature")).toHaveLength(1);
  });

  test("the form posts the signed XML", () => {
    expect(Buffer.from(message.form!.SAMLRequest!, "base64").toString("utf8")).toBe(xml);
    expect(message.form!.RelayState).toBe("/x");
  });
});

describe("HTTP-Redirect: SigAlg and Signature over the query", () => {
  const { message } = prepareAuthnRequest(exampleConfig, { binding: "GET", destination: DESTINATION, relayState: "/after login", signing: SP });
  const rawQuery = new URL(message.url!).search.slice(1);
  const parts = rawQuery.split("&");

  test("in saml-bindings §3.4.4.1 order: SAMLRequest, RelayState, SigAlg, then Signature", () => {
    expect(parts.map((p) => p.split("=")[0])).toEqual(["SAMLRequest", "RelayState", "SigAlg", "Signature"]);
    expect(new URLSearchParams(rawQuery).get("SigAlg")).toBe(SIGNATURE_ALGORITHMS.RSA_SHA256);
  });

  test("the signature verifies over the exact query octets", () => {
    const signedOctets = parts.slice(0, 3).join("&");
    const signature = new URLSearchParams(rawQuery).get("Signature")!;
    expect(createVerify("RSA-SHA256").update(signedOctets).verify(SP.certificate, signature, "base64")).toBe(true);
    expect(createVerify("RSA-SHA256").update(signedOctets).verify(ATTACKER.certificate, signature, "base64")).toBe(false);
  });

  test("carries no XML signature in the deflated request", () => {
    const xml = inflateRawSync(Buffer.from(new URLSearchParams(rawQuery).get("SAMLRequest")!, "base64")).toString("utf8");
    expect(xml).toContain(`ID="${message.id}"`);
    expect(xml).not.toContain("Signature");
  });

  test("without RelayState, SigAlg follows SAMLRequest", () => {
    const { message: bare } = prepareAuthnRequest(exampleConfig, { binding: "GET", destination: DESTINATION, signing: SP });
    expect(new URL(bare.url!).search.slice(1).split("&").map((p) => p.split("=")[0])).toEqual(["SAMLRequest", "SigAlg", "Signature"]);
  });
});

test("unsigned requests carry no signature", () => {
  const post = prepareAuthnRequest(exampleConfig, { binding: "POST", destination: DESTINATION });
  expect(post.signed).toBe(false);
  expect(post.xml).not.toContain("Signature");
  const get = prepareAuthnRequest(exampleConfig, { binding: "GET", destination: DESTINATION });
  expect(get.message.url).not.toContain("SigAlg");
});
