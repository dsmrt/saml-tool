/**
 * Responses for the verifier's positive and negative controls, built by
 * saml-tool's own IdP side (lib/saml-response-lib.ts), plus a raw signer for
 * signatures that side would never make (SHA-1, XPath transforms, …).
 */
import { SignedXml } from "xml-crypto";
import type { SAMLResponseConfig } from "../../lib/response-config";
import { buildAndSignResponse } from "../../lib/saml-response-lib";
import { DIGEST_ALGORITHMS, SIGNATURE_ALGORITHMS, TRANSFORMS, withSha384 } from "../../lib/xml-signature";
import { IDP } from "./keys";

export const IDP_ENTITY_ID = "https://idp.test/saml";
export const SP_ENTITY_ID = "http://localhost:3000/metadata";
export const ACS_URL = "http://localhost:3000/receive";
export const REQUEST_ID = "_authn_request_1";

export function responseConfig(overrides: Partial<SAMLResponseConfig> = {}): SAMLResponseConfig {
  return {
    idp: { entityId: IDP_ENTITY_ID, certificate: IDP.certificate, privateKey: IDP.privateKey },
    sp: { entityId: SP_ENTITY_ID, assertionConsumerServiceURL: ACS_URL },
    subject: { nameId: "ada@example.com" },
    attributes: { email: "ada@example.com", groups: ["users", "admins"] },
    session: { sessionIndex: "_session_1" },
    signing: { signResponse: true, signAssertion: false },
    inResponseTo: REQUEST_ID,
    ...overrides,
  };
}

/** A Response signed by saml-tool's IdP side: the Response only, as many IdPs sign. */
export function signedResponse(overrides: Partial<SAMLResponseConfig> = {}, ids = { responseId: "_resp_1", assertionId: "_assn_1" }) {
  return buildAndSignResponse(responseConfig(overrides), ids).xml;
}

/** The same Response, unsigned. */
export function unsignedResponse(overrides: Partial<SAMLResponseConfig> = {}) {
  return signedResponse({ ...overrides, signing: { signResponse: false, signAssertion: false } });
}

export interface RawSignOptions {
  /** Local name of the element to sign; it must carry `id`. */
  element: "Response" | "Assertion";
  id: string;
  privateKey?: string;
  certificate?: string;
  signatureAlgorithm?: string;
  digestAlgorithm?: string;
  transforms?: string[];
  /** Reference URI (default `#<id>`). */
  uri?: string;
}

/** Signs `element` in `xml` with whatever algorithms the test asks for. */
export function rawSign(xml: string, options: RawSignOptions): string {
  const select = `//*[local-name(.)='${options.element}' and @ID='${options.id}']`;
  const signer = withSha384(
    new SignedXml({
      privateKey: options.privateKey ?? IDP.privateKey,
      publicCert: options.certificate ?? IDP.certificate,
      signatureAlgorithm: (options.signatureAlgorithm ?? SIGNATURE_ALGORITHMS.RSA_SHA256) as never,
      canonicalizationAlgorithm: TRANSFORMS.EXC_C14N as never,
    }),
  );
  signer.addReference({
    xpath: select,
    transforms: (options.transforms ?? [TRANSFORMS.ENVELOPED, TRANSFORMS.EXC_C14N]) as never,
    digestAlgorithm: (options.digestAlgorithm ?? DIGEST_ALGORITHMS.SHA256) as never,
    uri: options.uri ?? `#${options.id}`,
  });
  signer.computeSignature(xml, {
    prefix: "ds",
    location: { reference: `${select}/*[local-name(.)='Issuer']`, action: "after" },
  });
  return signer.getSignedXml();
}
