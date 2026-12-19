/**
 * Signing what the SP sends, for IdPs that want signed requests
 * (`WantAuthnRequestsSigned`).
 *
 *  - HTTP-POST: an enveloped XML signature on the message root: exclusive
 *    c14n, RSA-SHA256, `Reference URI="#<ID>"`, placed right after `Issuer`
 *    where the schema puts it.
 *  - HTTP-Redirect: no XML signature (the binding drops it); `SigAlg` and
 *    `Signature` over the query instead (saml-bindings §3.4.4.1).
 */
import { createSign } from "node:crypto";
import { SignedXml } from "xml-crypto";
import type { QuerySigner } from "./outgoing";
import { DIGEST_ALGORITHMS, SIGNATURE_ALGORITHMS, TRANSFORMS } from "./xml-signature";

export interface SigningKey {
  readonly certificate: string;
  readonly privateKey: string;
}

/** Signs the root element of `xml` (it must carry `id` and a child `Issuer`). */
export function signRootEnveloped(xml: string, id: string, key: SigningKey): string {
  const select = `/*[@ID='${id}']`;
  const signer = new SignedXml({
    privateKey: key.privateKey,
    publicCert: key.certificate,
    signatureAlgorithm: SIGNATURE_ALGORITHMS.RSA_SHA256 as never,
    canonicalizationAlgorithm: TRANSFORMS.EXC_C14N as never,
    getKeyInfoContent: SignedXml.getKeyInfoContent,
  });
  signer.addReference({
    xpath: select,
    transforms: [TRANSFORMS.ENVELOPED, TRANSFORMS.EXC_C14N] as never,
    digestAlgorithm: DIGEST_ALGORITHMS.SHA256 as never,
    uri: `#${id}`,
  });
  signer.computeSignature(xml, {
    prefix: "ds",
    location: { reference: `${select}/*[local-name(.)='Issuer']`, action: "after" },
  });
  return signer.getSignedXml();
}

/** RSA-SHA256 over the exact query octets, for HTTP-Redirect. */
export function redirectQuerySigner(key: Pick<SigningKey, "privateKey">): QuerySigner {
  return {
    sigAlg: SIGNATURE_ALGORITHMS.RSA_SHA256,
    sign: (octets) => createSign("RSA-SHA256").update(octets, "utf8").sign(key.privateKey, "base64"),
  };
}
