/**
 * Strict verification of the enveloped XML signature on one SAML element.
 *
 * An SP may only trust what a signature covers, so this accepts exactly the
 * shape SAML uses (saml-core §5.4) and nothing looser:
 *
 *  - one `<ds:Signature>`, a direct child of the signed element;
 *  - one `<ds:Reference>`, whose URI is `#` + that element's own ID, an ID no
 *    other element in the document carries;
 *  - transforms: enveloped-signature, then exclusive c14n, and nothing else
 *    (an XPath transform could select anything);
 *  - exclusive c14n for SignedInfo;
 *  - RSA-SHA256/384/512 over SHA-256/384/512 digests; never SHA-1;
 *  - verified against pinned certificates only, never a KeyInfo in the message.
 *
 * Together these make signature wrapping (XSW) fail: whatever an attacker moves
 * or duplicates, the element the caller goes on to read is the element whose
 * own ID the verified signature names.
 */
import { createHash, createVerify, createSign } from "node:crypto";
import { SignedXml } from "xml-crypto";
import { Namespace, childElements, descendants } from "./xml";

export const SIGNATURE_ALGORITHMS = {
  RSA_SHA256: "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256",
  RSA_SHA384: "http://www.w3.org/2001/04/xmldsig-more#rsa-sha384",
  RSA_SHA512: "http://www.w3.org/2001/04/xmldsig-more#rsa-sha512",
} as const;

export const DIGEST_ALGORITHMS = {
  SHA256: "http://www.w3.org/2001/04/xmlenc#sha256",
  SHA384: "http://www.w3.org/2001/04/xmldsig-more#sha384",
  SHA512: "http://www.w3.org/2001/04/xmlenc#sha512",
} as const;

export const TRANSFORMS = {
  ENVELOPED: "http://www.w3.org/2000/09/xmldsig#enveloped-signature",
  EXC_C14N: "http://www.w3.org/2001/10/xml-exc-c14n#",
} as const;

const ALLOWED_SIGNATURE = new Set<string>(Object.values(SIGNATURE_ALGORITHMS));
const ALLOWED_DIGEST = new Set<string>(Object.values(DIGEST_ALGORITHMS));

/** The same URIs a SHA-1 signature carries, named so a refusal says why. */
const SHA1_URIS = new Set([
  "http://www.w3.org/2000/09/xmldsig#rsa-sha1",
  "http://www.w3.org/2000/09/xmldsig#sha1",
  "http://www.w3.org/2000/09/xmldsig#dsa-sha1",
  "http://www.w3.org/2000/09/xmldsig#hmac-sha1",
]);

// xml-crypto has no SHA-384; these fill the gap so 384 verifies like 256/512.
class Sha384 {
  getHash = (xml: string) => createHash("sha384").update(xml, "utf8").digest("base64");
  getAlgorithmName = () => DIGEST_ALGORITHMS.SHA384;
}
class RsaSha384 {
  getSignature = (signedInfo: string, privateKey: string) =>
    createSign("RSA-SHA384").update(signedInfo).sign(privateKey, "base64");
  verifySignature = (material: string, key: string, signatureValue: string) =>
    createVerify("RSA-SHA384").update(material).verify(key, signatureValue, "base64");
  getAlgorithmName = () => SIGNATURE_ALGORITHMS.RSA_SHA384;
}

/** Registers SHA-384 on a SignedXml, for signing or verifying. */
export function withSha384(signedXml: SignedXml): SignedXml {
  (signedXml.HashAlgorithms as Record<string, unknown>)[DIGEST_ALGORITHMS.SHA384] = Sha384;
  (signedXml.SignatureAlgorithms as Record<string, unknown>)[SIGNATURE_ALGORITHMS.RSA_SHA384] = RsaSha384;
  return signedXml;
}

export type SignatureResult =
  /** The element carries no signature of its own. */
  | { readonly status: "absent" }
  /** Its signature verifies against `certificateIndex` of the pinned certificates. */
  | { readonly status: "valid"; readonly certificateIndex: number; readonly signatureAlgorithm: string }
  /** It carries a signature, but one this SP won't trust. */
  | { readonly status: "invalid"; readonly reason: string };

const algorithm = (parent: Element | undefined, localName: string): string =>
  (parent && childElements(parent, Namespace.DSIG, localName)[0]?.getAttribute("Algorithm")) || "";

const sha1Note = (uri: string) => (SHA1_URIS.has(uri) ? " (SHA-1 is refused)" : "");

/** Every element in `document` whose ID attribute (ID, Id or id, as xml-crypto resolves them) is `id`. */
function elementsWithId(document: Document, id: string): Element[] {
  return Array.from(document.getElementsByTagName("*")).filter((element) =>
    ["ID", "Id", "id"].some((name) => element.getAttribute(name) === id),
  );
}

/**
 * Checks the shape of `element`'s own signature, then verifies it with each of
 * `certificates` (PEM) in turn. `xml` must be the exact text `document` was
 * parsed from: the digest is over its canonical form.
 */
export function verifyElementSignature(
  xml: string,
  document: Document,
  element: Element,
  certificates: readonly string[],
): SignatureResult {
  const signatures = childElements(element, Namespace.DSIG, "Signature");
  if (signatures.length === 0) return { status: "absent" };
  const invalid = (reason: string): SignatureResult => ({ status: "invalid", reason });
  const where = `<${element.nodeName}>`;
  if (signatures.length > 1) return invalid(`${where} carries ${signatures.length} signatures, expected one`);
  const signature = signatures[0]!;

  const signedInfos = childElements(signature, Namespace.DSIG, "SignedInfo");
  if (signedInfos.length !== 1) return invalid(`the signature has ${signedInfos.length} SignedInfo elements, expected one`);
  const signedInfo = signedInfos[0]!;

  const c14n = algorithm(signedInfo, "CanonicalizationMethod");
  if (c14n !== TRANSFORMS.EXC_C14N) return invalid(`CanonicalizationMethod is "${c14n}", expected exclusive c14n`);

  const signatureAlgorithm = algorithm(signedInfo, "SignatureMethod");
  if (!ALLOWED_SIGNATURE.has(signatureAlgorithm)) {
    return invalid(`SignatureMethod "${signatureAlgorithm}" is not RSA-SHA256/384/512${sha1Note(signatureAlgorithm)}`);
  }

  const references = childElements(signedInfo, Namespace.DSIG, "Reference");
  if (references.length !== 1) return invalid(`the signature has ${references.length} References, expected one`);
  const reference = references[0]!;

  const id = element.getAttribute("ID");
  if (!id) return invalid(`${where} has no ID for its signature to reference`);
  const uri = reference.getAttribute("URI") ?? "";
  if (uri !== `#${id}`) return invalid(`the signature's Reference URI is "${uri}", not ${where}'s own ID "#${id}"`);
  const sharing = elementsWithId(document, id);
  if (sharing.length !== 1) return invalid(`${sharing.length} elements carry ID "${id}" (duplicate IDs are refused)`);

  const [transformsElement] = childElements(reference, Namespace.DSIG, "Transforms");
  const transforms = transformsElement
    ? childElements(transformsElement, Namespace.DSIG, "Transform").map((t) => t.getAttribute("Algorithm") ?? "")
    : [];
  const expected = [TRANSFORMS.ENVELOPED, TRANSFORMS.EXC_C14N];
  if (transforms.length !== expected.length || transforms.some((t, i) => t !== expected[i])) {
    return invalid(`transforms are [${transforms.join(", ")}], expected exactly [enveloped-signature, exclusive c14n]`);
  }

  const digest = algorithm(reference, "DigestMethod");
  if (!ALLOWED_DIGEST.has(digest)) return invalid(`DigestMethod "${digest}" is not SHA-256/384/512${sha1Note(digest)}`);

  if (certificates.length === 0) return invalid("there is no pinned IdP certificate to verify it with");

  let lastError = "";
  for (const [index, certificate] of certificates.entries()) {
    const verifier = withSha384(new SignedXml({ publicCert: certificate, getCertFromKeyInfo: () => null }));
    try {
      verifier.loadSignature(signature);
      if (verifier.checkSignature(xml)) return { status: "valid", certificateIndex: index, signatureAlgorithm };
    } catch (error) {
      lastError = (error as Error).message;
    }
  }
  return invalid(
    `the signature verifies against none of the ${certificates.length} pinned certificate(s)${lastError ? `: ${lastError}` : ""}`,
  );
}

/** `<ds:Signature>` elements anywhere in `document` other than the given parents' own. */
export function straySignatures(document: Document, parents: readonly Element[]): Element[] {
  return descendants(document, Namespace.DSIG, "Signature").filter(
    (signature) => !parents.some((parent) => signature.parentNode === parent),
  );
}
