/**
 * Shared XML namespaces and a parser that refuses what an SP must never parse.
 */
import { DOMParser } from "@xmldom/xmldom";

/** SAML 2.0 / XML-DSig namespace URIs, per OASIS saml-core-2.0-os. */
export const Namespace = {
  PROTOCOL: "urn:oasis:names:tc:SAML:2.0:protocol",
  ASSERTION: "urn:oasis:names:tc:SAML:2.0:assertion",
  METADATA: "urn:oasis:names:tc:SAML:2.0:metadata",
  DSIG: "http://www.w3.org/2000/09/xmldsig#",
} as const;

export const BINDING_URI = {
  POST: "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST",
  REDIRECT: "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect",
} as const;

export class UnsafeXmlError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "UnsafeXmlError";
  }
}

/**
 * Throws if the document carries a DOCTYPE or an entity declaration. SAML has
 * no use for either, and they are how XXE and entity expansion (billion
 * laughs) get in, so refuse them before any parser sees the document.
 */
export function assertNoDoctype(xml: string): void {
  if (/<!DOCTYPE/i.test(xml)) throw new UnsafeXmlError("the document has a DOCTYPE, which SAML never needs (XXE, entity expansion)");
  if (/<!ENTITY/i.test(xml)) throw new UnsafeXmlError("the document declares an entity, which SAML never needs (XXE, entity expansion)");
}

/** Parses `xml` strictly: no DOCTYPE, and any well-formedness error throws. */
export function parseXml(xml: string): Document {
  assertNoDoctype(xml);
  const document = new DOMParser({
    onError: (level, message) => {
      if (level !== "warning") throw new Error(`XML is not well-formed: ${message}`);
    },
  }).parseFromString(xml, "text/xml");
  if (!document.documentElement) throw new Error("XML has no root element");
  return document as unknown as Document;
}

/** Element children of `parent` with the given namespace and local name. */
export function childElements(parent: Element, namespaceUri: string, localName: string): Element[] {
  return Array.from(parent.childNodes).filter(
    (node): node is Element =>
      node.nodeType === 1 && (node as Element).localName === localName && (node as Element).namespaceURI === namespaceUri,
  );
}

/** Element children of `parent` with the given local name, in any namespace. */
export function childElementsByLocalName(parent: Element, localName: string): Element[] {
  return Array.from(parent.childNodes).filter(
    (node): node is Element => node.nodeType === 1 && (node as Element).localName === localName,
  );
}

/** Descendant elements of `root` with the given namespace and local name. */
export function descendants(root: Element | Document, namespaceUri: string, localName: string): Element[] {
  return Array.from(root.getElementsByTagNameNS(namespaceUri, localName));
}

/** Wraps bare base64 DER in PEM armour, which is how metadata and KeyInfo carry a certificate. */
export function toPem(base64Der: string): string {
  const body = base64Der
    .replace(/\s+/g, "")
    .replace(/(.{64})/g, "$1\n")
    .trimEnd();
  return `-----BEGIN CERTIFICATE-----\n${body}\n-----END CERTIFICATE-----\n`;
}
