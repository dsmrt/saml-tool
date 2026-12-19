/**
 * Reads an IdP's published metadata the way an SP does: the entityID, the SSO
 * and SLO endpoints with their bindings, and every signing certificate (the
 * current one and, during a key rotation, the next: an SP trusts either).
 */
import { X509Certificate } from "node:crypto";
import { existsSync } from "node:fs";
import { resolve } from "node:path";
import { BINDING_URI, Namespace, childElements, descendants, parseXml, toPem } from "./xml";

export interface IdpEndpoint {
  /** Binding URI, e.g. urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST */
  readonly binding: string;
  readonly location: string;
}

export interface IdpDescriptor {
  readonly entityId: string;
  readonly ssoEndpoints: readonly IdpEndpoint[];
  readonly sloEndpoints: readonly IdpEndpoint[];
  /** PEM of each `<KeyDescriptor>` with `use="signing"` or no `use`, in document order. */
  readonly signingCertificatesPem: readonly string[];
  readonly wantAuthnRequestsSigned: boolean;
}

/** saml-tool's binding names, as `authn -b` takes them. */
export type BindingName = "POST" | "GET";

export const bindingUri = (binding: BindingName): string =>
  binding === "POST" ? BINDING_URI.POST : BINDING_URI.REDIRECT;

const endpoints = (descriptor: Element, localName: string): IdpEndpoint[] =>
  childElements(descriptor, Namespace.METADATA, localName)
    .map((element) => ({
      binding: element.getAttribute("Binding") ?? "",
      location: element.getAttribute("Location") ?? "",
    }))
    .filter((endpoint) => endpoint.binding !== "" && endpoint.location !== "");

/** Finds the EntityDescriptor that describes an IdP: the root, or one inside an EntitiesDescriptor. */
function idpEntity(root: Element): { entity: Element; idp: Element } {
  if (root.namespaceURI !== Namespace.METADATA) {
    throw new Error(
      `IdP metadata root <${root.nodeName}> is in namespace "${root.namespaceURI ?? ""}", expected "${Namespace.METADATA}"`,
    );
  }
  const entities =
    root.localName === "EntityDescriptor"
      ? [root]
      : root.localName === "EntitiesDescriptor"
        ? descendants(root, Namespace.METADATA, "EntityDescriptor")
        : [];
  if (entities.length === 0) throw new Error(`IdP metadata has no <md:EntityDescriptor> (root is <${root.nodeName}>)`);
  for (const entity of entities) {
    const [idp] = childElements(entity, Namespace.METADATA, "IDPSSODescriptor");
    if (idp) return { entity, idp };
  }
  throw new Error("IdP metadata has no <md:IDPSSODescriptor>");
}

export function parseIdpMetadata(xml: string): IdpDescriptor {
  const document = parseXml(xml);
  const { entity, idp } = idpEntity(document.documentElement);

  const entityId = entity.getAttribute("entityID");
  if (!entityId) throw new Error("IdP metadata has no entityID");

  const signingCertificatesPem = childElements(idp, Namespace.METADATA, "KeyDescriptor")
    .filter((key) => (key.getAttribute("use") || "signing") === "signing")
    .flatMap((key) => descendants(key, Namespace.DSIG, "X509Certificate"))
    .map((certificate) => certificate.textContent ?? "")
    .filter((text) => text.trim() !== "")
    .map(toPem);

  return {
    entityId,
    ssoEndpoints: endpoints(idp, "SingleSignOnService"),
    sloEndpoints: endpoints(idp, "SingleLogoutService"),
    signingCertificatesPem,
    wantAuthnRequestsSigned: idp.getAttribute("WantAuthnRequestsSigned") === "true",
  };
}

/** The endpoint for `binding`, or undefined when the IdP doesn't advertise one. */
export function endpointFor(available: readonly IdpEndpoint[], binding: BindingName): IdpEndpoint | undefined {
  const wanted = bindingUri(binding);
  return available.find((endpoint) => endpoint.binding === wanted);
}

/** Fetches metadata from an http(s) URL, or reads it from a file. */
export async function readIdpMetadataSource(source: string): Promise<string> {
  if (/^https?:\/\//i.test(source)) {
    const response = await fetch(source, { headers: { Accept: "application/samlmetadata+xml, application/xml, text/xml" } });
    const body = await response.text();
    if (!response.ok) throw new Error(`GET ${source} returned ${response.status}: ${body.slice(0, 500)}`);
    return body;
  }
  const path = resolve(source);
  if (!existsSync(path)) throw new Error(`IdP metadata file not found: ${path}`);
  return Bun.file(path).text();
}

/** Reads and parses IdP metadata from a URL or file. */
export async function loadIdpMetadata(source: string): Promise<IdpDescriptor> {
  const xml = await readIdpMetadataSource(source);
  try {
    return parseIdpMetadata(xml);
  } catch (error) {
    throw new Error(`${source}: ${(error as Error).message}`);
  }
}

/** A short human-readable summary, as `metadata inspect` prints it. */
export function describeIdp(idp: IdpDescriptor): string {
  const list = (items: readonly IdpEndpoint[]) =>
    items.length === 0 ? "    (none)" : items.map((e) => `    ${e.binding.replace(/^.*:/, "")}  ${e.location}`).join("\n");
  return [
    `entityID: ${idp.entityId}`,
    `WantAuthnRequestsSigned: ${idp.wantAuthnRequestsSigned}`,
    `SSO endpoints:\n${list(idp.ssoEndpoints)}`,
    `SLO endpoints:\n${list(idp.sloEndpoints)}`,
    `Signing certificates: ${idp.signingCertificatesPem.length}`,
    ...idp.signingCertificatesPem.map((pem, i) => {
      try {
        const cert = new X509Certificate(pem);
        return `  [${i}] subject=${cert.subject.replace(/\n/g, ", ")}  notAfter=${cert.validTo}  sha256=${cert.fingerprint256}`;
      } catch {
        return `  [${i}] (unparseable certificate)`;
      }
    }),
  ].join("\n");
}
