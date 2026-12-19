import { describe, expect, test } from "bun:test";
import { buildIdpMetadata } from "./metadata-lib";
import { endpointFor, loadIdpMetadata, parseIdpMetadata } from "./idp-metadata";
import { IDP, IDP_NEXT, SP } from "../test/fixtures/keys";
import { BINDING_URI } from "./xml";

const metadata = buildIdpMetadata({
  entityId: "https://idp.test/saml",
  ssoUrl: "https://idp.test/saml/app_1/login",
  sloUrl: "https://idp.test/saml/app_1/logout",
  wantAuthnRequestsSigned: true,
  keys: [
    { use: "signing", certificate: IDP.certificate },
    { use: "encryption", certificate: SP.certificate },
    { certificate: IDP_NEXT.certificate }, // no `use`: signing and encryption
  ],
});

const normalise = (pem: string) => pem.replace(/\s+/g, "");

describe("parseIdpMetadata", () => {
  test("reads the entityID, both endpoints' bindings, and every signing certificate", () => {
    const idp = parseIdpMetadata(metadata);
    expect(idp.entityId).toBe("https://idp.test/saml");
    expect(idp.wantAuthnRequestsSigned).toBe(true);
    expect(idp.ssoEndpoints).toEqual([
      { binding: BINDING_URI.POST, location: "https://idp.test/saml/app_1/login" },
      { binding: BINDING_URI.REDIRECT, location: "https://idp.test/saml/app_1/login" },
    ]);
    expect(idp.sloEndpoints.map((e) => e.location)).toEqual([
      "https://idp.test/saml/app_1/logout",
      "https://idp.test/saml/app_1/logout",
    ]);
    expect(idp.signingCertificatesPem.map(normalise)).toEqual([normalise(IDP.certificate), normalise(IDP_NEXT.certificate)]);
  });

  test("picks the endpoint for a binding", () => {
    const idp = parseIdpMetadata(
      metadata.replace(
        /<md:SingleSignOnService Binding="[^"]*HTTP-Redirect" Location="[^"]*"/,
        `<md:SingleSignOnService Binding="${BINDING_URI.REDIRECT}" Location="https://idp.test/redirect"`,
      ),
    );
    expect(endpointFor(idp.ssoEndpoints, "GET")?.location).toBe("https://idp.test/redirect");
    expect(endpointFor(idp.ssoEndpoints, "POST")?.location).toBe("https://idp.test/saml/app_1/login");
    expect(endpointFor([], "POST")).toBeUndefined();
  });

  test("finds the IdP inside an EntitiesDescriptor", () => {
    const body = metadata.replace(/^<\?xml[^>]*\?>\s*/, "");
    const wrapped = `<md:EntitiesDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata">${body}</md:EntitiesDescriptor>`;
    expect(parseIdpMetadata(wrapped).entityId).toBe("https://idp.test/saml");
  });

  test("refuses a document outside the metadata namespace", () => {
    const wrong = metadata.replace('xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata"', 'xmlns:md="urn:example:not-metadata"');
    expect(() => parseIdpMetadata(wrong)).toThrow(/namespace/);
    expect(() => parseIdpMetadata("<html><body>Not found</body></html>")).toThrow(/namespace/);
  });

  test("refuses a document with no entityID", () => {
    expect(() => parseIdpMetadata(metadata.replace(/ entityID="[^"]*"/, ""))).toThrow(/entityID/);
  });

  test("refuses a DOCTYPE, and anything not well-formed", () => {
    const doctype = metadata.replace(/^<\?xml[^>]*\?>/, '<?xml version="1.0"?><!DOCTYPE x [<!ENTITY e SYSTEM "file:///etc/passwd">]>');
    expect(() => parseIdpMetadata(doctype)).toThrow(/DOCTYPE/);
    expect(() => parseIdpMetadata("not xml")).toThrow();
  });
});

describe("loadIdpMetadata", () => {
  test("reads a file", async () => {
    const path = `${process.env.TMPDIR ?? "/tmp"}/saml-tool-idp-md-${Date.now()}.xml`;
    await Bun.write(path, metadata);
    expect((await loadIdpMetadata(path)).entityId).toBe("https://idp.test/saml");
  });

  test("fetches a URL, and reports a failing one", async () => {
    using server = Bun.serve({
      port: 0,
      fetch: (req) =>
        new URL(req.url).pathname === "/md"
          ? new Response(metadata, { headers: { "Content-Type": "application/xml" } })
          : new Response("nope", { status: 404 }),
    });
    expect((await loadIdpMetadata(`${server.url}md`)).entityId).toBe("https://idp.test/saml");
    await expect(loadIdpMetadata(`${server.url}missing`)).rejects.toThrow(/404/);
  });
});
