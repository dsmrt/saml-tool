import { deflateRaw, inflateRawSync } from "node:zlib";
import { promisify } from "node:util";
import type { SAMLConfig } from "./saml-config";

const deflateRawAsync = promisify(deflateRaw);

export function generateRequestId(): string {
  return `_${crypto.randomUUID().replace(/-/g, "")}`;
}

export function generateTimestamp(): string {
  return new Date().toISOString();
}

export function buildAuthnRequest(config: SAMLConfig, requestId?: string): string {
  const id = requestId || generateRequestId();
  const issueInstant = generateTimestamp();

  const forceAuthn = config.request.forceAuthn ? ' ForceAuthn="true"' : "";
  const isPassive = config.request.isPassive ? ' IsPassive="true"' : "";
  const protocolBinding = config.request.protocolBinding || "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST";

  const authnRequest = `<?xml version="1.0" encoding="UTF-8"?>
<samlp:AuthnRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol"
                    xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"
                    ID="${id}"
                    Version="2.0"
                    IssueInstant="${issueInstant}"
                    Destination="${config.idp.ssoUrl}"
                    AssertionConsumerServiceURL="${config.sp.assertionConsumerServiceURL}"
                    ProtocolBinding="${protocolBinding}"${forceAuthn}${isPassive}>
  <saml:Issuer>${config.sp.entityId}</saml:Issuer>
  <samlp:NameIDPolicy Format="${config.sp.nameIDFormat || "urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified"}"
                      AllowCreate="true"/>
</samlp:AuthnRequest>`;

  return authnRequest;
}

/**
 * HTTP-Redirect binding (saml-bindings §3.4.4.1): DEFLATE, then base64.
 *
 * Returns the base64 only. URL-encoding is the query builder's job
 * (`URLSearchParams`), so encoding here too would encode the value twice.
 */
export async function encodeForRedirect(samlRequest: string): Promise<string> {
  const deflated = await deflateRawAsync(Buffer.from(samlRequest, "utf-8"));
  return deflated.toString("base64");
}

export function encodeForPost(samlRequest: string): string {
  // For HTTP-POST binding: just base64 encode
  return Buffer.from(samlRequest, "utf-8").toString("base64");
}

export function buildRedirectUrl(config: SAMLConfig, encodedRequest: string, relayState?: string): string {
  const url = new URL(config.idp.ssoUrl);
  url.searchParams.set("SAMLRequest", encodedRequest);

  if (relayState) {
    url.searchParams.set("RelayState", relayState);
  }

  return url.toString();
}

export function buildPostForm(config: SAMLConfig, encodedRequest: string, relayState?: string): string {
  const relayStateInput = relayState
    ? `<input type="hidden" name="RelayState" value="${relayState}" />`
    : "";

  return `<!DOCTYPE html>
<html>
<head>
  <meta charset="UTF-8">
  <title>SAML POST Binding</title>
</head>
<body onload="document.forms[0].submit()">
  <noscript>
    <p>JavaScript is disabled. Please click the button below to continue.</p>
  </noscript>
  <form method="POST" action="${config.idp.ssoUrl}">
    <input type="hidden" name="SAMLRequest" value="${encodedRequest}" />
    ${relayStateInput}
    <noscript>
      <button type="submit">Continue to Identity Provider</button>
    </noscript>
  </form>
</body>
</html>`;
}

export function decodeRequest(encodedRequest: string, binding: "POST" | "GET"): string {
  if (binding === "POST") {
    return Buffer.from(encodedRequest, "base64").toString("utf-8");
  }
  // HTTP-Redirect: the value as read from the query (already URL-decoded) -> base64 decode -> inflate
  return inflateRawSync(Buffer.from(encodedRequest, "base64")).toString("utf-8");
}
