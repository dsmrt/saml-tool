/**
 * A SAML message on its way out, encoded for its binding: an auto-posting
 * form for HTTP-POST, a URL for HTTP-Redirect. The JSON form of this is what
 * `authn -o json` and `logout -o json` print.
 */
import { deflateRawSync } from "node:zlib";

export type Binding = "POST" | "GET";
export type SamlParameter = "SAMLRequest" | "SAMLResponse";

export interface OutgoingMessage {
  /** The message's ID: what the answer's InResponseTo must name. */
  readonly id: string;
  readonly binding: Binding;
  readonly destination: string;
  /** HTTP-Redirect: the URL to send the browser to. */
  readonly url?: string;
  /** HTTP-POST: the form fields to post to `destination`. */
  readonly form?: Readonly<Partial<Record<SamlParameter | "RelayState", string>>>;
}

/** Signs the exact octets of an HTTP-Redirect query. */
export interface QuerySigner {
  /** The SigAlg URI, e.g. http://www.w3.org/2001/04/xmldsig-more#rsa-sha256 */
  readonly sigAlg: string;
  /** The base64 signature over `octets`. */
  sign(octets: string): string;
}

export interface EncodeOptions {
  readonly id: string;
  readonly xml: string;
  readonly binding: Binding;
  readonly destination: string;
  readonly parameter: SamlParameter;
  readonly relayState?: string;
  /** HTTP-Redirect only: signs the query (saml-bindings §3.4.4.1). */
  readonly querySigner?: QuerySigner;
}

/** saml-bindings §3.4.4.1: deflate, base64; the query encodes it (once). */
export const deflateBase64 = (xml: string): string => deflateRawSync(Buffer.from(xml, "utf8")).toString("base64");

export function encodeOutgoing(options: EncodeOptions): OutgoingMessage {
  const { id, xml, binding, destination, parameter, relayState } = options;
  if (binding === "POST") {
    const form: Partial<Record<SamlParameter | "RelayState", string>> = {
      [parameter]: Buffer.from(xml, "utf8").toString("base64"),
    };
    if (relayState) form.RelayState = relayState;
    return { id, binding, destination, form };
  }

  // The signed octets are the query exactly as sent, in this order:
  // SAMLRequest|SAMLResponse, RelayState (if any), SigAlg.
  const pairs: [string, string][] = [[parameter, deflateBase64(xml)]];
  if (relayState) pairs.push(["RelayState", relayState]);
  let query = pairs.map(([k, v]) => `${k}=${encodeURIComponent(v)}`).join("&");
  if (options.querySigner) {
    query += `&SigAlg=${encodeURIComponent(options.querySigner.sigAlg)}`;
    query += `&Signature=${encodeURIComponent(options.querySigner.sign(query))}`;
  }
  const url = new URL(destination);
  url.search = url.search ? `${url.search.slice(1)}&${query}` : query;
  return { id, binding, destination, url: url.toString() };
}

const escapeHtml = (value: string) =>
  value.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");

/** An auto-submitting page that posts `message.form` to its destination. */
export function autoPostHtml(message: OutgoingMessage, title = "Posting SAML message"): string {
  const inputs = Object.entries(message.form ?? {})
    .map(([name, value]) => `    <input type="hidden" name="${name}" value="${escapeHtml(value!)}" />`)
    .join("\n");
  return `<!DOCTYPE html>
<html>
<head>
  <meta charset="UTF-8">
  <title>${escapeHtml(title)}</title>
</head>
<body onload="document.forms[0].submit()">
  <noscript><p>JavaScript is disabled. Click the button below to continue.</p></noscript>
  <form method="POST" action="${escapeHtml(message.destination)}">
${inputs}
    <noscript><button type="submit">Continue</button></noscript>
  </form>
</body>
</html>`;
}
