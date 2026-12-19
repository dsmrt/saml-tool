/**
 * Turns whatever a script hands `saml-tool verify` into the message XML: raw
 * XML; a base64 SAMLResponse/SAMLRequest (deflated or not); a form body
 * (`SAMLResponse=…&RelayState=…`); or an HTTP-Redirect URL or query, whose
 * signature is over the query, so that is kept as received.
 */
import { inflateRawSync } from "node:zlib";
import { parseRedirectQuery } from "./logout";

export interface InboundMessage {
  readonly xml: string;
  /** HTTP-Redirect: the query exactly as received, for its SigAlg/Signature. */
  readonly rawQuery?: string;
  readonly relayState?: string;
}

const looksLikeXml = (text: string) => text.trimStart().startsWith("<");

/** base64 → XML, inflating when the binding deflated it (HTTP-Redirect). */
export function decodeSamlValue(value: string): { xml: string; deflated: boolean } {
  const bytes = Buffer.from(value.replace(/\s+/g, ""), "base64");
  const plain = bytes.toString("utf8");
  if (looksLikeXml(plain)) return { xml: plain, deflated: false };
  try {
    const inflated = inflateRawSync(bytes).toString("utf8");
    if (looksLikeXml(inflated)) return { xml: inflated, deflated: true };
  } catch {
    // not deflated either
  }
  throw new Error("the input is neither XML nor a base64 (optionally deflated) SAML message");
}

export function readInbound(input: string): InboundMessage {
  const text = input.trim();
  if (looksLikeXml(text)) return { xml: text };

  // A URL or a query/form body: name=value pairs.
  const query = /^https?:\/\//i.test(text) ? new URL(text).search.slice(1) : text;
  if (/(^|&)SAML(Request|Response)=/.test(query) || /(^|&)SAML%/i.test(query)) {
    // Read the message from the same segment its signature would cover; when the
    // query can't be trusted, fall back to a plain decode and let verification say why.
    const parsed = parseRedirectQuery(query);
    const params = new URLSearchParams(query);
    const value = parsed.message?.value ?? params.get("SAMLResponse") ?? params.get("SAMLRequest")!;
    const { xml, deflated } = decodeSamlValue(value);
    // An HTTP-Redirect message (deflated, or carrying SigAlg) is signed over its query.
    const redirect = deflated || parsed.problem !== undefined || /(^|&)(SigAlg|Signature)=/.test(query);
    return { xml, rawQuery: redirect ? query : undefined, relayState: parsed.relayState?.value ?? params.get("RelayState") ?? undefined };
  }
  return { xml: decodeSamlValue(text).xml };
}

/** Reads `--input <file|->`: a path, or stdin for `-`. */
export async function readInputSource(source: string): Promise<string> {
  if (source === "-") return await Bun.stdin.text();
  const file = Bun.file(source);
  if (!(await file.exists())) throw new Error(`input file not found: ${source}`);
  return file.text();
}
