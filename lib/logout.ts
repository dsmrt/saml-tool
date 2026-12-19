/**
 * Single Logout on the SP side (saml-core §3.7, saml-bindings §3.4–3.5):
 * building the SP's LogoutRequest and LogoutResponse, and verifying the IdP's.
 *
 * Check ids are stable, like the Response verifier's.
 */
import { createVerify } from "node:crypto";
import { CheckList, type Check } from "./sp-verifier";
import { Namespace, UnsafeXmlError, childElements, parseXml } from "./xml";
import type { RequestState } from "./request-tracker";
import { SIGNATURE_ALGORITHMS, verifyElementSignature, type SignatureResult } from "./xml-signature";

export type LogoutCheckId =
  | "xml-safety"
  | "logout-root-element"
  | "logout-signature"
  | "logout-issuer"
  | "logout-destination"
  | "logout-freshness"
  | "logout-replay"
  | "logout-in-response-to"
  | "logout-status";

const ORDER: readonly LogoutCheckId[] = [
  "xml-safety",
  "logout-root-element",
  "logout-signature",
  "logout-issuer",
  "logout-destination",
  "logout-freshness",
  "logout-replay",
  "logout-in-response-to",
  "logout-status",
];

export const SUCCESS_STATUS = "urn:oasis:names:tc:SAML:2.0:status:Success";

const escapeXml = (value: string) =>
  value.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;").replace(/'/g, "&apos;");

// ------------------------------------------------------------------ building

export interface LogoutRequestOptions {
  readonly id: string;
  readonly issuer: string;
  readonly destination: string;
  readonly nameId: string;
  readonly nameIdFormat?: string;
  readonly sessionIndex?: string;
  readonly issueInstant?: Date;
}

/** A `<samlp:LogoutRequest>` as an SP sends it. */
export function buildLogoutRequest(options: LogoutRequestOptions): string {
  const format = options.nameIdFormat ? ` Format="${escapeXml(options.nameIdFormat)}"` : "";
  const sessionIndex = options.sessionIndex ? `<samlp:SessionIndex>${escapeXml(options.sessionIndex)}</samlp:SessionIndex>` : "";
  return (
    `<samlp:LogoutRequest xmlns:samlp="${Namespace.PROTOCOL}" xmlns:saml="${Namespace.ASSERTION}" ID="${escapeXml(options.id)}" Version="2.0" ` +
    `IssueInstant="${(options.issueInstant ?? new Date()).toISOString()}" Destination="${escapeXml(options.destination)}">` +
    `<saml:Issuer>${escapeXml(options.issuer)}</saml:Issuer>` +
    `<saml:NameID${format}>${escapeXml(options.nameId)}</saml:NameID>` +
    sessionIndex +
    `</samlp:LogoutRequest>`
  );
}

export interface LogoutResponseOptions {
  readonly id: string;
  readonly issuer: string;
  readonly destination: string;
  readonly inResponseTo: string;
  readonly statusCode?: string;
  readonly issueInstant?: Date;
}

/** A `<samlp:LogoutResponse>` answering a LogoutRequest. */
export function buildLogoutResponse(options: LogoutResponseOptions): string {
  return (
    `<samlp:LogoutResponse xmlns:samlp="${Namespace.PROTOCOL}" xmlns:saml="${Namespace.ASSERTION}" ID="${escapeXml(options.id)}" Version="2.0" ` +
    `IssueInstant="${(options.issueInstant ?? new Date()).toISOString()}" Destination="${escapeXml(options.destination)}" ` +
    `InResponseTo="${escapeXml(options.inResponseTo)}">` +
    `<saml:Issuer>${escapeXml(options.issuer)}</saml:Issuer>` +
    `<samlp:Status><samlp:StatusCode Value="${escapeXml(options.statusCode ?? SUCCESS_STATUS)}"/></samlp:Status>` +
    `</samlp:LogoutResponse>`
  );
}

// ------------------------------------------------- HTTP-Redirect signatures

const REDIRECT_ALGORITHMS: Record<string, string> = {
  [SIGNATURE_ALGORITHMS.RSA_SHA256]: "RSA-SHA256",
  [SIGNATURE_ALGORITHMS.RSA_SHA384]: "RSA-SHA384",
  [SIGNATURE_ALGORITHMS.RSA_SHA512]: "RSA-SHA512",
};

const SAML_QUERY_PARAMETERS = ["SAMLRequest", "SAMLResponse", "RelayState", "SigAlg", "Signature"] as const;

interface QuerySegment {
  /** The segment exactly as received, e.g. `SAMLRequest=fZJb...%3D`. */
  readonly raw: string;
  readonly name: string;
  /** The decoded value. */
  readonly value: string;
}

export interface RedirectQuery {
  /** SAMLRequest or SAMLResponse: the segment the signature covers and the message is read from. */
  readonly message?: QuerySegment;
  readonly relayState?: QuerySegment;
  readonly sigAlg?: QuerySegment;
  readonly signature?: QuerySegment;
  /** Why the query can't be trusted, when it can't. */
  readonly problem?: string;
}

const decode = (text: string) => {
  try {
    return decodeURIComponent(text.replace(/\+/g, " "));
  } catch {
    return text;
  }
};

/**
 * Splits an HTTP-Redirect query (as received, no leading `?`) into its SAML
 * parameters, so the signature is checked over, and the message read from,
 * the same segment. A SAML parameter whose *name* is percent-encoded
 * (`SAML%52equest`) is refused: a URL decoder reads it as `SAMLRequest`, but
 * it isn't the segment a signature over the raw query would cover.
 */
export function parseRedirectQuery(rawQuery: string): RedirectQuery {
  const segments = rawQuery
    .split("&")
    .filter((segment) => segment !== "")
    .map((raw) => {
      const eq = raw.indexOf("=");
      const rawName = eq === -1 ? raw : raw.slice(0, eq);
      return { raw, rawName, name: decode(rawName), value: decode(eq === -1 ? "" : raw.slice(eq + 1)) };
    });
  const known = (name: string) => (SAML_QUERY_PARAMETERS as readonly string[]).includes(name);

  const encoded = segments.find((segment) => known(segment.name) && segment.rawName !== segment.name);
  if (encoded) {
    return {
      problem: `the query parameter name "${encoded.rawName}" is percent-encoded and decodes to "${encoded.name}"; SAML parameter names must be sent literally, so this one is refused (a signature over the query would cover a different ${encoded.name} than the one read)`,
    };
  }
  for (const name of SAML_QUERY_PARAMETERS) {
    const count = segments.filter((segment) => segment.name === name).length;
    if (count > 1) return { problem: `${name} appears ${count} times in the query; it must appear once` };
  }
  const named = (name: string) => segments.find((segment) => segment.name === name);
  const request = named("SAMLRequest");
  const response = named("SAMLResponse");
  if (request && response) return { problem: "the query carries both SAMLRequest and SAMLResponse; it must carry one" };
  return { message: request ?? response, relayState: named("RelayState"), sigAlg: named("SigAlg"), signature: named("Signature") };
}

/**
 * Verifies an HTTP-Redirect message's `SigAlg`/`Signature` (saml-bindings
 * §3.4.4.1). `rawQuery` is the query string exactly as received (no leading
 * `?`): the signature is over its octets, not over re-encoded values.
 */
export function verifyRedirectSignature(rawQuery: string, certificates: readonly string[]): SignatureResult {
  const query = parseRedirectQuery(rawQuery);
  if (query.problem) return { status: "invalid", reason: query.problem };
  const { message, relayState, sigAlg, signature } = query;
  if (!signature && !sigAlg) return { status: "absent" };
  if (!signature || !sigAlg) {
    return { status: "invalid", reason: `the query has ${signature ? "Signature" : "SigAlg"} without ${signature ? "SigAlg" : "Signature"}` };
  }
  if (!message) return { status: "invalid", reason: "the query carries no SAMLRequest or SAMLResponse" };

  const algorithm = REDIRECT_ALGORITHMS[sigAlg.value];
  if (!algorithm) {
    return {
      status: "invalid",
      reason: `SigAlg "${sigAlg.value}" is not RSA-SHA256/384/512${/sha1/i.test(sigAlg.value) ? " (SHA-1 is refused)" : ""}`,
    };
  }
  if (certificates.length === 0) return { status: "invalid", reason: "there is no pinned IdP certificate to verify it with" };

  // saml-bindings §3.4.4.1: the signed octets are these segments as received, in this order.
  const octets = [message.raw, ...(relayState ? [relayState.raw] : []), sigAlg.raw].join("&");
  for (const [index, certificate] of certificates.entries()) {
    try {
      if (createVerify(algorithm).update(octets, "utf8").verify(certificate, signature.value, "base64")) {
        return { status: "valid", certificateIndex: index, signatureAlgorithm: sigAlg.value };
      }
    } catch {
      // try the next certificate
    }
  }
  return {
    status: "invalid",
    reason: `the query signature (${sigAlg.value.replace(/^.*#/, "")}) over "${message.name}${relayState ? "&RelayState" : ""}&SigAlg" verifies against none of the ${certificates.length} pinned certificate(s): signed with another key, or the query was changed after signing`,
  };
}

// ---------------------------------------------------------------- verifying

export interface LogoutExpectations {
  /** The IdP's entityID, from its metadata; the message's Issuer must be it. Omit to skip the check. */
  readonly idpEntityId?: string;
  /** The IdP's signing certificates (PEM), from its metadata. */
  readonly idpCertificates: readonly string[];
  /** The SP's SLO URL, which the message must be addressed to. */
  readonly sloUrl: string;
  /**
   * Whether the SP awaits an answer to the LogoutRequest with this ID. Omit
   * to skip the check (a headless caller that didn't say which ID it sent).
   */
  readonly awaiting?: (id: string) => boolean;
  /** Like `awaiting`, but says why an ID isn't awaited (already answered, or never sent). Takes precedence. */
  readonly requestState?: (id: string) => RequestState;
  /**
   * Records a signed LogoutRequest's ID until `expiresAt`, returning when it
   * was first seen if it already was (a replay). Omit to skip the check.
   */
  readonly seenRequest?: (id: string, expiresAt: number) => number | undefined;
  /** Evaluation instant (default: now). */
  readonly now?: Date;
  /** Allowed clock skew, in seconds (default 60). */
  readonly clockSkewSeconds?: number;
  /** How old IssueInstant may be, in seconds (default 300). */
  readonly maxAgeSeconds?: number;
  /**
   * For a message that arrived by HTTP-Redirect: the query exactly as received.
   * Its signature is over the query, not in the XML.
   */
  readonly rawQuery?: string;
}

export interface LogoutVerification {
  readonly outcome: "accepted" | "rejected";
  readonly kind?: "LogoutRequest" | "LogoutResponse";
  readonly checks: readonly Check<LogoutCheckId>[];
  readonly id?: string;
  readonly inResponseTo?: string;
  /** A LogoutRequest's subject. */
  readonly nameId?: string;
  readonly nameIdFormat?: string;
  readonly sessionIndexes?: readonly string[];
  readonly issuer?: string;
}

export function verifyLogoutMessage(xml: string, expected: LogoutExpectations): LogoutVerification {
  const checks = new CheckList<LogoutCheckId>();
  const done = (extra: Partial<LogoutVerification> = {}): LogoutVerification => ({
    outcome: checks.anyFailed ? "rejected" : "accepted",
    checks: checks.toChecks(ORDER),
    ...extra,
  });

  let document: Document;
  try {
    document = parseXml(xml);
    checks.pass("xml-safety", "no DOCTYPE or entity declarations; well-formed");
  } catch (error) {
    checks.fail("xml-safety", error instanceof UnsafeXmlError ? error.message : `not well-formed XML: ${(error as Error).message}`);
    return done();
  }

  const root = document.documentElement;
  const kind = root.localName;
  if (root.namespaceURI !== Namespace.PROTOCOL || (kind !== "LogoutRequest" && kind !== "LogoutResponse")) {
    checks.fail("logout-root-element", `root element is <${root.nodeName}> in "${root.namespaceURI}", expected a protocol LogoutRequest or LogoutResponse`);
    return done();
  }
  checks.pass("logout-root-element", `<${root.nodeName}>`);

  const id = root.getAttribute("ID") ?? "";
  const [issuerElement] = childElements(root, Namespace.ASSERTION, "Issuer");
  const issuer = issuerElement?.textContent?.trim() || undefined;

  // Signature: in the query for HTTP-Redirect (the binding drops any XML one), else on the root.
  if (expected.rawQuery !== undefined) {
    const result = verifyRedirectSignature(expected.rawQuery, expected.idpCertificates);
    if (result.status === "absent") checks.fail("logout-signature", "the HTTP-Redirect query carries no SigAlg/Signature: unsigned");
    else if (result.status === "invalid") checks.fail("logout-signature", `HTTP-Redirect query: ${result.reason}`);
    else checks.pass("logout-signature", `HTTP-Redirect query signed (${result.signatureAlgorithm.replace(/^.*#/, "")}) with certificate [${result.certificateIndex}]`);
  } else {
    const result = verifyElementSignature(xml, document, root, expected.idpCertificates);
    if (result.status === "absent") checks.fail("logout-signature", `no <ds:Signature> on the ${kind}: unsigned`);
    else if (result.status === "invalid") checks.fail("logout-signature", result.reason);
    else checks.pass("logout-signature", `${kind} signed (${result.signatureAlgorithm.replace(/^.*#/, "")}) with certificate [${result.certificateIndex}]`);
  }

  if (expected.idpEntityId === undefined) {
    checks.skip("logout-issuer", `not checked: Issuer="${issuer ?? ""}"`);
  } else if (issuer !== expected.idpEntityId) {
    checks.fail(
      "logout-issuer",
      issuer === undefined ? `the ${kind} has no <saml:Issuer>; expected "${expected.idpEntityId}"` : `Issuer="${issuer}", expected the IdP's entityID "${expected.idpEntityId}"`,
    );
  } else {
    checks.pass("logout-issuer", issuer);
  }

  const destination = root.getAttribute("Destination");
  if (destination !== expected.sloUrl) {
    checks.fail("logout-destination", `Destination="${destination ?? ""}", expected "${expected.sloUrl}"`);
  } else {
    checks.pass("logout-destination", destination);
  }

  // Freshness: IssueInstant recent, and a LogoutRequest's NotOnOrAfter not passed.
  const now = expected.now ?? new Date();
  const skewMs = (expected.clockSkewSeconds ?? 60) * 1000;
  const maxAgeMs = (expected.maxAgeSeconds ?? 300) * 1000;
  const rawIssueInstant = root.getAttribute("IssueInstant") || undefined;
  const rawNotOnOrAfter = kind === "LogoutRequest" ? root.getAttribute("NotOnOrAfter") || undefined : undefined;
  const issueInstant = parseInstant(rawIssueInstant);
  const notOnOrAfter = parseInstant(rawNotOnOrAfter);
  const stale: string[] = [];
  if (!issueInstant) {
    stale.push(`IssueInstant="${rawIssueInstant ?? ""}" is not a valid xs:dateTime`);
  } else if (issueInstant.getTime() - skewMs > now.getTime()) {
    stale.push(`IssueInstant=${issueInstant.toISOString()} is in the future (now=${now.toISOString()}, ${skewMs / 1000}s skew allowed)`);
  } else if (now.getTime() - issueInstant.getTime() > maxAgeMs + skewMs) {
    stale.push(`IssueInstant=${issueInstant.toISOString()} is ${Math.round((now.getTime() - issueInstant.getTime()) / 1000)}s old; at most ${maxAgeMs / 1000}s (+${skewMs / 1000}s skew) is accepted`);
  }
  if (rawNotOnOrAfter !== undefined && !notOnOrAfter) stale.push(`NotOnOrAfter="${rawNotOnOrAfter}" is not a valid xs:dateTime`);
  else if (notOnOrAfter && now.getTime() - skewMs >= notOnOrAfter.getTime()) {
    stale.push(`expired: NotOnOrAfter=${notOnOrAfter.toISOString()} is not after now=${now.toISOString()}`);
  }
  if (stale.length > 0) checks.fail("logout-freshness", stale.join("; "));
  else checks.pass("logout-freshness", `IssueInstant ${issueInstant!.toISOString()}${notOnOrAfter ? `, NotOnOrAfter ${notOnOrAfter.toISOString()}` : ""}`);

  if (kind === "LogoutRequest") {
    // Replay: a signed LogoutRequest's ID is seen once. An unsigned one isn't recorded,
    // so a forgery can't make the IdP's real request look like a replay.
    if (!expected.seenRequest) {
      checks.skip("logout-replay", "not checked");
    } else if (!checks.failed("logout-signature")) {
      const expiresAt = Math.max(notOnOrAfter?.getTime() ?? 0, (issueInstant?.getTime() ?? now.getTime()) + maxAgeMs + skewMs);
      const firstSeen = expected.seenRequest(id, expiresAt);
      if (firstSeen !== undefined) {
        checks.fail("logout-replay", `replay: LogoutRequest ID "${id}" was already received at ${new Date(firstSeen).toISOString()}`);
      } else {
        checks.pass("logout-replay", `first use of LogoutRequest "${id}"`);
      }
    } else {
      checks.skip("logout-replay", "not recorded: the signature didn't verify");
    }

    const [nameIdElement] = childElements(root, Namespace.ASSERTION, "NameID");
    const sessionIndexes = childElements(root, Namespace.PROTOCOL, "SessionIndex").map((e) => e.textContent?.trim() ?? "");
    return done({
      kind,
      id,
      issuer,
      nameId: nameIdElement?.textContent?.trim(),
      nameIdFormat: nameIdElement?.getAttribute("Format") || undefined,
      sessionIndexes,
    });
  }

  checks.skip("logout-replay", "LogoutResponses are bound by InResponseTo instead");
  const inResponseTo = root.getAttribute("InResponseTo") ?? "";
  const state = expected.requestState
    ? inResponseTo
      ? expected.requestState(inResponseTo)
      : ({ state: "unknown" } as const)
    : expected.awaiting
      ? inResponseTo && expected.awaiting(inResponseTo)
        ? ({ state: "awaiting", issuedAt: 0 } as const)
        : ({ state: "unknown" } as const)
      : undefined;
  if (!state) {
    checks.skip("logout-in-response-to", `not checked: InResponseTo="${inResponseTo}"`);
  } else if (!inResponseTo) {
    checks.fail("logout-in-response-to", "the LogoutResponse has no InResponseTo; it must name the LogoutRequest it answers");
  } else if (state.state === "answered") {
    checks.fail("logout-in-response-to", `replay: LogoutRequest "${inResponseTo}" was already answered at ${new Date(state.answeredAt).toISOString()}`);
  } else if (state.state === "unknown") {
    checks.fail("logout-in-response-to", `InResponseTo="${inResponseTo}" answers no LogoutRequest this SP sent (never sent by this receiver, or expired)`);
  } else {
    checks.pass("logout-in-response-to", inResponseTo);
  }
  const [status] = childElements(root, Namespace.PROTOCOL, "Status");
  const [code] = status ? childElements(status, Namespace.PROTOCOL, "StatusCode") : [];
  const value = code?.getAttribute("Value") ?? "";
  if (value !== SUCCESS_STATUS) {
    const [nested] = code ? childElements(code, Namespace.PROTOCOL, "StatusCode") : [];
    checks.fail("logout-status", `StatusCode/@Value="${value}", expected "${SUCCESS_STATUS}"${nested ? ` (second-level ${nested.getAttribute("Value")})` : ""}`);
  } else {
    checks.pass("logout-status", SUCCESS_STATUS);
  }
  return done({ kind, id, issuer, inResponseTo });
}

function parseInstant(raw: string | undefined): Date | undefined {
  if (!raw) return undefined;
  const time = Date.parse(raw);
  return Number.isNaN(time) ? undefined : new Date(time);
}
