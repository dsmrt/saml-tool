/**
 * Verifies a `<samlp:Response>` the way an SP must before it creates a
 * session, reporting every check as a row: `{ id, ok, detail }`.
 *
 * Check ids are stable (`signature-valid`, `audience-restriction`, ...), so a
 * failure reads the same wherever it's reported.
 *
 * Every field after the signature is read from the element the signature was
 * verified over: the root Response when it's signed, else its one Assertion.
 * With the strict signature shape in `xml-signature.ts`, that makes signature
 * wrapping fail rather than slip an unsigned assertion through.
 */
import { Namespace, UnsafeXmlError, childElements, childElementsByLocalName, parseXml } from "./xml";
import { straySignatures, verifyElementSignature, type SignatureResult } from "./xml-signature";

export type CheckId =
  | "xml-safety"
  | "response-root-element"
  | "response-namespace"
  | "signature-present"
  | "signature-valid"
  | "issuer"
  | "response-destination"
  | "response-in-response-to"
  | "status-success"
  | "assertion-present"
  | "assertion-namespace"
  | "subject-name-id"
  | "subject-confirmation"
  | "conditions-window"
  | "audience-restriction"
  | "authn-statement"
  | "authn-context-class-ref"
  | "attribute-structure"
  /** Added by the ServiceProvider, which remembers accepted Assertion IDs. */
  | "assertion-replay";

export interface Check<Id extends string = CheckId> {
  readonly id: Id;
  readonly ok: boolean;
  readonly detail: string;
  /** Set when the check didn't apply (it passes, but nothing was compared). */
  readonly skipped?: true;
}

export interface Subject {
  readonly nameId: string;
  readonly nameIdFormat: string;
  readonly sessionIndex: string;
  readonly authnContextClassRef: string;
}

export interface ResponseVerification {
  readonly outcome: "accepted" | "rejected";
  readonly checks: readonly Check[];
  /** What the IdP asserted, when the assertion could be read. */
  readonly subject?: Subject;
  readonly attributes?: Readonly<Record<string, readonly string[]>>;
  /** The Response's own ID and InResponseTo, when it parsed. */
  readonly responseId?: string;
  readonly inResponseTo?: string;
  /** Which element the signature covered. */
  readonly signedElement?: "Response" | "Assertion";
  /** The verified Assertion's ID, and until when it may be used (its earliest NotOnOrAfter). */
  readonly assertionId?: string;
  readonly assertionExpiresAt?: Date;
}

export interface ResponseExpectations {
  /** The IdP's entityID, from its metadata. */
  readonly idpEntityId: string;
  /** The IdP's signing certificates (PEM), from its metadata. Any one may sign. */
  readonly idpCertificates: readonly string[];
  /** The SP's entityID; must be in AudienceRestriction. */
  readonly audience: string;
  /** The SP's ACS URL; must be the Destination and SubjectConfirmationData/@Recipient. */
  readonly acsUrl: string;
  /** ID of the AuthnRequest this answers. Omit for IdP-initiated sign-on, which skips the check. */
  readonly inResponseTo?: string;
  /** Evaluation instant (default: now). */
  readonly now?: Date;
  /** Allowed clock skew for time checks, in seconds (default 60). */
  readonly clockSkewSeconds?: number;
}

const SUCCESS_STATUS = "urn:oasis:names:tc:SAML:2.0:status:Success";
const BEARER_METHOD = "urn:oasis:names:tc:SAML:2.0:cm:bearer";

const ORDER: readonly CheckId[] = [
  "xml-safety",
  "response-root-element",
  "response-namespace",
  "signature-present",
  "signature-valid",
  "issuer",
  "response-destination",
  "response-in-response-to",
  "status-success",
  "assertion-present",
  "assertion-namespace",
  "subject-name-id",
  "subject-confirmation",
  "conditions-window",
  "audience-restriction",
  "authn-statement",
  "authn-context-class-ref",
  "attribute-structure",
];

/** Collects pass/fail notes per check id, then folds them into one row per id. */
export class CheckList<Id extends string> {
  private readonly rows = new Map<Id, { failures: string[]; passes: string[]; skipped?: string }>();

  private row(id: Id) {
    let row = this.rows.get(id);
    if (!row) this.rows.set(id, (row = { failures: [], passes: [] }));
    return row;
  }
  fail(id: Id, detail: string): void {
    this.row(id).failures.push(detail);
  }
  pass(id: Id, detail: string): void {
    this.row(id).passes.push(detail);
  }
  skip(id: Id, detail: string): void {
    this.row(id).skipped = detail;
  }
  failed(id: Id): boolean {
    return (this.rows.get(id)?.failures.length ?? 0) > 0;
  }
  get anyFailed(): boolean {
    return [...this.rows.values()].some((row) => row.failures.length > 0);
  }
  toChecks(order: readonly Id[]): Check<Id>[] {
    const ids = [...order.filter((id) => this.rows.has(id)), ...[...this.rows.keys()].filter((id) => !order.includes(id))];
    return ids.map((id) => {
      const row = this.rows.get(id)!;
      if (row.failures.length > 0) return { id, ok: false, detail: row.failures.join("; ") };
      if (row.passes.length === 0 && row.skipped !== undefined) return { id, ok: true, detail: row.skipped, skipped: true };
      return { id, ok: true, detail: row.passes.join("; ") };
    });
  }
}

const attr = (element: Element, name: string): string | undefined => element.getAttribute(name) || undefined;
const text = (element: Element | undefined): string => (element?.textContent ?? "").trim();
const instant = (raw: string | undefined): Date | undefined => {
  if (!raw) return undefined;
  const date = new Date(raw);
  return Number.isNaN(date.getTime()) ? undefined : date;
};
const elementNames = (parent: Element) =>
  Array.from(parent.childNodes)
    .filter((node): node is Element => node.nodeType === 1)
    .map((child) => child.nodeName)
    .join(", ");

export function verifySamlResponse(xml: string, expected: ResponseExpectations): ResponseVerification {
  const checks = new CheckList<CheckId>();
  const now = expected.now ?? new Date();
  const skewMs = (expected.clockSkewSeconds ?? 60) * 1000;
  const done = (extra: Partial<ResponseVerification> = {}): ResponseVerification => ({
    outcome: checks.anyFailed ? "rejected" : "accepted",
    checks: checks.toChecks(ORDER),
    ...extra,
  });

  // ------------------------------------------------------------- parse safely
  let document: Document;
  try {
    document = parseXml(xml);
    checks.pass("xml-safety", "no DOCTYPE or entity declarations; well-formed");
  } catch (error) {
    checks.fail("xml-safety", error instanceof UnsafeXmlError ? error.message : `not well-formed XML: ${(error as Error).message}`);
    return done();
  }

  const root = document.documentElement;
  if (root.localName !== "Response") {
    checks.fail("response-root-element", `root element is <${root.nodeName}>, expected <Response>`);
    return done();
  }
  checks.pass("response-root-element", "root is <Response>");
  if (root.namespaceURI !== Namespace.PROTOCOL) {
    checks.fail("response-namespace", `<${root.nodeName}> is in namespace "${root.namespaceURI}", expected "${Namespace.PROTOCOL}"`);
  } else {
    checks.pass("response-namespace", Namespace.PROTOCOL);
  }

  const responseId = attr(root, "ID");
  const inResponseTo = attr(root, "InResponseTo");

  // ---------------------------------------------------------------- assertion
  // Exactly one Assertion, a direct child of the Response. Any other count is
  // either an encrypted assertion (out of scope) or a wrapping attempt.
  const assertions = childElementsByLocalName(root, "Assertion");
  const encrypted = childElementsByLocalName(root, "EncryptedAssertion");
  let assertion: Element | undefined;
  if (encrypted.length > 0) {
    checks.fail("assertion-present", "<EncryptedAssertion> is not supported; saml-tool verifies plain assertions only");
  } else if (assertions.length !== 1) {
    checks.fail(
      "assertion-present",
      assertions.length === 0
        ? `no <Assertion> child of <Response>; Response children are [${elementNames(root)}]`
        : `${assertions.length} <Assertion> children of <Response>, expected exactly one`,
    );
  } else {
    assertion = assertions[0]!;
    checks.pass("assertion-present", `one <Assertion> (ID ${attr(assertion, "ID") ?? "missing"})`);
    if (assertion.namespaceURI !== Namespace.ASSERTION) {
      checks.fail(
        "assertion-namespace",
        `<${assertion.nodeName}> is in namespace "${assertion.namespaceURI}", expected "${Namespace.ASSERTION}"`,
      );
    } else {
      checks.pass("assertion-namespace", Namespace.ASSERTION);
    }
  }

  // ---------------------------------------------------------------- signature
  const onResponse = verifyElementSignature(xml, document, root, expected.idpCertificates);
  const onAssertion: SignatureResult = assertion
    ? verifyElementSignature(xml, document, assertion, expected.idpCertificates)
    : { status: "absent" };
  const describe = (result: SignatureResult, name: string) =>
    result.status === "valid" ? `${name} signed (${result.signatureAlgorithm.replace(/^.*#/, "")}) with certificate [${result.certificateIndex}]` : "";

  let signedElement: "Response" | "Assertion" | undefined;
  if (onResponse.status === "absent" && onAssertion.status === "absent") {
    const stray = straySignatures(document, assertion ? [root, assertion] : [root]);
    checks.fail(
      "signature-present",
      "no <ds:Signature> on the Response or its Assertion" +
        (stray.length > 0 ? ` (${stray.length} elsewhere, under <${(stray[0]!.parentNode as Element).nodeName}>, covering nothing this SP reads)` : ""),
    );
  } else {
    checks.pass(
      "signature-present",
      [onResponse.status !== "absent" && "on the Response", onAssertion.status !== "absent" && "on the Assertion"]
        .filter(Boolean)
        .join(" and "),
    );
    for (const [result, name] of [
      [onResponse, "Response"],
      [onAssertion, "Assertion"],
    ] as const) {
      if (result.status === "invalid") checks.fail("signature-valid", `${name}: ${result.reason}`);
      if (result.status === "valid") checks.pass("signature-valid", describe(result, name));
    }
    if (!checks.failed("signature-valid")) signedElement = onResponse.status === "valid" ? "Response" : "Assertion";
  }

  // The fields below come from the root and its one Assertion: the elements
  // whose own IDs the signature checks above tied the signature to. Without a
  // verified signature they're still reported, but the outcome is REJECTED.
  const verifiedAssertion = assertion;

  // ------------------------------------------------------------------- issuer
  const [responseIssuer] = childElements(root, Namespace.ASSERTION, "Issuer");
  if (responseIssuer && text(responseIssuer) !== expected.idpEntityId) {
    checks.fail("issuer", `Response Issuer is "${text(responseIssuer)}", expected "${expected.idpEntityId}"`);
  }
  if (verifiedAssertion) {
    const [assertionIssuer] = childElements(verifiedAssertion, Namespace.ASSERTION, "Issuer");
    if (!assertionIssuer) {
      checks.fail("issuer", "the Assertion has no <saml:Issuer>");
    } else if (text(assertionIssuer) !== expected.idpEntityId) {
      checks.fail("issuer", `Assertion Issuer is "${text(assertionIssuer)}", expected "${expected.idpEntityId}"`);
    }
  }
  if (!checks.failed("issuer")) checks.pass("issuer", expected.idpEntityId);

  // ------------------------------------------------------------- destination
  const destination = attr(root, "Destination");
  if (destination !== expected.acsUrl) {
    checks.fail("response-destination", `Destination="${destination ?? ""}", expected "${expected.acsUrl}"`);
  } else {
    checks.pass("response-destination", destination);
  }

  // ----------------------------------------------------------- InResponseTo
  if (expected.inResponseTo === undefined) {
    checks.skip("response-in-response-to", inResponseTo ? `not checked: InResponseTo="${inResponseTo}"` : "IdP-initiated (no InResponseTo)");
  } else if (inResponseTo === undefined) {
    // InResponseTo is optional on <Response>; the Assertion's SubjectConfirmationData must then carry it.
    checks.pass(
      "response-in-response-to",
      `the Response carries no InResponseTo; expected "${expected.inResponseTo}" is checked on SubjectConfirmationData (subject-confirmation)`,
    );
  } else if (inResponseTo !== expected.inResponseTo) {
    checks.fail("response-in-response-to", `InResponseTo="${inResponseTo ?? ""}", expected "${expected.inResponseTo}"`);
  } else {
    checks.pass("response-in-response-to", inResponseTo);
  }

  // ------------------------------------------------------------------- status
  const [status] = childElements(root, Namespace.PROTOCOL, "Status");
  const [statusCode] = status ? childElements(status, Namespace.PROTOCOL, "StatusCode") : [];
  const statusValue = statusCode ? attr(statusCode, "Value") : undefined;
  if (statusValue !== SUCCESS_STATUS) {
    const [nested] = statusCode ? childElements(statusCode, Namespace.PROTOCOL, "StatusCode") : [];
    const [message] = status ? childElements(status, Namespace.PROTOCOL, "StatusMessage") : [];
    checks.fail(
      "status-success",
      `StatusCode/@Value="${statusValue ?? ""}", expected "${SUCCESS_STATUS}"` +
        (nested ? ` (second-level ${attr(nested, "Value")})` : "") +
        (message ? `: ${text(message)}` : ""),
    );
  } else {
    checks.pass("status-success", SUCCESS_STATUS);
  }

  if (!verifiedAssertion) return done({ responseId, inResponseTo, signedElement });

  // ------------------------------------------------------------------ subject
  const subject = verifySubject(verifiedAssertion, expected, inResponseTo, now, skewMs, checks);
  verifyConditions(verifiedAssertion, expected.audience, now, skewMs, checks);
  const authn = verifyAuthnStatement(verifiedAssertion, checks);
  const attributes = verifyAttributes(verifiedAssertion, checks);

  return done({
    subject: { ...subject, ...authn },
    attributes,
    responseId,
    inResponseTo,
    signedElement,
    assertionId: attr(verifiedAssertion, "ID"),
    assertionExpiresAt: assertionExpiry(verifiedAssertion),
  });
}

function verifySubject(
  assertion: Element,
  expected: ResponseExpectations,
  responseInResponseTo: string | undefined,
  now: Date,
  skewMs: number,
  checks: CheckList<CheckId>,
): { nameId: string; nameIdFormat: string } {
  const [subject] = childElementsByLocalName(assertion, "Subject");
  const [nameIdElement] = subject ? childElementsByLocalName(subject, "NameID") : [];
  const nameId = text(nameIdElement);
  const nameIdFormat = nameIdElement ? (attr(nameIdElement, "Format") ?? "") : "";
  if (!nameId) checks.fail("subject-name-id", "Subject/NameID is missing or empty");
  else checks.pass("subject-name-id", nameIdFormat ? `${nameId} (${nameIdFormat})` : nameId);

  const confirmations = subject ? childElementsByLocalName(subject, "SubjectConfirmation") : [];
  if (confirmations.length === 0) {
    checks.fail("subject-confirmation", "Subject/SubjectConfirmation is missing");
    return { nameId, nameIdFormat };
  }

  // At least one bearer confirmation must hold (saml-profiles §4.1.4.3).
  const problems: string[] = [];
  for (const confirmation of confirmations) {
    const issues: string[] = [];
    if (attr(confirmation, "Method") !== BEARER_METHOD) {
      issues.push(`SubjectConfirmation/@Method="${attr(confirmation, "Method") ?? ""}", expected bearer`);
    }
    const [data] = childElementsByLocalName(confirmation, "SubjectConfirmationData");
    if (!data) {
      issues.push("SubjectConfirmationData is missing");
    } else {
      if (attr(data, "Recipient") !== expected.acsUrl) {
        issues.push(`SubjectConfirmationData/@Recipient="${attr(data, "Recipient") ?? ""}", expected "${expected.acsUrl}"`);
      }
      const notOnOrAfter = instant(attr(data, "NotOnOrAfter"));
      if (!notOnOrAfter) {
        issues.push(`SubjectConfirmationData/@NotOnOrAfter="${attr(data, "NotOnOrAfter") ?? ""}" is not a valid instant`);
      } else if (notOnOrAfter.getTime() + skewMs <= now.getTime()) {
        issues.push(`SubjectConfirmationData/@NotOnOrAfter=${notOnOrAfter.toISOString()} is not after now=${now.toISOString()}`);
      }
      const dataInResponseTo = attr(data, "InResponseTo");
      const wanted = expected.inResponseTo ?? responseInResponseTo;
      if (dataInResponseTo !== undefined && wanted !== undefined && dataInResponseTo !== wanted) {
        issues.push(`SubjectConfirmationData/@InResponseTo="${dataInResponseTo}", expected "${wanted}"`);
      } else if (dataInResponseTo !== undefined && wanted === undefined) {
        // A signed Assertion answering a request can't be passed off as IdP-initiated by dropping the
        // (unsigned) Response's InResponseTo.
        issues.push(
          `SubjectConfirmationData/@InResponseTo="${dataInResponseTo}" says this Assertion answers an AuthnRequest, but it arrived as IdP-initiated (the Response carries no InResponseTo and none was expected)`,
        );
      } else if (dataInResponseTo === undefined && responseInResponseTo === undefined && expected.inResponseTo !== undefined) {
        issues.push(`neither the Response nor SubjectConfirmationData carries InResponseTo; expected "${expected.inResponseTo}"`);
      }
    }
    if (issues.length === 0) {
      checks.pass("subject-confirmation", `bearer, Recipient ${expected.acsUrl}, NotOnOrAfter ${attr(data!, "NotOnOrAfter")}`);
      return { nameId, nameIdFormat };
    }
    problems.push(...issues);
  }
  checks.fail("subject-confirmation", problems.join("; "));
  return { nameId, nameIdFormat };
}

function verifyConditions(assertion: Element, audience: string, now: Date, skewMs: number, checks: CheckList<CheckId>): void {
  const [conditions] = childElementsByLocalName(assertion, "Conditions");
  if (!conditions) {
    checks.fail("conditions-window", "<Conditions> is missing");
    checks.fail("audience-restriction", "<Conditions>/AudienceRestriction is missing");
    return;
  }

  // NotBefore and NotOnOrAfter are each optional (saml-core §2.5.1); a bound that's present must hold.
  const rawNotBefore = attr(conditions, "NotBefore");
  const rawNotOnOrAfter = attr(conditions, "NotOnOrAfter");
  const notBefore = instant(rawNotBefore);
  const notOnOrAfter = instant(rawNotOnOrAfter);
  const window: string[] = [];
  if (rawNotBefore !== undefined && !notBefore) window.push(`Conditions/@NotBefore="${rawNotBefore}" is not a valid xs:dateTime`);
  if (rawNotOnOrAfter !== undefined && !notOnOrAfter) window.push(`Conditions/@NotOnOrAfter="${rawNotOnOrAfter}" is not a valid xs:dateTime`);
  if (notBefore && now.getTime() + skewMs < notBefore.getTime()) {
    window.push(`not yet valid: NotBefore=${notBefore.toISOString()} is after now=${now.toISOString()} (${skewMs / 1000}s skew allowed)`);
  }
  if (notOnOrAfter && now.getTime() - skewMs >= notOnOrAfter.getTime()) {
    window.push(`expired: NotOnOrAfter=${notOnOrAfter.toISOString()} is not after now=${now.toISOString()} (${skewMs / 1000}s skew allowed)`);
  }
  if (window.length > 0) {
    checks.fail("conditions-window", window.join("; "));
  } else {
    const from = notBefore ? `[${notBefore.toISOString()}` : "(no NotBefore";
    const to = notOnOrAfter ? `${notOnOrAfter.toISOString()})` : "no NotOnOrAfter)";
    checks.pass("conditions-window", `${from}, ${to} contains now`);
  }

  // Each AudienceRestriction must name this SP (saml-core §2.5.1.4: they are ANDed).
  const restrictions = childElementsByLocalName(conditions, "AudienceRestriction");
  if (restrictions.length === 0) {
    checks.fail("audience-restriction", "<Conditions>/AudienceRestriction is missing");
    return;
  }
  for (const restriction of restrictions) {
    const audiences = childElementsByLocalName(restriction, "Audience").map(text);
    if (!audiences.includes(audience)) {
      checks.fail("audience-restriction", `Audience values [${audiences.join(", ")}] do not include "${audience}"`);
    }
  }
  if (!checks.failed("audience-restriction")) checks.pass("audience-restriction", audience);
}

function verifyAuthnStatement(assertion: Element, checks: CheckList<CheckId>): { sessionIndex: string; authnContextClassRef: string } {
  const [statement] = childElementsByLocalName(assertion, "AuthnStatement");
  if (!statement) {
    checks.fail("authn-statement", `<AuthnStatement> is missing; Assertion children are [${elementNames(assertion)}]`);
    checks.fail("authn-context-class-ref", "AuthnContext/AuthnContextClassRef unreachable without <AuthnStatement>");
    return { sessionIndex: "", authnContextClassRef: "" };
  }

  const sessionIndex = attr(statement, "SessionIndex") ?? "";
  if (!sessionIndex) checks.fail("authn-statement", "AuthnStatement/@SessionIndex is missing");
  if (!instant(attr(statement, "AuthnInstant"))) {
    checks.fail("authn-statement", `AuthnStatement/@AuthnInstant="${attr(statement, "AuthnInstant") ?? ""}" is not a valid instant`);
  }
  if (!checks.failed("authn-statement")) checks.pass("authn-statement", `SessionIndex ${sessionIndex}`);

  const [context] = childElementsByLocalName(statement, "AuthnContext");
  const [classRef] = context ? childElementsByLocalName(context, "AuthnContextClassRef") : [];
  const authnContextClassRef = text(classRef);
  if (!classRef) {
    checks.fail(
      "authn-context-class-ref",
      `<AuthnContextClassRef> is missing; AuthnContext children are [${context ? elementNames(context) : "<AuthnContext> itself missing"}]`,
    );
  } else if (!authnContextClassRef) {
    checks.fail("authn-context-class-ref", "<AuthnContextClassRef> is empty");
  } else {
    checks.pass("authn-context-class-ref", authnContextClassRef);
  }
  return { sessionIndex, authnContextClassRef };
}

function verifyAttributes(assertion: Element, checks: CheckList<CheckId>): Record<string, string[]> {
  // A Map, not {}: an attribute may be named "constructor" or "__proto__".
  const attributes = new Map<string, string[]>();
  const statements = childElementsByLocalName(assertion, "AttributeStatement");
  for (const statement of statements) {
    const elements = childElementsByLocalName(statement, "Attribute");
    if (elements.length === 0) {
      checks.fail(
        "attribute-structure",
        `<AttributeStatement> has no <Attribute> children; found [${elementNames(statement) || "nothing"}]` +
          (attr(statement, "Name") ? ` (Name="${attr(statement, "Name")}" is set on AttributeStatement itself)` : ""),
      );
      continue;
    }
    for (const attribute of elements) {
      const name = attr(attribute, "Name");
      if (!name) {
        checks.fail("attribute-structure", "<Attribute> is missing the required @Name");
        continue;
      }
      const values = childElementsByLocalName(attribute, "AttributeValue").map((value) => value.textContent ?? "");
      if (values.length === 0) checks.fail("attribute-structure", `<Attribute Name="${name}"> has no <AttributeValue> children`);
      attributes.set(name, [...(attributes.get(name) ?? []), ...values]);
    }
  }
  if (!checks.failed("attribute-structure")) {
    checks.pass(
      "attribute-structure",
      statements.length === 0 ? "no AttributeStatement" : `${attributes.size} attribute(s), each <Attribute Name><AttributeValue>`,
    );
  }
  // Object.fromEntries defines own properties, so "__proto__" stays an ordinary key.
  return Object.fromEntries(attributes);
}

/** The earliest NotOnOrAfter among the Assertion's Conditions and bearer SubjectConfirmationData. */
function assertionExpiry(assertion: Element): Date | undefined {
  const [conditions] = childElementsByLocalName(assertion, "Conditions");
  const [subject] = childElementsByLocalName(assertion, "Subject");
  const data = subject
    ? childElementsByLocalName(subject, "SubjectConfirmation").flatMap((c) => childElementsByLocalName(c, "SubjectConfirmationData"))
    : [];
  const times = [conditions, ...data]
    .map((element) => (element ? instant(attr(element, "NotOnOrAfter")) : undefined))
    .filter((time): time is Date => time !== undefined);
  return times.length === 0 ? undefined : new Date(Math.min(...times.map((t) => t.getTime())));
}
