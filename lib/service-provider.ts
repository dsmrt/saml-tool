/**
 * The receiver's Service Provider: its own settings, the IdP it trusts (from
 * metadata), and verification of what that IdP sends back.
 */
import { buildSpMetadata } from "./metadata-lib";
import { bindingUri, endpointFor, loadIdpMetadata, type IdpDescriptor } from "./idp-metadata";
import type { Binding, OutgoingMessage } from "./outgoing";
import { RequestTracker, type RequestState } from "./request-tracker";
import type { DecodedSAMLMessage } from "./saml-decoder";
import type { SigningKey } from "./request-signing";
import { verifyLogoutMessage, type LogoutVerification } from "./logout";
import { prepareAuthnRequest, prepareLogoutRequest, prepareLogoutResponse } from "./sp-requests";
import { verifySamlResponse, type ResponseVerification, type Subject } from "./sp-verifier";
import { childElements, childElementsByLocalName, Namespace, parseXml } from "./xml";

export interface SpSettings {
  /** The SP's entityID (the Audience it expects). */
  entityId: string;
  /** Where the IdP posts Responses. */
  acsUrl: string;
  /** IdP metadata URL or file. Without it, nothing can be verified. */
  idpMetadata?: string;
  /** NameIDPolicy/@Format for AuthnRequests. */
  nameIdFormat?: string;
  forceAuthn?: boolean;
  isPassive?: boolean;
  /** Where the IdP sends logout messages (default: the ACS URL). */
  sloUrl?: string;
  /** The SP's signing certificate and key (PEM), when it has them. */
  signing?: { certificate: string; privateKey: string };
  /**
   * Sign AuthnRequests and LogoutRequests (needs `signing`). Unset: sign when
   * the IdP's metadata says WantAuthnRequestsSigned and there's a key.
   */
  sign?: boolean;
  /** How long a sent request's ID is awaited, in ms (default 15 minutes). */
  requestTtlMs?: number;
}

/** What the SP remembers about an AuthnRequest it sent. */
export interface SentRequest {
  readonly binding: Binding;
  readonly relayState?: string;
}

/** Why a message wasn't verified at all. */
export interface NotVerified {
  readonly outcome: "not-verified";
  readonly reason: string;
}

/** A message as the receiver holds it: decoded, and verified when it's one the SP verifies. */
export interface ReceivedMessage extends DecodedSAMLMessage {
  verification?: ResponseVerification | LogoutVerification | NotVerified;
  /** For an accepted IdP LogoutRequest: the LogoutResponse that would answer it, until sent. */
  logoutAnswer?: { requestId: string; destination: string; binding: Binding; signed: boolean };
}

export class ServiceProvider {
  private idpCache?: Promise<IdpDescriptor>;
  /** AuthnRequests sent and not yet answered. */
  readonly requests: RequestTracker<SentRequest>;
  /** LogoutRequests sent and not yet answered. */
  readonly logouts: RequestTracker<SentRequest & { nameId: string }>;
  /** The subject of the last accepted Response: who SP-initiated logout logs out by default. */
  session?: Subject;
  /** IDs of accepted Assertions, until they expire: a bearer Assertion is used once. */
  private readonly usedAssertions = new Map<string, { acceptedAt: number; expiresAt: number }>();
  /** IDs of signed IdP LogoutRequests received, until they expire. */
  private readonly logoutRequestsSeen = new Map<string, { seenAt: number; expiresAt: number }>();

  constructor(readonly settings: SpSettings) {
    this.requests = new RequestTracker(settings.requestTtlMs);
    this.logouts = new RequestTracker(settings.requestTtlMs);
  }

  get sloUrl(): string {
    return this.settings.sloUrl ?? this.settings.acsUrl;
  }

  /**
   * Whether this SP signs its requests, worked out as signingKeyFor does
   * (the IdP's WantAuthnRequestsSigned counts when `sign` is unset), and why.
   */
  async requestSigning(): Promise<{ signs: boolean; reason: string }> {
    const { sign, signing } = this.settings;
    if (!signing) return { signs: false, reason: sign ? "signing is on, but the SP has no certificate and key" : "the SP has no certificate and key" };
    if (sign !== undefined) return { signs: sign, reason: sign ? "signing is on (--sign / request.sign)" : "signing is off (--no-sign / request.sign)" };
    let idp: IdpDescriptor | undefined;
    try {
      idp = await this.idp();
    } catch {
      return { signs: false, reason: "as the IdP asks, but its metadata couldn't be loaded" };
    }
    if (!idp) return { signs: false, reason: "as the IdP asks, but there's no IdP metadata" };
    return idp.wantAuthnRequestsSigned
      ? { signs: true, reason: "the IdP's metadata sets WantAuthnRequestsSigned" }
      : { signs: false, reason: "the IdP's metadata doesn't set WantAuthnRequestsSigned" };
  }

  /** This SP's own metadata, for the IdP. AuthnRequestsSigned says what requests will actually be. */
  async metadata(): Promise<string> {
    const { settings } = this;
    return buildSpMetadata({
      entityId: settings.entityId,
      assertionConsumerServiceURL: settings.acsUrl,
      sloUrl: this.sloUrl,
      authnRequestsSigned: (await this.requestSigning()).signs,
      wantAssertionsSigned: true,
      nameIdFormats: settings.nameIdFormat ? [settings.nameIdFormat] : undefined,
      keys: settings.signing ? [{ use: "signing", certificate: settings.signing.certificate }] : undefined,
    });
  }

  /**
   * The key to sign requests with, or undefined to send them unsigned:
   * `sign` when set, else whatever the IdP's metadata asks for
   * (WantAuthnRequestsSigned) when the SP has a key.
   */
  signingKeyFor(idp: IdpDescriptor | undefined): SigningKey | undefined {
    const { sign, signing } = this.settings;
    if (sign === true && !signing) {
      throw new Error("Request signing is on, but the SP has no certificate and key (run `saml-tool init`, or set sp.certificatePath and sp.privateKeyPath).");
    }
    if (sign === false || !signing) return undefined;
    return sign === true || idp?.wantAuthnRequestsSigned ? signing : undefined;
  }

  /** The IdP's metadata, or an error naming what's missing. */
  async requireIdp(): Promise<IdpDescriptor> {
    const pending = this.idp();
    if (!pending) throw new Error("No IdP metadata: start the receiver with --idp-metadata <url|file>.");
    return pending;
  }

  /**
   * Builds an AuthnRequest to the IdP's SSO endpoint for `binding` and
   * remembers its ID, so the Response can be checked against it.
   */
  async startLogin(binding: Binding, relayState?: string): Promise<OutgoingMessage> {
    const idp = await this.requireIdp();
    const endpoint = endpointFor(idp.ssoEndpoints, binding);
    if (!endpoint) throw new Error(`The IdP advertises no SingleSignOnService for ${bindingUri(binding)}.`);
    const { message } = prepareAuthnRequest(
      {
        sp: { entityId: this.settings.entityId, assertionConsumerServiceURL: this.settings.acsUrl, nameIDFormat: this.settings.nameIdFormat },
        idp: { entityId: idp.entityId, ssoUrl: endpoint.location },
        request: { binding, forceAuthn: this.settings.forceAuthn, isPassive: this.settings.isPassive },
      },
      { binding, destination: endpoint.location, relayState, signing: this.signingKeyFor(idp) },
    );
    const { id } = message;
    this.requests.remember(id, { binding, relayState });
    return message;
  }

  /**
   * Handles a Response at the ACS, as an SP would:
   *
   * - The request it answers is the Response's InResponseTo or, when that's
   *   absent, its Assertion's SubjectConfirmationData/@InResponseTo. One this
   *   SP isn't awaiting (never sent, already answered, or expired) is refused
   *   unread, saying which.
   * - The awaited ID is used up only once the signature verifies, so a forged
   *   Response can't burn it before the IdP's real one arrives.
   * - An accepted Assertion's ID is remembered until it expires; the same
   *   Assertion again is a replay (saml-profiles §4.1.4.5).
   */
  async receiveResponse(xml: string): Promise<ResponseVerification | NotVerified> {
    const answers = rootInResponseTo(xml) ?? assertionInResponseTo(xml);
    if (answers !== undefined) {
      const state = this.requests.status(answers);
      if (state.state !== "awaiting") return unsolicited(answers, state);
    }
    const verification = await this.verifyResponse(xml, answers);
    if (verification.outcome === "not-verified") return verification;

    const signed = verification.checks.some((c) => c.id === "signature-valid" && c.ok);
    let result = verification;
    if (answers !== undefined) {
      if (signed) {
        this.requests.take(answers);
      } else {
        result = annotate(result, "response-in-response-to", ` (still awaited: the signature didn't verify, so this doesn't use up the request)`);
      }
    }
    if (result.outcome === "accepted") result = this.useAssertion(result);
    if (result.outcome === "accepted" && result.subject) this.session = result.subject;
    return result;
  }

  /** Records a signed IdP LogoutRequest's ID until `expiresAt`; returns when it was first seen, if it was. */
  private seenLogoutRequest(id: string, expiresAt: number): number | undefined {
    const now = Date.now();
    for (const [seen, entry] of this.logoutRequestsSeen) if (entry.expiresAt <= now) this.logoutRequestsSeen.delete(seen);
    const previous = this.logoutRequestsSeen.get(id);
    if (previous) return previous.seenAt;
    this.logoutRequestsSeen.set(id, { seenAt: now, expiresAt });
    return undefined;
  }

  /** Records an accepted Assertion's ID, or rejects it as a replay. */
  private useAssertion(verification: ResponseVerification): ResponseVerification {
    const now = Date.now();
    for (const [id, use] of this.usedAssertions) if (use.expiresAt <= now) this.usedAssertions.delete(id);
    const id = verification.assertionId;
    if (!id) return verification;
    const previous = this.usedAssertions.get(id);
    if (previous) {
      return {
        ...verification,
        outcome: "rejected",
        checks: [
          ...verification.checks,
          {
            id: "assertion-replay",
            ok: false,
            detail: `replay: Assertion ID "${id}" was already accepted at ${new Date(previous.acceptedAt).toISOString()}; a bearer Assertion is used once`,
          },
        ],
      };
    }
    const expiresAt = verification.assertionExpiresAt?.getTime() ?? now + (this.settings.requestTtlMs ?? DEFAULT_ASSERTION_TTL_MS);
    this.usedAssertions.set(id, { acceptedAt: now, expiresAt });
    return {
      ...verification,
      checks: [...verification.checks, { id: "assertion-replay", ok: true, detail: `first use of Assertion "${id}"; remembered until ${new Date(expiresAt).toISOString()}` }],
    };
  }

  /**
   * SP-initiated logout: a LogoutRequest for `nameId` (default: the last
   * accepted Response's subject) to the IdP's SLO endpoint for `binding`,
   * signed as AuthnRequests are. Its ID is remembered for the LogoutResponse.
   */
  async startLogout(binding: Binding, subject: Partial<Pick<Subject, "nameId" | "nameIdFormat" | "sessionIndex">> = {}, relayState?: string) {
    const idp = await this.requireIdp();
    const endpoint = endpointFor(idp.sloEndpoints, binding);
    if (!endpoint) throw new Error(`The IdP advertises no SingleLogoutService for ${bindingUri(binding)}.`);
    const nameId = subject.nameId ?? this.session?.nameId;
    if (!nameId) throw new Error("No NameID to log out: sign on first, or give one.");
    const fromSession = subject.nameId === undefined || subject.nameId === this.session?.nameId;
    const prepared = prepareLogoutRequest(
      {
        issuer: this.settings.entityId,
        nameId,
        nameIdFormat: subject.nameIdFormat ?? (fromSession ? this.session?.nameIdFormat : undefined),
        sessionIndex: subject.sessionIndex ?? (fromSession ? this.session?.sessionIndex || undefined : undefined),
      },
      { binding, destination: endpoint.location, relayState, signing: this.signingKeyFor(idp) },
    );
    this.logouts.remember(prepared.message.id, { binding, relayState, nameId });
    return prepared;
  }

  /**
   * Verifies a logout message at the SLO URL: its signature against the IdP's
   * certificates (in the query, for HTTP-Redirect: pass `rawQuery`), its
   * Destination and, for a LogoutResponse, that it answers a LogoutRequest
   * this SP sent (once) with Success.
   */
  async receiveLogout(xml: string, rawQuery?: string): Promise<LogoutVerification | NotVerified> {
    let idp: IdpDescriptor;
    try {
      idp = await this.requireIdp();
    } catch (error) {
      return { outcome: "not-verified", reason: (error as Error).message };
    }
    const verification = verifyLogoutMessage(xml, {
      idpEntityId: idp.entityId,
      idpCertificates: idp.signingCertificatesPem,
      sloUrl: this.sloUrl,
      requestState: (id) => this.logouts.status(id),
      seenRequest: (id, expiresAt) => this.seenLogoutRequest(id, expiresAt),
      rawQuery,
    });
    // A pending LogoutRequest ID is used up only by a LogoutResponse whose signature verified.
    const signed = verification.checks.some((c) => c.id === "logout-signature" && c.ok);
    if (verification.kind === "LogoutResponse" && verification.inResponseTo && signed) this.logouts.take(verification.inResponseTo);
    if (verification.outcome === "accepted" && verification.kind === "LogoutResponse") this.session = undefined;
    return verification;
  }

  /**
   * The LogoutResponse answering an accepted IdP LogoutRequest, to the IdP's
   * SLO endpoint (`binding` if it has one, else the other), signed when
   * signing is on, with InResponseTo its ID.
   */
  async answerLogout(request: LogoutVerification, binding: Binding = "POST", relayState?: string) {
    if (request.outcome !== "accepted" || request.kind !== "LogoutRequest" || !request.id) {
      throw new Error("Only an accepted LogoutRequest is answered.");
    }
    const idp = await this.requireIdp();
    const endpoint = logoutAnswerEndpoint(idp, binding);
    if (!endpoint) throw new Error("The IdP advertises no SingleLogoutService to answer to.");
    const answerBinding: Binding = endpoint.binding === bindingUri("POST") ? "POST" : "GET";
    if (this.session && this.session.nameId === request.nameId) this.session = undefined;
    return prepareLogoutResponse(
      { issuer: this.settings.entityId, inResponseTo: request.id },
      { binding: answerBinding, destination: endpoint.location, relayState, signing: this.signingKeyFor(idp) },
    );
  }

  /** The IdP's metadata, loaded once; `refresh` reloads it (e.g. after a key rotation). */
  idp(refresh = false): Promise<IdpDescriptor> | undefined {
    if (!this.settings.idpMetadata) return undefined;
    if (refresh || !this.idpCache) {
      this.idpCache = loadIdpMetadata(this.settings.idpMetadata);
      // A failed load is retried next time rather than cached.
      this.idpCache.catch(() => (this.idpCache = undefined));
    }
    return this.idpCache;
  }

  /** Verifies a Response against the IdP's metadata, or says why it can't. */
  async verifyResponse(xml: string, inResponseTo?: string): Promise<ResponseVerification | NotVerified> {
    const pending = this.idp();
    if (!pending) {
      return { outcome: "not-verified", reason: "No IdP metadata: start the receiver with --idp-metadata <url|file> to verify Responses." };
    }
    let idp: IdpDescriptor;
    try {
      idp = await pending;
    } catch (error) {
      return { outcome: "not-verified", reason: `IdP metadata could not be loaded: ${(error as Error).message}` };
    }
    return verifySamlResponse(xml, {
      idpEntityId: idp.entityId,
      idpCertificates: idp.signingCertificatesPem,
      audience: this.settings.entityId,
      acsUrl: this.settings.acsUrl,
      inResponseTo,
    });
  }
}

/** Where a LogoutResponse goes: the IdP's SLO endpoint for `binding`, else its other one. */
export function logoutAnswerEndpoint(idp: IdpDescriptor, binding: Binding) {
  return endpointFor(idp.sloEndpoints, binding) ?? endpointFor(idp.sloEndpoints, binding === "POST" ? "GET" : "POST");
}

/** The root element's InResponseTo (never an assertion's), or undefined. */
export function rootInResponseTo(xml: string): string | undefined {
  try {
    return parseXml(xml).documentElement.getAttribute("InResponseTo") || undefined;
  } catch {
    return undefined; // verification reports why it can't be parsed
  }
}

/**
 * The Assertion's SubjectConfirmationData/@InResponseTo (root > Assertion >
 * Subject > SubjectConfirmation > SubjectConfirmationData), read before
 * verification only to find the request; the verifier checks it again on the
 * signed Assertion.
 */
export function assertionInResponseTo(xml: string): string | undefined {
  try {
    const [assertion] = childElements(parseXml(xml).documentElement, Namespace.ASSERTION, "Assertion");
    const [subject] = assertion ? childElementsByLocalName(assertion, "Subject") : [];
    for (const confirmation of subject ? childElementsByLocalName(subject, "SubjectConfirmation") : []) {
      for (const data of childElementsByLocalName(confirmation, "SubjectConfirmationData")) {
        const id = data.getAttribute("InResponseTo");
        if (id) return id;
      }
    }
  } catch {
    // verification reports why it can't be parsed
  }
  return undefined;
}

const DEFAULT_ASSERTION_TTL_MS = 15 * 60_000;

/** Appends to a check's detail. */
function annotate(verification: ResponseVerification, id: string, note: string): ResponseVerification {
  return { ...verification, checks: verification.checks.map((c) => (c.id === id ? { ...c, detail: c.detail + note } : c)) };
}

/** The verdict on a Response answering a request this SP isn't awaiting, saying why. */
export function unsolicited(inResponseTo: string, state: RequestState = { state: "unknown" }): ResponseVerification {
  const why =
    state.state === "answered"
      ? `replay: AuthnRequest "${inResponseTo}" was already answered at ${new Date(state.answeredAt).toISOString()}; each request is answered once`
      : `unsolicited: InResponseTo="${inResponseTo}" answers no AuthnRequest this SP is awaiting (never sent by this receiver, or expired). Start sign-on from the receiver (/login) so it knows the request's ID`;
  return {
    outcome: "rejected",
    inResponseTo,
    checks: [{ id: "response-in-response-to", ok: false, detail: `${why}; refused unread.` }],
  };
}
