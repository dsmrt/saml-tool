/**
 * The receiver's Service Provider: its own settings, the IdP it trusts (from
 * metadata), and verification of what that IdP sends back.
 */
import { buildSpMetadata } from "./metadata-lib";
import { bindingUri, endpointFor, loadIdpMetadata, type IdpDescriptor } from "./idp-metadata";
import type { Binding, OutgoingMessage } from "./outgoing";
import { RequestTracker } from "./request-tracker";
import type { DecodedSAMLMessage } from "./saml-decoder";
import type { SigningKey } from "./request-signing";
import { prepareAuthnRequest } from "./sp-requests";
import { verifySamlResponse, type ResponseVerification } from "./sp-verifier";
import { parseXml } from "./xml";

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
  verification?: ResponseVerification | NotVerified;
}

export class ServiceProvider {
  private idpCache?: Promise<IdpDescriptor>;
  /** AuthnRequests sent and not yet answered. */
  readonly requests: RequestTracker<SentRequest>;

  constructor(readonly settings: SpSettings) {
    this.requests = new RequestTracker(settings.requestTtlMs);
  }

  get sloUrl(): string {
    return this.settings.sloUrl ?? this.settings.acsUrl;
  }

  /** This SP's own metadata, for the IdP. */
  metadata(): string {
    const { settings } = this;
    return buildSpMetadata({
      entityId: settings.entityId,
      assertionConsumerServiceURL: settings.acsUrl,
      sloUrl: this.sloUrl,
      authnRequestsSigned: Boolean(settings.sign && settings.signing),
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
   * Handles a Response at the ACS. One naming a request this SP isn't awaiting
   * (never sent, already answered, or expired) is refused unread; one naming
   * none is IdP-initiated and verified without that check. An awaited ID is
   * answered once, whatever the verdict.
   */
  async receiveResponse(xml: string): Promise<ResponseVerification | NotVerified> {
    const inResponseTo = rootInResponseTo(xml);
    if (inResponseTo !== undefined) {
      if (!this.requests.take(inResponseTo)) return unsolicited(inResponseTo);
    }
    return this.verifyResponse(xml, inResponseTo);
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

/** The root element's InResponseTo (never an assertion's), or undefined. */
export function rootInResponseTo(xml: string): string | undefined {
  try {
    return parseXml(xml).documentElement.getAttribute("InResponseTo") || undefined;
  } catch {
    return undefined; // verification reports why it can't be parsed
  }
}

/** The verdict on a Response answering a request this SP isn't awaiting. */
export function unsolicited(inResponseTo: string): ResponseVerification {
  return {
    outcome: "rejected",
    inResponseTo,
    checks: [
      {
        id: "response-in-response-to",
        ok: false,
        detail: `unsolicited: InResponseTo="${inResponseTo}" answers no AuthnRequest this SP is awaiting (never sent by this receiver, already answered, or expired); refused unread. Start sign-on from the receiver (/login) so it knows the request's ID.`,
      },
    ],
  };
}
