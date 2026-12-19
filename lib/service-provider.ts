/**
 * The receiver's Service Provider: its own settings, the IdP it trusts (from
 * metadata), and verification of what that IdP sends back.
 */
import { loadIdpMetadata, type IdpDescriptor } from "./idp-metadata";
import type { DecodedSAMLMessage } from "./saml-decoder";
import { verifySamlResponse, type ResponseVerification } from "./sp-verifier";

export interface SpSettings {
  /** The SP's entityID (the Audience it expects). */
  entityId: string;
  /** Where the IdP posts Responses. */
  acsUrl: string;
  /** IdP metadata URL or file. Without it, nothing can be verified. */
  idpMetadata?: string;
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

  constructor(readonly settings: SpSettings) {}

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
