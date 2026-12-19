/**
 * Builds the SP's outgoing requests, signed when asked, encoded for their binding.
 */
import { buildLogoutRequest, buildLogoutResponse, type LogoutRequestOptions, type LogoutResponseOptions } from "./logout";
import { encodeOutgoing, type Binding, type OutgoingMessage, type SamlParameter } from "./outgoing";
import { redirectQuerySigner, signRootEnveloped, type SigningKey } from "./request-signing";
import type { SAMLConfig } from "./saml-config";
import { buildAuthnRequest, generateRequestId } from "./saml-lib";

export interface PreparedRequest {
  /** The request as built (signed, for HTTP-POST with a key). */
  readonly xml: string;
  readonly message: OutgoingMessage;
  readonly signed: boolean;
}

export interface PrepareOptions {
  readonly binding: Binding;
  readonly destination: string;
  readonly relayState?: string;
  /** Sign with this key; omit to send unsigned. */
  readonly signing?: SigningKey;
  readonly id?: string;
  /** SAMLRequest (default) or SAMLResponse. */
  readonly parameter?: SamlParameter;
}

/** Signs and encodes an already-built request `xml` whose root has `id`. */
export function prepareRequest(xml: string, id: string, options: PrepareOptions): PreparedRequest {
  const { binding, destination, relayState, signing } = options;
  const body = signing && binding === "POST" ? signRootEnveloped(xml, id, signing) : xml;
  const message = encodeOutgoing({
    id,
    xml: body,
    binding,
    destination,
    parameter: options.parameter ?? "SAMLRequest",
    relayState,
    querySigner: signing && binding === "GET" ? redirectQuerySigner(signing) : undefined,
  });
  return { xml: body, message, signed: Boolean(signing) };
}

/** An AuthnRequest from `config` to `destination`. */
export function prepareAuthnRequest(config: SAMLConfig, options: PrepareOptions): PreparedRequest {
  const id = options.id ?? generateRequestId();
  const xml = buildAuthnRequest({ ...config, idp: { ...config.idp, ssoUrl: options.destination } }, id);
  return prepareRequest(xml, id, options);
}

/** A LogoutRequest naming `nameId`, to the IdP's SLO endpoint. */
export function prepareLogoutRequest(
  logout: Omit<LogoutRequestOptions, "id" | "destination">,
  options: PrepareOptions,
): PreparedRequest {
  const id = options.id ?? generateRequestId();
  return prepareRequest(buildLogoutRequest({ ...logout, id, destination: options.destination }), id, options);
}

/** A LogoutResponse answering the IdP's LogoutRequest. */
export function prepareLogoutResponse(
  logout: Omit<LogoutResponseOptions, "id" | "destination">,
  options: Omit<PrepareOptions, "parameter">,
): PreparedRequest {
  const id = options.id ?? generateRequestId();
  return prepareRequest(buildLogoutResponse({ ...logout, id, destination: options.destination }), id, { ...options, parameter: "SAMLResponse" });
}
