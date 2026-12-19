/**
 * SAML Configuration Interface
 *
 * This file contains only the TypeScript interface for SAML configuration.
 * Your actual configuration data should be in .saml-config.ts (gitignored).
 *
 * To get started, copy this example to .saml-config.ts:
 *
 * ```
 * import type { SAMLConfig } from "./saml-config";
 *
 * export const defaultConfig: SAMLConfig = {
 *     sp: {
 *         entityId: "https://saml-tool.io",
 *         assertionConsumerServiceURL: "http://localhost:3000/receive",
 *         nameIDFormat: "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress",
 *     },
 *     idp: {
 *         // Optional: read entityID, endpoints and signing certs from the IdP's metadata.
 *         // metadata: "https://your-idp.example.com/metadata",
 *         ssoUrl: "https://your-idp.example.com",
 *         entityId: "https://your-idp.example.com",
 *     },
 *     request: {
 *         binding: "POST",
 *         forceAuthn: false,
 *         isPassive: false,
 *         protocolBinding: "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST",
 *     },
 * };
 * ```
 */
export interface SAMLConfig {
    // Service Provider (SP) configuration
    sp: {
        entityId: string;
        assertionConsumerServiceURL: string;
        nameIDFormat?: string;
        /** Single Logout URL (default: the ACS URL; the receiver takes both). */
        sloUrl?: string;
        /**
         * PEM cert/key the SP signs requests with, inline or as paths (relative
         * to this file). Default: the profile's certs/idp-cert.pem and
         * certs/idp-key.pem, which `saml-tool init` generates.
         */
        certificate?: string;
        privateKey?: string;
        certificatePath?: string;
        privateKeyPath?: string;
    };

    // Identity Provider (IdP) configuration
    idp: {
        /**
         * IdP metadata, as an http(s) URL or a file path. When set, the IdP's
         * entityID, SSO/SLO endpoints and signing certificates come from it,
         * and ssoUrl defaults to its SSO endpoint for the chosen binding.
         */
        metadata?: string;
        ssoUrl: string;
        entityId: string;
    };

    // Request configuration
    request: {
        binding: "POST" | "GET";
        forceAuthn?: boolean;
        isPassive?: boolean;
        protocolBinding?: string;
        /**
         * Sign AuthnRequests and LogoutRequests with the SP's key (sp.certificate*).
         * Unset: sign when the IdP's metadata says WantAuthnRequestsSigned.
         * --sign / --no-sign override it.
         */
        sign?: boolean;
    };
}
