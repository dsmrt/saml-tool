import { existsSync, statSync } from "node:fs";
import { unlink } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import type { SAMLConfig } from "../lib/saml-config";
import { bindingUri, endpointFor, loadIdpMetadata, type IdpDescriptor } from "../lib/idp-metadata";
import { config as exampleConfig } from "../examples/example-config";
import { DEFAULT_PROFILE, getProfilePaths } from "./profiles";

/** Name of the CLI as users invoke it, used in help text. */
export const BIN = "saml-tool";

/**
 * Load an SP-side SAML config from an explicit path or the active profile.
 *
 * Configs are always loaded at runtime (never bundled), so a compiled binary
 * picks up the user's profile config from ~/.saml-tool/profiles/<profile>/.
 * With no explicit path and no profile config present, falls back to the
 * built-in example defaults.
 */
export async function loadSamlConfig(
  path?: string,
  profile: string = DEFAULT_PROFILE,
): Promise<SAMLConfig> {
  const profilePaths = getProfilePaths(profile);
  const abs = resolve(path ?? profilePaths.samlConfig);
  if (!existsSync(abs)) {
    if (path) throw new Error(`Config not found at ${abs}`);
    console.error(`ℹ No saml-config.ts in profile '${profilePaths.name}' (${abs}); using example defaults.`);
    return structuredClone(exampleConfig);
  }
  const mod = await import(`${abs}?v=${statSync(abs).mtimeMs}`);
  const config: SAMLConfig | undefined = mod.defaultConfig ?? mod.default ?? mod.config;
  if (!config) throw new Error(`${abs} must export 'defaultConfig' (or default / config).`);
  return structuredClone(config);
}

/** The profile's saml-config.ts (or `path`), or undefined when there is none. Unlike loadSamlConfig, no example fallback. */
export async function loadSamlConfigIfPresent(path: string | undefined, profile: string): Promise<SAMLConfig | undefined> {
  const abs = resolve(path ?? getProfilePaths(profile).samlConfig);
  if (!existsSync(abs)) {
    if (path) throw new Error(`Config not found at ${abs}`);
    return undefined;
  }
  return loadSamlConfig(abs, profile);
}

/** Open a URL or file with the platform's default handler. */
export async function openInBrowser(target: string): Promise<void> {
  const cmd =
    process.platform === "darwin"
      ? ["open", target]
      : process.platform === "win32"
        ? ["cmd", "/c", "start", "", target]
        : ["xdg-open", target];
  await Bun.$`${cmd}`.quiet();
}

/**
 * Write HTML to a temp file, open it in the browser, and delete it shortly
 * after (long enough for the browser to load it). Returns the temp file path.
 */
export async function openHtmlInBrowser(html: string, prefix: string): Promise<string> {
  const tmpFile = join(tmpdir(), `${prefix}-${Date.now()}.html`);
  await Bun.write(tmpFile, html);
  await openInBrowser(tmpFile);
  setTimeout(() => unlink(tmpFile).catch(() => {}), 5000);
  return tmpFile;
}

/**
 * Overlay IdP metadata onto an SP config: the IdP's entityID always, and the
 * SSO URL for `config.request.binding` unless `explicitDestination` says the
 * user gave one with -d. Returns the parsed metadata, or undefined when
 * neither `source` nor the config names any.
 */
export async function applyIdpMetadata(
  config: SAMLConfig,
  source: string | undefined,
  explicitDestination: boolean,
): Promise<IdpDescriptor | undefined> {
  const from = source ?? config.idp.metadata;
  if (!from) return undefined;
  const idp = await loadIdpMetadata(from);
  config.idp.metadata = from;
  config.idp.entityId = idp.entityId;
  if (!explicitDestination) {
    const endpoint = endpointFor(idp.ssoEndpoints, config.request.binding);
    if (!endpoint) {
      const advertised = idp.ssoEndpoints.map((e) => e.binding).join(", ") || "none";
      throw new Error(
        `IdP metadata has no SingleSignOnService for ${bindingUri(config.request.binding)} (advertised: ${advertised}). Pass -d, or pick another binding with -b.`,
      );
    }
    config.idp.ssoUrl = endpoint.location;
  }
  return idp;
}
