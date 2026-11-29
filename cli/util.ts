import { existsSync } from "node:fs";
import { unlink } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import type { SAMLConfig } from "../lib/saml-config";
import { config as exampleConfig } from "../examples/example-config";

/** Name of the CLI as users invoke it, used in help text. */
export const BIN = "saml-tool";

export const DEFAULT_SAML_CONFIG_PATH = ".saml-config.ts";

/**
 * Load an SP-side SAML config from the user's working directory.
 *
 * Configs are always loaded at runtime (never bundled), so a compiled binary
 * picks up whatever config sits next to where it's run. With no explicit path
 * and no `.saml-config.ts` present, falls back to the example config.
 */
export async function loadSamlConfig(path?: string): Promise<SAMLConfig> {
  const abs = resolve(path ?? DEFAULT_SAML_CONFIG_PATH);
  if (!existsSync(abs)) {
    if (path) throw new Error(`Config not found at ${abs}`);
    console.error(`ℹ No ${DEFAULT_SAML_CONFIG_PATH} in ${process.cwd()}; using example defaults.`);
    return structuredClone(exampleConfig);
  }
  const mod = await import(abs);
  const config: SAMLConfig | undefined = mod.defaultConfig ?? mod.default ?? mod.config;
  if (!config) throw new Error(`${abs} must export 'defaultConfig' (or default / config).`);
  return structuredClone(config);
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
