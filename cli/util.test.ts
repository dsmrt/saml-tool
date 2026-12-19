import { afterEach, beforeEach, describe, expect, test } from "bun:test";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { config as exampleConfig } from "../examples/example-config";
import { getProfilePaths } from "./profiles";
import { loadSpSigningMaterial } from "./util";
import { SP } from "../test/fixtures/keys";

let home: string;
let previousHome: string | undefined;

beforeEach(() => {
  previousHome = process.env.SAML_TOOL_HOME;
  home = mkdtempSync(join(tmpdir(), "saml-tool-util-"));
  process.env.SAML_TOOL_HOME = home;
});

afterEach(() => {
  if (previousHome === undefined) delete process.env.SAML_TOOL_HOME;
  else process.env.SAML_TOOL_HOME = previousHome;
  rmSync(home, { recursive: true, force: true });
});

describe("loadSpSigningMaterial", () => {
  test("is undefined when the profile has no cert", async () => {
    expect(await loadSpSigningMaterial(undefined, undefined, "default")).toBeUndefined();
  });

  test("defaults to the profile's certs that init generates", async () => {
    const { certDir } = getProfilePaths("default");
    mkdirSync(certDir, { recursive: true });
    writeFileSync(join(certDir, "idp-cert.pem"), SP.certificate);
    writeFileSync(join(certDir, "idp-key.pem"), SP.privateKey);
    expect(await loadSpSigningMaterial(undefined, undefined, "default")).toMatchObject({
      certificate: SP.certificate,
      privateKey: SP.privateKey,
    });
  });

  test("reads paths in saml-config.ts relative to it, and refuses only one of the pair", async () => {
    const configPath = join(home, "cfg", "saml-config.ts");
    mkdirSync(join(home, "cfg", "keys"), { recursive: true });
    writeFileSync(join(home, "cfg", "keys", "c.pem"), SP.certificate);
    writeFileSync(join(home, "cfg", "keys", "k.pem"), SP.privateKey);
    const config = { ...exampleConfig, sp: { ...exampleConfig.sp, certificatePath: "keys/c.pem", privateKeyPath: "keys/k.pem" } };
    expect((await loadSpSigningMaterial(config, configPath, "default"))?.privateKey).toBe(SP.privateKey);
    const half = { ...exampleConfig, sp: { ...exampleConfig.sp, certificatePath: "keys/c.pem" } };
    await expect(loadSpSigningMaterial(half, configPath, "default")).rejects.toThrow(/both/);
  });
});
