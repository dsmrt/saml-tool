import { test, expect, describe, beforeEach, afterEach } from "bun:test";
import { mkdtempSync, mkdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  DEFAULT_PROFILE,
  extractProfileArg,
  getProfilePaths,
  getProfilesDir,
  getSamlToolHome,
  listProfiles,
  profileFlagPrefix,
  validateProfileName,
} from "./profiles";

describe("profiles", () => {
  const origHome = process.env.SAML_TOOL_HOME;
  const origProfile = process.env.SAML_TOOL_PROFILE;
  let tempHome: string;

  beforeEach(() => {
    tempHome = mkdtempSync(join(tmpdir(), "saml-tool-test-"));
    process.env.SAML_TOOL_HOME = tempHome;
    delete process.env.SAML_TOOL_PROFILE;
  });

  afterEach(() => {
    if (origHome === undefined) delete process.env.SAML_TOOL_HOME;
    else process.env.SAML_TOOL_HOME = origHome;
    if (origProfile === undefined) delete process.env.SAML_TOOL_PROFILE;
    else process.env.SAML_TOOL_PROFILE = origProfile;
    rmSync(tempHome, { recursive: true, force: true });
  });

  test("resolves home and profile paths under SAML_TOOL_HOME", () => {
    expect(getSamlToolHome()).toBe(tempHome);
    expect(getProfilesDir()).toBe(join(tempHome, "profiles"));

    const paths = getProfilePaths("project-a");
    expect(paths.name).toBe("project-a");
    expect(paths.dir).toBe(join(tempHome, "profiles", "project-a"));
    expect(paths.samlConfig).toBe(join(tempHome, "profiles", "project-a", "saml-config.ts"));
    expect(paths.responseConfig).toBe(join(tempHome, "profiles", "project-a", "response-config.ts"));
    expect(paths.certDir).toBe(join(tempHome, "profiles", "project-a", "certs"));
  });

  test("validates profile names and rejects path traversal", () => {
    expect(validateProfileName("default")).toBe("default");
    expect(validateProfileName("project-a")).toBe("project-a");
    expect(validateProfileName("staging_1.2")).toBe("staging_1.2");

    expect(() => validateProfileName("")).toThrow();
    expect(() => validateProfileName("..")).toThrow();
    expect(() => validateProfileName("../evil")).toThrow();
    expect(() => validateProfileName("a/b")).toThrow();
    expect(() => validateProfileName("has space")).toThrow();
    expect(() => validateProfileName("-leading-dash")).toThrow();
  });

  test("extractProfileArg handles --profile before or after command", () => {
    expect(extractProfileArg(["--profile", "project-a", "init", "--force"])).toEqual({
      profile: "project-a",
      explicitProfile: true,
      rest: ["init", "--force"],
    });

    expect(extractProfileArg(["init", "--profile=project-b", "--force"])).toEqual({
      profile: "project-b",
      explicitProfile: true,
      rest: ["init", "--force"],
    });

    expect(extractProfileArg(["response", "-o", "xml"])).toEqual({
      profile: DEFAULT_PROFILE,
      explicitProfile: false,
      rest: ["response", "-o", "xml"],
    });
  });

  test("extractProfileArg respects SAML_TOOL_PROFILE env var", () => {
    process.env.SAML_TOOL_PROFILE = "env-prof";
    expect(extractProfileArg(["response"])).toEqual({
      profile: "env-prof",
      explicitProfile: false,
      rest: ["response"],
    });

    // CLI flag overrides env var
    expect(extractProfileArg(["--profile", "cli-prof", "response"])).toEqual({
      profile: "cli-prof",
      explicitProfile: true,
      rest: ["response"],
    });
  });

  test("extractProfileArg throws on missing --profile value", () => {
    expect(() => extractProfileArg(["--profile"])).toThrow();
    expect(() => extractProfileArg(["--profile", "--help"])).toThrow();
    expect(() => extractProfileArg(["--profile="])).toThrow();
  });

  test("listProfiles returns default first, then alphabetical", () => {
    expect(listProfiles()).toEqual([]);

    const bDir = getProfilePaths("beta").dir;
    const dDir = getProfilePaths("default").dir;
    const aDir = getProfilePaths("alpha").dir;

    mkdirSync(join(bDir, "certs"), { recursive: true });
    mkdirSync(dDir, { recursive: true });
    mkdirSync(aDir, { recursive: true });
    writeFileSync(getProfilePaths("beta").responseConfig, "export default {};");
    writeFileSync(getProfilePaths("alpha").samlConfig, "export default {};");

    const profiles = listProfiles();
    expect(profiles.map((p) => p.name)).toEqual(["default", "alpha", "beta"]);
    expect(profiles[1]!.hasSamlConfig).toBe(true);
    expect(profiles[1]!.hasResponseConfig).toBe(false);
    expect(profiles[2]!.hasResponseConfig).toBe(true);
    expect(profiles[2]!.hasCerts).toBe(true);
  });

  test("profileFlagPrefix omits default profile", () => {
    expect(profileFlagPrefix("default")).toBe("");
    expect(profileFlagPrefix("project-a")).toBe("--profile project-a ");
  });
});
