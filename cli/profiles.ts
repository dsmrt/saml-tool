import { existsSync, readdirSync, statSync } from "node:fs";
import { homedir } from "node:os";
import { join, resolve } from "node:path";

export const DEFAULT_PROFILE = "default";
export const SAML_CONFIG_FILENAME = "saml-config.ts";
export const RESPONSE_CONFIG_FILENAME = "response-config.ts";
export const CERTS_DIRNAME = "certs";

const PROFILE_NAME_RE = /^[a-zA-Z0-9][a-zA-Z0-9._-]*$/;

export interface ProfilePaths {
  name: string;
  dir: string;
  samlConfig: string;
  responseConfig: string;
  certDir: string;
}

export interface ProfileInfo extends ProfilePaths {
  hasSamlConfig: boolean;
  hasResponseConfig: boolean;
  hasCerts: boolean;
}

export interface CommandContext {
  profile: string;
  explicitProfile: boolean;
}

/**
 * Root directory for saml-tool state and configs.
 * Defaults to ~/.saml-tool, overridable via SAML_TOOL_HOME.
 */
export function getSamlToolHome(): string {
  const envHome = process.env.SAML_TOOL_HOME?.trim();
  return envHome ? resolve(envHome) : join(homedir(), ".saml-tool");
}

/** Directory containing all profile subdirectories. */
export function getProfilesDir(): string {
  return join(getSamlToolHome(), "profiles");
}

/** Validate a profile name so it cannot escape the profiles directory. */
export function validateProfileName(name: string): string {
  const trimmed = name.trim();
  if (!trimmed) {
    throw new Error("Profile name cannot be empty.");
  }
  if (trimmed === "." || trimmed === ".." || !PROFILE_NAME_RE.test(trimmed)) {
    throw new Error(
      `Invalid profile name '${name}'. Use letters, numbers, '.', '_' or '-', starting with a letter or number.`,
    );
  }
  return trimmed;
}

/** Resolve all standard config/cert paths for a profile. */
export function getProfilePaths(profile: string = DEFAULT_PROFILE): ProfilePaths {
  const name = validateProfileName(profile);
  const dir = join(getProfilesDir(), name);
  return {
    name,
    dir,
    samlConfig: join(dir, SAML_CONFIG_FILENAME),
    responseConfig: join(dir, RESPONSE_CONFIG_FILENAME),
    certDir: join(dir, CERTS_DIRNAME),
  };
}

/** List all existing profiles under ~/.saml-tool/profiles/. */
export function listProfiles(): ProfileInfo[] {
  const root = getProfilesDir();
  if (!existsSync(root)) return [];

  const entries = readdirSync(root)
    .filter((entry) => {
      if (!PROFILE_NAME_RE.test(entry)) return false;
      try {
        return statSync(join(root, entry)).isDirectory();
      } catch {
        return false;
      }
    })
    .sort((a, b) => {
      if (a === DEFAULT_PROFILE) return -1;
      if (b === DEFAULT_PROFILE) return 1;
      return a.localeCompare(b);
    });

  return entries.map((name) => {
    const paths = getProfilePaths(name);
    return {
      ...paths,
      hasSamlConfig: existsSync(paths.samlConfig),
      hasResponseConfig: existsSync(paths.responseConfig),
      hasCerts: existsSync(paths.certDir),
    };
  });
}

/**
 * Format the `--profile <name> ` prefix for CLI hints, or empty string for the
 * default profile.
 */
export function profileFlagPrefix(profile: string): string {
  return profile === DEFAULT_PROFILE ? "" : `--profile ${profile} `;
}

/**
 * Extract `--profile <name>` or `--profile=<name>` from anywhere in argv
 * (before `--`), falling back to $SAML_TOOL_PROFILE or "default".
 */
export function extractProfileArg(argv: string[]): {
  profile: string;
  explicitProfile: boolean;
  rest: string[];
} {
  let cliProfile: string | undefined;
  const rest: string[] = [];

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i]!;
    if (arg === "--") {
      rest.push(...argv.slice(i));
      break;
    }
    if (arg === "--profile") {
      const next = argv[i + 1];
      if (!next || next.startsWith("-")) {
        throw new Error("--profile requires a profile name.");
      }
      cliProfile = next;
      i++;
      continue;
    }
    if (arg.startsWith("--profile=")) {
      const val = arg.slice("--profile=".length);
      if (!val) {
        throw new Error("--profile requires a profile name.");
      }
      cliProfile = val;
      continue;
    }
    rest.push(arg);
  }

  if (cliProfile !== undefined) {
    return {
      profile: validateProfileName(cliProfile),
      explicitProfile: true,
      rest,
    };
  }

  const envProfile = process.env.SAML_TOOL_PROFILE?.trim();
  if (envProfile) {
    return {
      profile: validateProfileName(envProfile),
      explicitProfile: false,
      rest,
    };
  }

  return {
    profile: DEFAULT_PROFILE,
    explicitProfile: false,
    rest,
  };
}
