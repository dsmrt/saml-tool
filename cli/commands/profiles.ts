import { existsSync } from "node:fs";
import { rm } from "node:fs/promises";
import {
  DEFAULT_PROFILE,
  getProfilePaths,
  getProfilesDir,
  listProfiles,
  type CommandContext,
} from "../profiles";
import { BIN } from "../util";

const HELP = `
SAML Tool Profiles

Manage configuration profiles stored in ${getProfilesDir()}/.

Usage:
  ${BIN} profiles [list]          List all configured profiles
  ${BIN} profiles path [name]     Print the directory path for a profile
  ${BIN} profiles rm <name>       Delete a profile and its configs/certs

Examples:
  ${BIN} --profile project-a init
  ${BIN} profiles
  ${BIN} profiles path project-a
  ${BIN} profiles rm project-a
`;

export async function run(argv: string[], ctx: CommandContext) {
  if (argv.includes("-h") || argv.includes("--help")) {
    console.log(HELP);
    process.exit(0);
  }

  const [sub = "list", arg] = argv;

  if (sub === "list" || sub === "ls") {
    const profiles = listProfiles();
    if (profiles.length === 0) {
      console.log(`No profiles found in ${getProfilesDir()}.`);
      console.log(`Create one with: ${BIN} init  (or ${BIN} --profile <name> init)`);
      return;
    }

    const width = Math.max(...profiles.map((p) => p.name.length));
    console.log(`Profiles in ${getProfilesDir()}:\n`);
    for (const p of profiles) {
      const marker = p.name === ctx.profile ? "*" : " ";
      const parts = [
        p.hasResponseConfig && "response-config.ts",
        p.hasSamlConfig && "saml-config.ts",
        p.hasCerts && "certs/",
      ].filter(Boolean);
      const summary = parts.length > 0 ? parts.join(", ") : "(empty)";
      console.log(` ${marker} ${p.name.padEnd(width)}  ${summary}`);
    }
    return;
  }

  if (sub === "path") {
    const target = arg ?? ctx.profile ?? DEFAULT_PROFILE;
    console.log(getProfilePaths(target).dir);
    return;
  }

  if (sub === "rm" || sub === "delete" || sub === "remove") {
    if (!arg) {
      console.error(`✖ Usage: ${BIN} profiles rm <name>`);
      process.exit(1);
    }
    const paths = getProfilePaths(arg);
    if (!existsSync(paths.dir)) {
      console.error(`✖ Profile '${paths.name}' does not exist at ${paths.dir}`);
      process.exit(1);
    }
    await rm(paths.dir, { recursive: true, force: true });
    console.log(`✓ Removed profile '${paths.name}' (${paths.dir})`);
    return;
  }

  console.error(`✖ Unknown subcommand '${sub}'.`);
  console.log(HELP);
  process.exit(1);
}
