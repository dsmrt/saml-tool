#!/usr/bin/env bun
import pkg from "../package.json" with { type: "json" };
import {
  DEFAULT_PROFILE,
  extractProfileArg,
  getProfilesDir,
  type CommandContext,
} from "./profiles";
import { BIN } from "./util";

type Command = {
  summary: string;
  load: () => Promise<{ run: (argv: string[], ctx: CommandContext) => Promise<void> }>;
};

// Commands load lazily so e.g. `authn` doesn't pay for the receiver's UI bundle.
const COMMANDS: Record<string, Command> = {
  authn: {
    summary: "Build and send a SAML AuthnRequest (SP → IdP)",
    load: () => import("./commands/authn"),
  },
  logout: {
    summary: "Build and send an SP LogoutRequest (SP-initiated Single Logout)",
    load: () => import("./commands/logout"),
  },
  verify: {
    summary: "Verify a Response or logout message headless: JSON out, exit 1 if REJECTED",
    load: () => import("./commands/verify"),
  },
  response: {
    summary: "Build, sign and POST a SAML Response (IdP → SP)",
    load: () => import("./commands/response"),
  },
  init: {
    summary: "Scaffold profile configs and self-signed signing cert",
    load: () => import("./commands/init"),
  },
  metadata: {
    summary: "Generate IdP or SP metadata XML",
    load: () => import("./commands/metadata"),
  },
  receiver: {
    summary: "Run a local server that receives and decodes SAML messages",
    load: () => import("./commands/receiver"),
  },
  profiles: {
    summary: "List, inspect, or remove config profiles",
    load: () => import("./commands/profiles"),
  },
};

function printHelp() {
  const width = Math.max(...Object.keys(COMMANDS).map((n) => n.length));
  const list = Object.entries(COMMANDS)
    .map(([name, cmd]) => `  ${name.padEnd(width)}  ${cmd.summary}`)
    .join("\n");
  console.log(`
🔐 SAML Testing Tool v${pkg.version}

Usage: ${BIN} [--profile <name>] <command> [options]

Global options:
  --profile <name>  Target a named config profile (default: $SAML_TOOL_PROFILE or "${DEFAULT_PROFILE}")
                    Profiles are stored in ${getProfilesDir()}/<name>/

Commands:
${list}

Run '${BIN} <command> --help' for command options.
`);
}

async function main(argv: string[]) {
  const { profile, explicitProfile, rest: filtered } = extractProfileArg(argv);
  const [name, ...rest] = filtered;

  if (!name || name === "help" || name === "-h" || name === "--help") {
    printHelp();
    return;
  }
  if (name === "-v" || name === "--version" || name === "version") {
    console.log(pkg.version);
    return;
  }

  const command = COMMANDS[name];
  if (!command) {
    console.error(`✖ Unknown command '${name}'.`);
    printHelp();
    process.exit(1);
  }

  const { run } = await command.load();
  await run(rest, { profile, explicitProfile });
}

main(process.argv.slice(2)).catch((err) => {
  console.error("Error:", err instanceof Error ? err.message : err);
  process.exit(1);
});
