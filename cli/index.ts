#!/usr/bin/env bun
import pkg from "../package.json" with { type: "json" };
import { BIN } from "./util";

type Command = {
  summary: string;
  load: () => Promise<{ run: (argv: string[]) => Promise<void> }>;
};

// Commands load lazily so e.g. `authn` doesn't pay for the receiver's UI bundle.
const COMMANDS: Record<string, Command> = {
  authn: {
    summary: "Build and send a SAML AuthnRequest (SP → IdP)",
    load: () => import("./commands/authn"),
  },
  response: {
    summary: "Build, sign and POST a SAML Response (IdP → SP)",
    load: () => import("./commands/response"),
  },
  init: {
    summary: "Scaffold a response config and self-signed signing cert",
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
};

function printHelp() {
  const width = Math.max(...Object.keys(COMMANDS).map((n) => n.length));
  const list = Object.entries(COMMANDS)
    .map(([name, cmd]) => `  ${name.padEnd(width)}  ${cmd.summary}`)
    .join("\n");
  console.log(`
🔐 SAML Testing Tool v${pkg.version}

Usage: ${BIN} <command> [options]

Commands:
${list}

Run '${BIN} <command> --help' for command options.
`);
}

async function main(argv: string[]) {
  const [name, ...rest] = argv;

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
  await run(rest);
}

main(process.argv.slice(2)).catch((err) => {
  console.error("Error:", err instanceof Error ? err.message : err);
  process.exit(1);
});
