import { parseArgs } from "node:util";
import { loadIdpMetadata } from "../../lib/idp-metadata";
import { readInbound, readInputSource } from "../../lib/inbound";
import { verifyLogoutMessage } from "../../lib/logout";
import { verifySamlResponse } from "../../lib/sp-verifier";
import { BIN, loadSamlConfigIfPresent } from "../util";
import { getProfilePaths, type CommandContext } from "../profiles";

function renderHelp(profile: string): string {
  const paths = getProfilePaths(profile);
  return `
Verify a SAML message as an SP would, headless: prints JSON and exits 1 when
it's REJECTED (2 on a usage error).

Usage:
  ${BIN} [--profile <name>] verify response --input <file|-> [options]
  ${BIN} [--profile <name>] verify logout   --input <file|-> [options]

The input is the message's XML; its base64 (SAMLResponse/SAMLRequest, deflated
or not); a form body (SAMLResponse=…&RelayState=…); or, for logout, an
HTTP-Redirect URL or query, whose SigAlg/Signature is verified over the query.

Common options:
  -i, --input <file|->          The message (- for stdin)
      --idp-metadata <url|file> IdP metadata (default: idp.metadata in ${paths.samlConfig})
      --now <iso>               Evaluate time checks at this instant (default: now)
  -c, --config <path>           SP config (default: ${paths.samlConfig})

verify response:
      --acs <url>               The ACS URL (default: sp.assertionConsumerServiceURL)
      --audience <entityId>     The SP entityID (default: sp.entityId)
      --in-response-to <id>     The AuthnRequest's ID; omit for IdP-initiated

verify logout (a LogoutRequest or LogoutResponse):
      --slo <url>               The SP's SLO URL (default: sp.sloUrl, else the ACS URL)
      --in-response-to <id>     For a LogoutResponse: the LogoutRequest's ID (omit to skip)

Output: { outcome, checks: [{ id, ok, detail }], subject?, attributes? }

Examples:
  ${BIN} verify response --idp-metadata https://idp.example.com/saml/app_1/metadata \\
    --acs http://localhost:3000/receive --audience http://localhost:3000/metadata \\
    --in-response-to _abc123 --input response.b64
  curl -s ... | ${BIN} verify logout --idp-metadata md.xml --slo http://localhost:3000/receive -i -
`;
}

export async function run(argv: string[], ctx: CommandContext) {
  const [mode, ...rest] = argv;
  if (!mode || mode === "-h" || mode === "--help" || mode === "help") {
    console.log(renderHelp(ctx.profile));
    process.exit(mode ? 0 : 2);
  }
  if (mode !== "response" && mode !== "logout") {
    console.error(`✖ Unknown mode '${mode}'. Use 'response' or 'logout'.`);
    process.exit(2);
  }

  const { values } = parseArgs({
    args: rest,
    options: {
      input: { type: "string", short: "i" },
      "idp-metadata": { type: "string" },
      acs: { type: "string" },
      audience: { type: "string" },
      slo: { type: "string" },
      "in-response-to": { type: "string" },
      now: { type: "string" },
      config: { type: "string", short: "c" },
      help: { type: "boolean", short: "h" },
    },
    allowPositionals: false,
  });
  if (values.help) {
    console.log(renderHelp(ctx.profile));
    process.exit(0);
  }

  const usage = (message: string): never => {
    console.error(`✖ ${message}`);
    process.exit(2);
  };

  try {
    if (!values.input) usage("--input <file|-> is required.");
    const config = await loadSamlConfigIfPresent(values.config, ctx.profile);
    const metadataSource = values["idp-metadata"] ?? config?.idp.metadata ?? usage("--idp-metadata is required (or set idp.metadata in the profile).");
    const now = values.now ? new Date(values.now) : undefined;
    if (now && Number.isNaN(now.getTime())) usage(`--now "${values.now}" is not an instant.`);

    const [idp, input] = await Promise.all([loadIdpMetadata(metadataSource), readInputSource(values.input!)]);
    const inbound = readInbound(input);

    if (mode === "response") {
      const acsUrl = values.acs ?? config?.sp.assertionConsumerServiceURL ?? usage("--acs is required.");
      const audience = values.audience ?? config?.sp.entityId ?? usage("--audience is required.");
      const result = verifySamlResponse(inbound.xml, {
        idpEntityId: idp.entityId,
        idpCertificates: idp.signingCertificatesPem,
        acsUrl,
        audience,
        inResponseTo: values["in-response-to"],
        now,
      });
      print({ ...result, relayState: inbound.relayState });
      process.exit(result.outcome === "accepted" ? 0 : 1);
    }

    const sloUrl = values.slo ?? config?.sp.sloUrl ?? config?.sp.assertionConsumerServiceURL ?? usage("--slo is required.");
    const inResponseTo = values["in-response-to"];
    const result = verifyLogoutMessage(inbound.xml, {
      idpEntityId: idp.entityId,
      idpCertificates: idp.signingCertificatesPem,
      sloUrl,
      awaiting: inResponseTo === undefined ? undefined : (id) => id === inResponseTo,
      rawQuery: inbound.rawQuery,
      now,
    });
    print({ ...result, binding: inbound.rawQuery !== undefined ? "HTTP-Redirect" : "HTTP-POST", relayState: inbound.relayState });
    process.exit(result.outcome === "accepted" ? 0 : 1);
  } catch (error) {
    console.error(`✖ ${(error as Error).message}`);
    process.exit(2);
  }
}

function print(value: unknown) {
  console.log(JSON.stringify(value, null, 2));
}
