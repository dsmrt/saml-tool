import { parseArgs } from "node:util";
import { endpointFor, loadIdpMetadata, type IdpDescriptor } from "../../lib/idp-metadata";
import { autoPostHtml } from "../../lib/outgoing";
import { prepareLogoutRequest } from "../../lib/sp-requests";
import { BIN, loadSamlConfig, loadSpSigningMaterial, openHtmlInBrowser, openInBrowser, signFlag } from "../util";
import { getProfilePaths, type CommandContext } from "../profiles";

function renderHelp(profile: string): string {
  const paths = getProfilePaths(profile);
  return `
Build and send an SP LogoutRequest (SP-initiated Single Logout)

Usage: ${BIN} [--profile <name>] logout --name-id <id> [options]

Options:
  -b, --binding <POST|GET>      Binding (default: POST)
  -d, --destination <url>       IdP SLO URL (default: from --idp-metadata for the binding)
      --idp-metadata <url|file> IdP metadata (default: idp.metadata in the config)
  -e, --entityId <id>           SP entity ID, the Issuer (default: sp.entityId)
      --name-id <value>         The NameID to log out (required)
      --name-id-format <uri>    Its Format (default: sp.nameIDFormat)
      --session-index <value>   A SessionIndex to include
  -r, --relayState <state>      RelayState
      --sign / --no-sign        Sign with the SP's key (default: request.sign, else as the
                                IdP's metadata asks with WantAuthnRequestsSigned)
  -o, --output <type>           json, url, html, xml, browser (default: browser)
  -c, --config <file>           SP config (default: ${paths.samlConfig})
  -h, --help                    Show this help

'-o json' prints { id, binding, destination, url?, form? { SAMLRequest, RelayState? } },
so a script can send the request itself and check the LogoutResponse with
'${BIN} verify logout --in-response-to <id>'.

Examples:
  ${BIN} logout --idp-metadata https://idp.example.com/saml/app_1/metadata --name-id ada@example.com --sign
  ${BIN} logout -b GET -o json --idp-metadata md.xml --name-id ada@example.com --session-index _abc
`;
}

export async function run(argv: string[], ctx: CommandContext) {
  const { values } = parseArgs({
    args: argv,
    options: {
      binding: { type: "string", short: "b", default: "POST" },
      destination: { type: "string", short: "d" },
      "idp-metadata": { type: "string" },
      entityId: { type: "string", short: "e" },
      "name-id": { type: "string" },
      "name-id-format": { type: "string" },
      "session-index": { type: "string" },
      relayState: { type: "string", short: "r" },
      sign: { type: "boolean" },
      "no-sign": { type: "boolean" },
      output: { type: "string", short: "o", default: "browser" },
      config: { type: "string", short: "c" },
      help: { type: "boolean", short: "h" },
    },
  });
  if (values.help) {
    console.log(renderHelp(ctx.profile));
    process.exit(0);
  }

  try {
    const binding = values.binding === "GET" ? "GET" : values.binding === "POST" ? "POST" : undefined;
    if (!binding) throw new Error(`--binding must be POST or GET, not "${values.binding}".`);
    if (!values["name-id"]) throw new Error("--name-id is required.");
    const config = await loadSamlConfig(values.config, ctx.profile);
    const metadataSource = values["idp-metadata"] ?? config.idp.metadata;
    const idp: IdpDescriptor | undefined = metadataSource ? await loadIdpMetadata(metadataSource) : undefined;
    const destination =
      values.destination ??
      (idp && endpointFor(idp.sloEndpoints, binding)?.location) ??
      (() => {
        throw new Error(idp ? `The IdP advertises no SingleLogoutService for ${binding}; pass -d.` : "Pass -d <IdP SLO URL> or --idp-metadata.");
      })();

    const sign = signFlag(values, config);
    const material = await loadSpSigningMaterial(config, values.config, ctx.profile);
    if (sign === true && !material) throw new Error("--sign needs the SP's certificate and key: run `saml-tool init`.");
    const signing = sign === false ? undefined : sign === true || idp?.wantAuthnRequestsSigned ? material : undefined;

    const { xml, message } = prepareLogoutRequest(
      {
        issuer: values.entityId ?? config.sp.entityId,
        nameId: values["name-id"],
        nameIdFormat: values["name-id-format"] ?? config.sp.nameIDFormat,
        sessionIndex: values["session-index"],
      },
      { binding, destination, relayState: values.relayState, signing },
    );

    switch (values.output) {
      case "json":
        console.log(JSON.stringify(message, null, 2));
        return;
      case "xml":
        console.log(xml);
        return;
      case "url":
      case "html":
        console.log(message.url ?? autoPostHtml(message, "SAML LogoutRequest"));
        return;
      default:
        console.log(`LogoutRequest ${message.id} → ${destination} (${binding}${signing ? ", signed" : ""})`);
        if (message.url) await openInBrowser(message.url);
        else console.log(`Temp file: ${await openHtmlInBrowser(autoPostHtml(message, "SAML LogoutRequest"), "saml-logout")}`);
    }
  } catch (error) {
    console.error(`✖ ${(error as Error).message}`);
    process.exit(1);
  }
}
