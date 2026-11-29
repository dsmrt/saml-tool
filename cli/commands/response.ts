import { parseArgs } from "node:util";
import type { SAMLResponseConfig } from "../../lib/response-config";
import {
    buildAndSignResponse,
    encodeForPost,
    buildPostForm,
    loadResponseConfig,
    ResponseConfigNotFoundError,
} from "../../lib/saml-response-lib";
import { BIN, openHtmlInBrowser } from "../util";
import { getProfilePaths, profileFlagPrefix, type CommandContext } from "../profiles";

function renderHelp(profile: string): string {
    const paths = getProfilePaths(profile);
    return `
SAML Response Sender

Loads a response config (created via "${BIN} init"), builds a
SAML Response (optionally signed), and either prints the XML/HTML or
opens it in a browser to POST to the SP.

Usage: ${BIN} [--profile <name>] response [options]

Options:
  -c, --config <path>           Config file (default: ${paths.responseConfig})
  -o, --output <type>           xml | html | encoded | browser (default: browser)
  -d, --destination <url>       Override SP ACS URL
  -n, --name-id <value>         Override subject NameID
  -r, --relay-state <value>     Override RelayState
      --in-response-to <id>     Override InResponseTo
      --no-sign-response        Force signResponse=false
      --no-sign-assertion       Force signAssertion=false
      --sign-response           Force signResponse=true
      --sign-assertion          Force signAssertion=true
  -h, --help                    Show this help
`;
}

export async function run(argv: string[], ctx: CommandContext) {
    const paths = getProfilePaths(ctx.profile);
    const { values } = parseArgs({
        args: argv,
        options: {
            config: { type: "string", short: "c" },
            output: { type: "string", short: "o", default: "browser" },
            destination: { type: "string", short: "d" },
            "name-id": { type: "string", short: "n" },
            "relay-state": { type: "string", short: "r" },
            "in-response-to": { type: "string" },
            "no-sign-response": { type: "boolean", default: false },
            "no-sign-assertion": { type: "boolean", default: false },
            "sign-response": { type: "boolean", default: false },
            "sign-assertion": { type: "boolean", default: false },
            help: { type: "boolean", short: "h", default: false },
        },
        allowPositionals: false,
    });

    if (values.help) {
        console.log(renderHelp(ctx.profile));
        process.exit(0);
    }

    const configPath = (values.config as string | undefined) ?? paths.responseConfig;

    let config: SAMLResponseConfig;
    try {
        config = await loadResponseConfig(configPath);
    } catch (err) {
        if (err instanceof ResponseConfigNotFoundError) {
            console.error(`✖ ${err.message}`);
            console.error(`  Generate one with: ${BIN} ${profileFlagPrefix(ctx.profile)}init`);
        } else {
            console.error(`✖ ${(err as Error).message}`);
        }
        process.exit(1);
    }

    // CLI overrides
    if (values.destination) config.sp.assertionConsumerServiceURL = values.destination as string;
    if (values["name-id"]) config.subject.nameId = values["name-id"] as string;
    if (values["relay-state"] !== undefined) config.relayState = values["relay-state"] as string;
    if (values["in-response-to"]) config.inResponseTo = values["in-response-to"] as string;
    if (values["sign-response"]) config.signing.signResponse = true;
    if (values["sign-assertion"]) config.signing.signAssertion = true;
    if (values["no-sign-response"]) config.signing.signResponse = false;
    if (values["no-sign-assertion"]) config.signing.signAssertion = false;

    const { xml, responseId, assertionId } = buildAndSignResponse(config);

    console.log(`\n📋 SAML Response:`);
    console.log(`  Destination:   ${config.sp.assertionConsumerServiceURL}`);
    console.log(`  IdP issuer:    ${config.idp.entityId}`);
    console.log(`  SP audience:   ${config.sp.entityId}`);
    console.log(`  Subject:       ${config.subject.nameId}`);
    console.log(`  Response ID:   ${responseId}`);
    console.log(`  Assertion ID:  ${assertionId}`);
    console.log(`  Sign Response: ${config.signing.signResponse}`);
    console.log(`  Sign Assertion: ${config.signing.signAssertion}`);
    if (config.relayState) console.log(`  RelayState:    ${config.relayState}`);
    if (config.inResponseTo) console.log(`  InResponseTo:  ${config.inResponseTo}`);
    console.log();

    const output = values.output as string;

    if (output === "xml") {
        console.log(xml);
        return;
    }

    const encoded = encodeForPost(xml);

    if (output === "encoded") {
        console.log(encoded);
        return;
    }

    const form = buildPostForm(
        config.sp.assertionConsumerServiceURL,
        encoded,
        config.relayState,
    );

    if (output === "html") {
        console.log(form);
        return;
    }

    if (output === "browser") {
        console.log(`🌐 Opening browser to POST Response...`);
        const tmpFile = await openHtmlInBrowser(form, "saml-response");
        console.log(`   Temp file: ${tmpFile}\n`);
        return;
    }

    console.error(`✖ Unknown output type: ${output}. Use xml | html | encoded | browser.`);
    process.exit(1);
}
