import { parseArgs } from "node:util";
import type { IdpDescriptor } from "../../lib/idp-metadata";
import { autoPostHtml } from "../../lib/outgoing";
import type { SigningKey } from "../../lib/request-signing";
import type { SAMLConfig } from "../../lib/saml-config";
import { prepareAuthnRequest } from "../../lib/sp-requests";
import {
  BIN,
  applyIdpMetadata,
  loadSamlConfig,
  loadSpSigningMaterial,
  openHtmlInBrowser,
  openInBrowser,
  signFlag,
} from "../util";
import { getProfilePaths, type CommandContext } from "../profiles";

export async function run(argv: string[], ctx: CommandContext) {
  const { values } = parseArgs({
    args: argv,
    options: {
      binding: {
        type: "string",
        short: "b",
        default: "POST",
      },
      destination: {
        type: "string",
        short: "d",
      },
      "idp-metadata": {
        type: "string",
      },
      entityId: {
        type: "string",
        short: "e",
      },
      acsUrl: {
        type: "string",
        short: "a",
      },
      output: {
        type: "string",
        short: "o",
        default: "browser",
      },
      relayState: {
        type: "string",
        short: "r",
      },
      forceAuthn: {
        type: "boolean",
        short: "f",
        default: false,
      },
      isPassive: {
        type: "boolean",
        short: "p",
        default: false,
      },
      sign: {
        type: "boolean",
      },
      "no-sign": {
        type: "boolean",
      },
      config: {
        type: "string",
        short: "c",
      },
      help: {
        type: "boolean",
        short: "h",
      },
    },
  });

  if (values.help) {
    const profilePaths = getProfilePaths(ctx.profile);
    console.log(`
SAML AuthnRequest Testing Tool

Usage: ${BIN} [--profile <name>] authn [options]

Options:
  -b, --binding <POST|GET>      Binding type (default: POST)
  -d, --destination <url>       IdP SSO URL destination (default: from --idp-metadata, else config)
      --idp-metadata <url|file> IdP metadata; sets the IdP entityID and the SSO URL for the binding
  -e, --entityId <id>           SP entity ID
  -a, --acsUrl <url>            Assertion Consumer Service URL
  -o, --output <type>           Output type: url, html, xml, json, browser (default: browser)
      --sign / --no-sign        Sign the request with the SP's key: an XML signature for POST,
                                SigAlg + Signature on the query for GET (default: request.sign
                                in the config, else as the IdP's metadata asks)
  -r, --relayState <state>      RelayState parameter
  -f, --forceAuthn              Force authentication
  -p, --isPassive               Passive authentication
  -c, --config <file>           Load configuration from file (default: ${profilePaths.samlConfig})
  -h, --help                    Show this help message

Examples:
  # Send POST binding request and open in browser
  ${BIN} authn -b POST -d https://idp.example.com/sso

  # Generate GET binding URL
  ${BIN} authn -b GET -d https://idp.example.com/sso -o url

  # Discover the IdP's SSO endpoint from its metadata
  ${BIN} authn -b GET --idp-metadata https://idp.example.com/saml/app_123/metadata

  # A signed request, for an IdP with WantAuthnRequestsSigned
  ${BIN} authn -b GET --sign --idp-metadata https://idp.example.com/saml/app_123/metadata

  # For scripts: the request's ID and what to send, as JSON
  ${BIN} authn -o json --idp-metadata https://idp.example.com/saml/app_123/metadata

  # Output raw XML
  ${BIN} authn -o xml

  # Use a named profile
  ${BIN} --profile project-a authn

  # Use custom config file
  ${BIN} authn -c my-config.ts
`);
    process.exit(0);
  }

  // Load configuration
  let config: SAMLConfig;
  try {
    config = await loadSamlConfig(values.config, ctx.profile);
  } catch (error) {
    console.error(`Error loading config file: ${(error as Error).message}`);
    process.exit(1);
  }

  // Override with CLI options
  if (values.destination) {
    config.idp.ssoUrl = values.destination;
  }
  if (values.entityId) {
    config.sp.entityId = values.entityId;
  }
  if (values.acsUrl) {
    config.sp.assertionConsumerServiceURL = values.acsUrl;
  }
  if (values.binding === "POST" || values.binding === "GET") {
    config.request.binding = values.binding;
  }
  let idp: IdpDescriptor | undefined;
  try {
    idp = await applyIdpMetadata(config, values["idp-metadata"], Boolean(values.destination));
  } catch (error) {
    console.error(`Error loading IdP metadata: ${(error as Error).message}`);
    process.exit(1);
  }
  if (values.forceAuthn) {
    config.request.forceAuthn = true;
  }
  if (values.isPassive) {
    config.request.isPassive = true;
  }

  let signing: SigningKey | undefined;
  try {
    const sign = signFlag(values, config);
    const material = await loadSpSigningMaterial(config, values.config, ctx.profile);
    if (sign === true && !material) {
      throw new Error("--sign needs the SP's certificate and key: run `saml-tool init`, or set sp.certificatePath and sp.privateKeyPath.");
    }
    signing = sign === false ? undefined : sign === true || idp?.wantAuthnRequestsSigned ? material : undefined;
  } catch (error) {
    console.error(`Error: ${(error as Error).message}`);
    process.exit(1);
  }

  const binding = config.request.binding;
  const { xml, message } = prepareAuthnRequest(config, {
    binding,
    destination: config.idp.ssoUrl,
    relayState: values.relayState,
    signing,
  });
  const output = values.output as string;

  if (output === "json") {
    console.log(JSON.stringify(message, null, 2));
    return;
  }

  console.log(`\n📋 SAML Configuration:`);
  console.log(`  Binding: ${binding}`);
  console.log(`  Destination: ${config.idp.ssoUrl}`);
  console.log(`  SP Entity ID: ${config.sp.entityId}`);
  console.log(`  ACS URL: ${config.sp.assertionConsumerServiceURL}`);
  console.log(`  Request ID: ${message.id}`);
  console.log(`  Signed: ${signing ? (binding === "GET" ? "yes (query signature)" : "yes (XML signature)") : "no"}\n`);

  if (output === "xml") {
    console.log("Raw SAML AuthnRequest:");
    console.log(xml);
    return;
  }

  if (message.url) {
    if (output === "browser") {
      console.log(`🌐 Opening browser with GET binding...`);
      console.log(`URL: ${message.url}\n`);
      await openInBrowser(message.url);
    } else {
      if (output === "url") console.log("Redirect URL:");
      console.log(message.url);
    }
    return;
  }

  const postForm = autoPostHtml(message, "SAML POST Binding");
  if (output === "browser") {
    console.log(`🌐 Opening browser with POST binding...`);
    const tmpFile = await openHtmlInBrowser(postForm, "saml-post");
    console.log(`Temp file: ${tmpFile}\n`);
  } else {
    if (output === "html") console.log("HTML POST Form:");
    console.log(postForm);
  }
}
