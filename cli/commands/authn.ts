import { parseArgs } from "node:util";
import type { SAMLConfig } from "../../lib/saml-config";
import {
  buildAuthnRequest,
  encodeForRedirect,
  encodeForPost,
  buildRedirectUrl,
  buildPostForm,
} from "../../lib/saml-lib";
import { BIN, applyIdpMetadata, loadSamlConfig, openHtmlInBrowser, openInBrowser } from "../util";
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
  -o, --output <type>           Output type: url, html, xml, browser (default: browser)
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
  try {
    await applyIdpMetadata(config, values["idp-metadata"], Boolean(values.destination));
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

  // Generate AuthnRequest
  const authnRequest = buildAuthnRequest(config);

  console.log(`\n📋 SAML Configuration:`);
  console.log(`  Binding: ${config.request.binding}`);
  console.log(`  Destination: ${config.idp.ssoUrl}`);
  console.log(`  SP Entity ID: ${config.sp.entityId}`);
  console.log(`  ACS URL: ${config.sp.assertionConsumerServiceURL}\n`);

  // Output based on type
  const output = values.output as string;

  if (output === "xml") {
    console.log("Raw SAML AuthnRequest:");
    console.log(authnRequest);
    return;
  }

  if (config.request.binding === "GET") {
    const encodedRequest = await encodeForRedirect(authnRequest);
    const redirectUrl = buildRedirectUrl(config, encodedRequest, values.relayState as string);

    if (output === "url") {
      console.log("Redirect URL:");
      console.log(redirectUrl);
    } else if (output === "browser") {
      console.log(`🌐 Opening browser with GET binding...`);
      console.log(`URL: ${redirectUrl}\n`);
      await openInBrowser(redirectUrl);
    } else {
      console.log(redirectUrl);
    }
  } else {
    // POST binding
    const encodedRequest = encodeForPost(authnRequest);
    const postForm = buildPostForm(config, encodedRequest, values.relayState as string);

    if (output === "html") {
      console.log("HTML POST Form:");
      console.log(postForm);
    } else if (output === "browser") {
      console.log(`🌐 Opening browser with POST binding...`);
      const tmpFile = await openHtmlInBrowser(postForm, "saml-post");
      console.log(`Temp file: ${tmpFile}\n`);
    } else {
      console.log(postForm);
    }
  }
}
