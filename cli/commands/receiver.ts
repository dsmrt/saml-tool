import { parseArgs } from "node:util";
import { decodeSAMLMessage } from "../../lib/saml-decoder";
import { autoPostHtml, type OutgoingMessage } from "../../lib/outgoing";
import { parseRedirectQuery, type LogoutVerification } from "../../lib/logout";
import { ServiceProvider, logoutAnswerEndpoint, type NotVerified, type ReceivedMessage } from "../../lib/service-provider";
import type { ResponseVerification } from "../../lib/sp-verifier";
import {
  buildAndSignResponse,
  buildPostForm,
  encodeForPost,
  loadResponseConfig,
  planSpInitiatedResponse,
  previewSpInitiatedResponse,
  type ReceivedAuthnRequest,
} from "../../lib/saml-response-lib";
import receiverHtml from "../../src/index.html";
import { BIN, loadSamlConfigIfPresent, loadSpSigningMaterial, signFlag } from "../util";
import { getProfilePaths, profileFlagPrefix, type CommandContext } from "../profiles";

let latestMessage: ReceivedMessage | null = null;

function logVerification(verification: ResponseVerification | LogoutVerification | NotVerified) {
  if (verification.outcome === "not-verified") {
    console.log(`\n   ⚠️  NOT VERIFIED: ${verification.reason}`);
    return;
  }
  console.log(`\n   ${verification.outcome === "accepted" ? "✅ ACCEPTED" : "❌ REJECTED"}`);
  for (const check of verification.checks) {
    console.log(`      ${check.ok ? "✓" : "✗"} ${check.id}: ${check.detail}`);
  }
  if ("subject" in verification && verification.subject) console.log(`   Subject: ${verification.subject.nameId}`);
}

function renderHelp(profile: string): string {
  const paths = getProfilePaths(profile);
  return `
SAML Receiver

Starts a local server that receives and decodes SAML messages, with a web UI
for inspecting them and answering AuthnRequests (SP-initiated login).

Usage: ${BIN} [--profile <name>] receiver [options]

Options:
  -p, --port <n>                Port to listen on (default: $PORT or 3000)
  -c, --config <path>           Response config for answering AuthnRequests
                                (default: $SAML_RESPONSE_CONFIG or ${paths.responseConfig})

Verifying Responses (SP side):
      --idp-metadata <url|file> IdP metadata to verify Responses against
                                (default: idp.metadata in ${paths.samlConfig})
      --sp-entity-id <id>       This SP's entityID, the expected Audience
                                (default: sp.entityId from the SP config, else http://localhost:<port>/metadata)
      --acs-url <url>           This SP's ACS URL, the expected Destination and Recipient
                                (default: sp.assertionConsumerServiceURL, else http://localhost:<port>/receive)
      --slo-url <url>           This SP's Single Logout URL (default: sp.sloUrl, else the ACS URL)
      --sp-config <path>        SP config (default: ${paths.samlConfig})
      --sign / --no-sign        Sign AuthnRequests and LogoutRequests with the SP's key
                                (default: request.sign in the SP config, else as the IdP's
                                metadata asks with WantAuthnRequestsSigned)

The SP's own metadata is served at /metadata, with its signing certificate
(sp.certificatePath in the SP config, else ${paths.certDir}/idp-cert.pem).
  -h, --help                    Show this help
`;
}

/** The latest message as an AuthnRequest we can answer, or null. */
function latestAuthnRequest(): ReceivedAuthnRequest | null {
  if (latestMessage?.parsed.messageType !== "AuthnRequest") return null;
  const { parsed, relayState } = latestMessage;
  return {
    id: parsed.id,
    issuer: parsed.issuer,
    assertionConsumerServiceURL: parsed.assertionConsumerServiceURL,
    protocolBinding: parsed.protocolBinding,
    relayState,
  };
}

/** Sends the browser on with a message: a redirect for HTTP-Redirect, an auto-posting form for HTTP-POST. */
function sendOutgoing(message: OutgoingMessage, title: string): Response {
  return message.url
    ? Response.redirect(message.url, 302)
    : new Response(autoPostHtml(message, title), { headers: { "Content-Type": "text/html; charset=utf-8" } });
}

function htmlError(message: string, status: number, title = "Cannot send SAML Response"): Response {
  const escaped = message.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
  return new Response(
    `<!DOCTYPE html><html><body style="font-family:system-ui;padding:2rem"><h1>${title}</h1><p>${escaped}</p><p><a href="/">Back to the receiver</a></p></body></html>`,
    { status, headers: { "Content-Type": "text/html; charset=utf-8" } },
  );
}

export async function run(argv: string[], ctx: CommandContext) {
  const profilePaths = getProfilePaths(ctx.profile);
  const { values } = parseArgs({
    args: argv,
    options: {
      port: { type: "string", short: "p", default: process.env.PORT ?? "3000" },
      config: { type: "string", short: "c" },
      "sp-config": { type: "string" },
      "idp-metadata": { type: "string" },
      "sp-entity-id": { type: "string" },
      "acs-url": { type: "string" },
      "slo-url": { type: "string" },
      sign: { type: "boolean" },
      "no-sign": { type: "boolean" },
      help: { type: "boolean", short: "h", default: false },
    },
    allowPositionals: false,
  });

  if (values.help) {
    console.log(renderHelp(ctx.profile));
    process.exit(0);
  }

  const responseConfigPath =
    (values.config as string | undefined) ??
    (ctx.explicitProfile ? profilePaths.responseConfig : process.env.SAML_RESPONSE_CONFIG) ??
    profilePaths.responseConfig;
  const initCommand = `${BIN} ${profileFlagPrefix(ctx.profile)}init`;

  const port = Number(values.port);
  const spConfig = await loadSamlConfigIfPresent(values["sp-config"], ctx.profile);
  const sp = new ServiceProvider({
    entityId: values["sp-entity-id"] ?? spConfig?.sp.entityId ?? `http://localhost:${port}/metadata`,
    acsUrl: values["acs-url"] ?? spConfig?.sp.assertionConsumerServiceURL ?? `http://localhost:${port}/receive`,
    idpMetadata: values["idp-metadata"] ?? spConfig?.idp.metadata,
    nameIdFormat: spConfig?.sp.nameIDFormat,
    sloUrl: values["slo-url"] ?? spConfig?.sp.sloUrl,
    signing: await loadSpSigningMaterial(spConfig, values["sp-config"], ctx.profile),
    sign: signFlag(values, spConfig),
    forceAuthn: spConfig?.request.forceAuthn,
    isPassive: spConfig?.request.isPassive,
  });

  async function receive(req: Request, encoded: string | null, binding: "GET" | "POST", relayState?: string, rawQuery?: string) {
    if (!encoded) return new Response("No SAMLRequest or SAMLResponse parameter found", { status: 400 });
    try {
      const message: ReceivedMessage = await decodeSAMLMessage(encoded, binding, relayState);
      console.log(`\n📨 Received ${message.parsed.messageType ?? "SAML message"} via ${binding} binding`);
      console.log(`   RelayState: ${relayState || "(none)"}`);
      console.log(`   Issuer: ${message.parsed.issuer || "Unknown"}`);
      console.log(`   ID: ${message.parsed.id || "Unknown"}`);

      const type = message.parsed.messageType;
      if (type === "Response") {
        message.verification = await sp.receiveResponse(message.xml);
        logVerification(message.verification);
      } else if (type === "LogoutRequest" || type === "LogoutResponse") {
        const verification = await sp.receiveLogout(message.xml, binding === "GET" ? rawQuery : undefined);
        message.verification = verification;
        logVerification(verification);
        if (verification.outcome === "accepted" && verification.kind === "LogoutRequest" && verification.id) {
          const idp = await sp.requireIdp();
          const endpoint = logoutAnswerEndpoint(idp, binding);
          if (endpoint) {
            message.logoutAnswer = {
              requestId: verification.id,
              destination: endpoint.location,
              binding: endpoint.binding.endsWith("HTTP-POST") ? "POST" : "GET",
              signed: Boolean(sp.signingKeyFor(idp)),
            };
          }
        }
      }
      latestMessage = message;
      return Response.redirect(new URL("/", req.url).toString(), 302);
    } catch (error) {
      console.error(`Error processing ${binding} request:`, error);
      return new Response(`Error: ${error}`, { status: 500 });
    }
  }

  console.log("🚀 Starting SAML Receiver Server...\n");

  const server = Bun.serve({
    port,
    routes: {
      "/": receiverHtml,

      "/receive": {
        GET: async (req) => {
          const url = new URL(req.url);
          const rawQuery = url.search.slice(1);
          // Read the message from the segment its signature covers (see parseRedirectQuery);
          // a query that can't be trusted is still decoded, and its verdict says why.
          const query = parseRedirectQuery(rawQuery);
          return receive(
            req,
            query.message?.value ?? url.searchParams.get("SAMLRequest") ?? url.searchParams.get("SAMLResponse"),
            "GET",
            (query.relayState?.value ?? url.searchParams.get("RelayState")) || undefined,
            rawQuery,
          );
        },
        POST: async (req) => {
          const form = await req.formData();
          const field = (name: string) => {
            const value = form.get(name);
            return typeof value === "string" && value !== "" ? value : null;
          };
          return receive(req, field("SAMLRequest") ?? field("SAMLResponse"), "POST", field("RelayState") ?? undefined);
        },
      },

      // SP-initiated logout: a LogoutRequest for the last signed-on subject (or ?nameId=…) to the IdP's SLO endpoint.
      "/logout": {
        GET: async (req) => {
          const url = new URL(req.url);
          const param = (name: string) => url.searchParams.get(name) || undefined;
          const binding = param("binding") === "redirect" ? "GET" : "POST";
          try {
            const { message, signed } = await sp.startLogout(
              binding,
              { nameId: param("nameId"), nameIdFormat: param("nameIdFormat"), sessionIndex: param("sessionIndex") },
              param("RelayState"),
            );
            console.log(`\n📤 LogoutRequest ${message.id}${signed ? " (signed)" : ""} via ${binding === "GET" ? "HTTP-Redirect" : "HTTP-POST"} to ${message.destination}`);
            return sendOutgoing(message, "Logging out");
          } catch (error) {
            return htmlError((error as Error).message, 502, "Cannot start logout");
          }
        },
      },

      // Answer the IdP's accepted LogoutRequest (the latest message) with a LogoutResponse.
      "/logout/respond": {
        POST: async (req) => {
          const form = await req.formData();
          const verification = latestMessage?.verification;
          if (!latestMessage?.logoutAnswer || !verification || verification.outcome !== "accepted" || !("kind" in verification)) {
            return htmlError("The latest message is not an accepted LogoutRequest.", 409, "Cannot answer logout");
          }
          if (latestMessage.logoutAnswer.requestId !== form.get("requestId")) {
            return htmlError("A newer message arrived since this page loaded. Go back and try again.", 409, "Cannot answer logout");
          }
          try {
            const { message, signed } = await sp.answerLogout(verification, latestMessage.logoutAnswer.binding, latestMessage.relayState);
            latestMessage.logoutAnswer = undefined;
            console.log(`\n📤 LogoutResponse ${message.id}${signed ? " (signed)" : ""} answering ${verification.id} to ${message.destination}`);
            return sendOutgoing(message, "Answering logout");
          } catch (error) {
            return htmlError((error as Error).message, 502, "Cannot answer logout");
          }
        },
      },

      // This SP's metadata, so the default entityID (http://localhost:<port>/metadata) resolves.
      "/metadata": {
        GET: async () => new Response(await sp.metadata(), { headers: { "Content-Type": "application/samlmetadata+xml; charset=utf-8" } }),
      },

      // SP-initiated sign-on: build an AuthnRequest, remember its ID, send the browser to the IdP.
      "/login": {
        GET: async (req) => {
          const url = new URL(req.url);
          const binding = url.searchParams.get("binding") === "redirect" ? "GET" : "POST";
          const relayState = url.searchParams.get("RelayState") ?? undefined;
          try {
            const message = await sp.startLogin(binding, relayState || undefined);
            console.log(`\n📤 AuthnRequest ${message.id} via ${binding === "GET" ? "HTTP-Redirect" : "HTTP-POST"} to ${message.destination}`);
            return sendOutgoing(message, "Signing on");
          } catch (error) {
            return htmlError((error as Error).message, 502, "Cannot start sign-on");
          }
        },
      },

      // The SP's settings and the IdP it trusts, for the UI.
      "/api/sp": {
        GET: async () => {
          let idp: unknown = null;
          let idpError: string | undefined;
          try {
            idp = (await sp.idp()) ?? null;
          } catch (error) {
            idpError = (error as Error).message;
          }
          const signing = await sp.requestSigning();
          return Response.json({
            // Never the private key.
            settings: {
              entityId: sp.settings.entityId,
              acsUrl: sp.settings.acsUrl,
              sloUrl: sp.sloUrl,
              idpMetadata: sp.settings.idpMetadata,
              sign: signing.signs,
              signReason: signing.reason,
              hasCertificate: Boolean(sp.settings.signing),
            },
            idp,
            idpError,
            pendingRequests: sp.requests.list().map((p) => ({ id: p.id, issuedAt: new Date(p.issuedAt).toISOString(), ...p.info })),
            pendingLogouts: sp.logouts.list().map((p) => ({ id: p.id, issuedAt: new Date(p.issuedAt).toISOString(), ...p.info })),
            session: sp.session ?? null,
          });
        },
      },

      "/api/latest": {
        GET: () => {
          return Response.json(latestMessage);
        },
      },

      // Preview the Response we'd send back for the latest AuthnRequest (SP-initiated login).
      "/api/sp-response": {
        GET: async () => {
          const request = latestAuthnRequest();
          if (!request) return Response.json(null);
          const preview = await previewSpInitiatedResponse(request, responseConfigPath);
          return Response.json({ ...preview, initCommand });
        },
      },

      // Build a Response to the latest AuthnRequest and auto-POST it to the SP's ACS URL.
      "/respond": {
        POST: async (req) => {
          const formData = await req.formData();
          const requestId = formData.get("requestId");
          const request = latestAuthnRequest();

          if (!request) {
            return htmlError("The latest received message is not an AuthnRequest.", 409);
          }
          if (request.id !== requestId) {
            return htmlError(
              `A newer message arrived since this page loaded (expected request ${requestId}, latest is ${request.id}). Go back and try again.`,
              409,
            );
          }

          try {
            const { config } = planSpInitiatedResponse(await loadResponseConfig(responseConfigPath), request);
            const { xml, responseId } = buildAndSignResponse(config);

            console.log("\n📤 Sending SAML Response (SP-initiated)");
            console.log(`   InResponseTo: ${config.inResponseTo}`);
            console.log(`   Response ID:  ${responseId}`);
            console.log(`   Destination:  ${config.sp.assertionConsumerServiceURL}`);
            console.log(`   Subject:      ${config.subject.nameId}`);
            console.log(`   RelayState:   ${config.relayState || "(none)"}`);

            const form = buildPostForm(config.sp.assertionConsumerServiceURL, encodeForPost(xml), config.relayState);
            return new Response(form, { headers: { "Content-Type": "text/html; charset=utf-8" } });
          } catch (error) {
            console.error("Error building SP-initiated Response:", error);
            return htmlError((error as Error).message, 500);
          }
        },
      },
    },

    // Compiled binaries serve the prebuilt UI; HMR only applies when running from source.
    development: Bun.isStandaloneExecutable ? false : { hmr: true },
  });

  const prefix = profileFlagPrefix(ctx.profile);
  console.log(`✅ SAML Receiver running at http://localhost:${server.port}`);
  console.log(`   Profile: ${ctx.profile} (${responseConfigPath})`);
  console.log(`   SP entityID: ${sp.settings.entityId}`);
  console.log(`   SP ACS URL:  ${sp.settings.acsUrl}`);
  console.log(`   SP SLO URL:  ${sp.sloUrl}`);
  console.log(`   SP metadata: http://localhost:${server.port}/metadata${sp.settings.signing ? "" : " (no signing certificate)"}`);
  console.log(
    `   Request signing: ${sp.settings.sign === undefined ? "as the IdP's metadata asks" : sp.settings.sign ? "on" : "off"}${sp.settings.signing ? "" : " (no key)"}`,
  );
  console.log(`   IdP metadata: ${sp.settings.idpMetadata ?? "(none: Responses are decoded but not verified)"}`);
  sp.idp()?.then(
    (idp) => console.log(`   IdP: ${idp.entityId} (${idp.signingCertificatesPem.length} signing certificate(s))`),
    (error) => console.error(`   ⚠️  IdP metadata: ${(error as Error).message}`),
  );
  console.log(`\n📍 Send SAML messages to: http://localhost:${server.port}/receive`);
  if (sp.settings.idpMetadata) {
    console.log(`🔑 Sign on (SP-initiated): http://localhost:${server.port}/login?binding=post  (or binding=redirect)`);
  }
  console.log(`\nExample commands:`);
  console.log(`  ${BIN} ${prefix}authn -d http://localhost:${server.port}/receive`);
  console.log(`  ${BIN} ${prefix}authn -d http://localhost:${server.port}/receive -b GET`);
  console.log(`  ${BIN} ${prefix}authn -d http://localhost:${server.port}/receive -r "https://example.com/return"\n`);
}
