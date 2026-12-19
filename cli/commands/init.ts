import { parseArgs } from "node:util";
import { existsSync } from "node:fs";
import { resolve, relative, dirname } from "node:path";
import {
    getProfilePaths,
    profileFlagPrefix,
    type CommandContext,
} from "../profiles";
import { BIN } from "../util";

function renderHelp(profile: string): string {
    const paths = getProfilePaths(profile);
    return `
SAML Profile Config Generator

Scaffolds profile configs (response-config.ts and saml-config.ts) and
generates a self-signed cert/key pair for signing.

Usage: ${BIN} [--profile <name>] init [options]

Options:
  -o, --output <path>           Response config path (default: ${paths.responseConfig})
      --cert-dir <path>         Directory for generated certs (default: ${paths.certDir})
      --idp-entity-id <id>      IdP entity ID (default: https://saml-tool.local/idp)
      --sso-url <url>           IdP SSO URL for SP config (default: http://localhost:3000/receive)
      --sp-entity-id <id>       SP entity ID (default: http://localhost:3000/metadata)
      --acs-url <url>           SP Assertion Consumer Service URL (default: http://localhost:3000/receive)
      --name-id <value>         Default subject NameID (default: testuser@example.com)
      --skip-cert               Don't generate a cert/key (use if you already have one)
      --cert-cn <name>          Common Name for the self-signed cert (default: SAML Tool Test IdP)
      --cert-days <n>           Validity period in days (default: 3650)
  -f, --force                   Overwrite existing config / certs
  -h, --help                    Show this help
`;
}

export async function run(argv: string[], ctx: CommandContext) {
    const paths = getProfilePaths(ctx.profile);

    const { values } = parseArgs({
        args: argv,
        options: {
            output: { type: "string", short: "o" },
            "cert-dir": { type: "string" },
            "idp-entity-id": { type: "string", default: "https://saml-tool.local/idp" },
            "sso-url": { type: "string", default: "http://localhost:3000/receive" },
            "sp-entity-id": { type: "string", default: "http://localhost:3000/metadata" },
            "acs-url": { type: "string", default: "http://localhost:3000/receive" },
            "name-id": { type: "string", default: "testuser@example.com" },
            "skip-cert": { type: "boolean", default: false },
            "cert-cn": { type: "string", default: "SAML Tool Test IdP" },
            "cert-days": { type: "string", default: "3650" },
            force: { type: "boolean", short: "f", default: false },
            help: { type: "boolean", short: "h", default: false },
        },
        allowPositionals: false,
    });

    if (values.help) {
        console.log(renderHelp(ctx.profile));
        process.exit(0);
    }

    const customOutput = values.output !== undefined;
    const outputPath = resolve((values.output as string | undefined) ?? paths.responseConfig);
    const certDir = resolve((values["cert-dir"] as string | undefined) ?? paths.certDir);
    const certPath = resolve(certDir, "idp-cert.pem");
    const keyPath = resolve(certDir, "idp-key.pem");

    if (existsSync(outputPath) && !values.force) {
        console.error(`✖ Config already exists at ${outputPath}. Use --force to overwrite.`);
        process.exit(1);
    }

    const writeSamlConfig = !customOutput;
    if (writeSamlConfig && existsSync(paths.samlConfig) && !values.force) {
        console.error(`✖ SP config already exists at ${paths.samlConfig}. Use --force to overwrite.`);
        process.exit(1);
    }

    if (!values["skip-cert"]) {
        if ((existsSync(certPath) || existsSync(keyPath)) && !values.force) {
            console.error(`✖ Cert or key already exists in ${certDir}. Use --force to overwrite.`);
            process.exit(1);
        }
        await generateSelfSignedCert({
            certDir,
            certPath,
            keyPath,
            commonName: values["cert-cn"] as string,
            days: parseInt(values["cert-days"] as string, 10),
        });
    }

    // Resolve cert/key paths relative to the config file so the config is portable.
    const configDir = dirname(outputPath);
    const relCert = relative(configDir, certPath);
    const relKey = relative(configDir, keyPath);

    const configContents = renderResponseConfig({
        idpEntityId: values["idp-entity-id"] as string,
        spEntityId: values["sp-entity-id"] as string,
        acsUrl: values["acs-url"] as string,
        nameId: values["name-id"] as string,
        certPath: relCert,
        keyPath: relKey,
        skipCert: values["skip-cert"] as boolean,
        typesImport: typesImportPath(configDir, "response-config.ts"),
    });

    await Bun.write(outputPath, configContents);

    if (writeSamlConfig) {
        const samlConfigContents = renderSamlConfig({
            idpEntityId: values["idp-entity-id"] as string,
            ssoUrl: values["sso-url"] as string,
            spEntityId: values["sp-entity-id"] as string,
            acsUrl: values["acs-url"] as string,
            typesImport: typesImportPath(dirname(paths.samlConfig), "saml-config.ts"),
        });
        await Bun.write(paths.samlConfig, samlConfigContents);
    }

    console.log(`Profile: ${paths.name}`);
    console.log(`✓ Wrote response config to ${outputPath}`);
    if (writeSamlConfig) {
        console.log(`✓ Wrote SP config       to ${paths.samlConfig}`);
    }
    if (!values["skip-cert"]) {
        console.log(`✓ Wrote cert            to ${certPath}`);
        console.log(`✓ Wrote key             to ${keyPath}`);
    }

    const prefix = profileFlagPrefix(ctx.profile);
    console.log(`\nNext steps:
  1. (Optional) edit ${outputPath} — tweak attributes, signing flags, session.
  2. Start the receiver:    ${BIN} ${prefix}receiver
  3. Send a Response:       ${BIN} ${prefix}response`);
}

interface GenCertOpts {
    certDir: string;
    certPath: string;
    keyPath: string;
    commonName: string;
    days: number;
}

async function generateSelfSignedCert(opts: GenCertOpts): Promise<void> {
    await Bun.$`mkdir -p ${opts.certDir}`.quiet();
    const subj = `/CN=${opts.commonName}`;
    // RSA 2048 self-signed; SHA-256 signature on the cert itself.
    await Bun.$`openssl req -x509 -nodes -newkey rsa:2048 -sha256 \
        -keyout ${opts.keyPath} -out ${opts.certPath} \
        -days ${opts.days} -subj ${subj}`.quiet();
}

interface RenderResponseOpts {
    idpEntityId: string;
    spEntityId: string;
    acsUrl: string;
    nameId: string;
    certPath: string;
    keyPath: string;
    skipCert: boolean;
    /** Relative import path for the SAMLResponseConfig type, if available. */
    typesImport?: string;
}

function renderResponseConfig(o: RenderResponseOpts): string {
    const certBlock = o.skipCert
        ? `        // Provide either inline PEM strings or paths. Required when signing.
        // certificatePath: "certs/idp-cert.pem",
        // privateKeyPath: "certs/idp-key.pem",`
        : `        certificatePath: ${JSON.stringify(o.certPath)},
        privateKeyPath: ${JSON.stringify(o.keyPath)},`;

    const header = o.typesImport
        ? `import type { SAMLResponseConfig } from ${JSON.stringify(o.typesImport)};\n\nexport const responseConfig: SAMLResponseConfig = {`
        : `export const responseConfig = {`;

    return `${header}
    idp: {
        entityId: ${JSON.stringify(o.idpEntityId)},
${certBlock}
    },

    sp: {
        entityId: ${JSON.stringify(o.spEntityId)},
        assertionConsumerServiceURL: ${JSON.stringify(o.acsUrl)},
    },

    subject: {
        nameId: ${JSON.stringify(o.nameId)},
        nameIdFormat: "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress",
    },

    // Custom claims / session params. Strings, arrays, or { value, nameFormat, friendlyName }.
    attributes: {
        "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress": ${JSON.stringify(o.nameId)},
        "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/name": "Test User",
        "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/givenname": "Test",
        "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/surname": "User",
        groups: {
            value: ["users", "admins"],
            nameFormat: "urn:oasis:names:tc:SAML:2.0:attrname-format:basic",
        },
    },

    session: {
        // sessionIndex: "_session-id-here",
        authnContextClassRef: "urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport",
        notBeforeOffsetSeconds: -60,
        notOnOrAfterOffsetSeconds: 300,
    },

    signing: {
        signResponse: false,
        signAssertion: true,
        signatureAlgorithm: "rsa-sha256",
        digestAlgorithm: "sha256",
    },

    // inResponseTo: "_request-id-from-authnrequest",
    // relayState: "https://your-app.example.com/dashboard",
};
`;
}

interface RenderSamlOpts {
    idpEntityId: string;
    ssoUrl: string;
    spEntityId: string;
    acsUrl: string;
    typesImport?: string;
}

function renderSamlConfig(o: RenderSamlOpts): string {
    const header = o.typesImport
        ? `import type { SAMLConfig } from ${JSON.stringify(o.typesImport)};\n\nexport const defaultConfig: SAMLConfig = {`
        : `export const defaultConfig = {`;

    return `${header}
    sp: {
        entityId: ${JSON.stringify(o.spEntityId)},
        assertionConsumerServiceURL: ${JSON.stringify(o.acsUrl)},
        nameIDFormat: "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress",
    },

    idp: {
        // IdP metadata URL or file. When set, the entityID, endpoints and signing
        // certificates come from it, and ssoUrl defaults to its SSO endpoint.
        // metadata: "https://idp.example.com/saml/app_123/metadata",
        ssoUrl: ${JSON.stringify(o.ssoUrl)},
        entityId: ${JSON.stringify(o.idpEntityId)},
    },

    request: {
        binding: "POST",
        forceAuthn: false,
        isPassive: false,
        protocolBinding: "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST",
    },
};
`;
}

/**
 * When running from a source checkout AND writing inside the repo, point the
 * generated config at the type definition so editors can type-check it.
 * Compiled binaries and configs under ~/.saml-tool are emitted untyped.
 */
function typesImportPath(configDir: string, fileName: string): string | undefined {
    if (Bun.isStandaloneExecutable) return undefined;
    const repoRoot = resolve(import.meta.dir, "../..");
    const relFromRepo = relative(repoRoot, configDir);
    if (relFromRepo.startsWith("..")) return undefined;

    const typesFile = resolve(repoRoot, "lib", fileName);
    if (!existsSync(typesFile)) return undefined;
    const rel = relative(configDir, typesFile).replace(/\\/g, "/").replace(/\.ts$/, "");
    return rel.startsWith(".") ? rel : `./${rel}`;
}
