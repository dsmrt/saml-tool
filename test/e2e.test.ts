/**
 * End to end over HTTP: saml-tool's IdP side answers saml-tool's SP side, on
 * both bindings, and the SP's verdict is ACCEPTED. This proves the SP harness
 * works before it's pointed at a real IdP.
 *
 * Two receivers run as subprocesses: the IdP takes AuthnRequests at /receive
 * and answers them at /respond with its response config; the SP starts
 * sign-on at /login and verifies the Response at its ACS.
 */
import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { mkdirSync, mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { Subprocess } from "bun";
import { buildIdpMetadata } from "../lib/metadata-lib";
import { IDP } from "./fixtures/keys";

const CLI = join(import.meta.dir, "..", "cli", "index.ts");
const IDP_ENTITY_ID = "https://idp.e2e.test/saml";

let root: string;
const processes: Subprocess[] = [];
let idpUrl: string;
let spUrl: string;

function freePort(): number {
  const server = Bun.serve({ port: 0, fetch: () => new Response() });
  const { port } = server;
  server.stop(true);
  return port!;
}

async function startReceiver(home: string, port: number, args: string[] = []): Promise<string> {
  const env: Record<string, string | undefined> = { ...process.env, SAML_TOOL_HOME: home };
  delete env.SAML_TOOL_PROFILE;
  delete env.SAML_RESPONSE_CONFIG;
  const log = Bun.file(join(root, `receiver-${port}.log`));
  const proc = Bun.spawn(["bun", CLI, "receiver", "-p", String(port), ...args], { env, stdout: log, stderr: log });
  processes.push(proc);
  const url = `http://localhost:${port}`;
  for (let attempt = 0; attempt < 100; attempt++) {
    try {
      if ((await fetch(`${url}/api/latest`)).ok) return url;
    } catch {
      // not up yet
    }
    await Bun.sleep(100);
  }
  throw new Error(`receiver on ${url} didn't start`);
}

beforeAll(async () => {
  root = mkdtempSync(join(tmpdir(), "saml-tool-e2e-"));
  const idpPort = freePort();
  const spPort = freePort();

  // The IdP: a response config signing the Response with the test IdP key.
  const idpHome = join(root, "idp");
  mkdirSync(join(idpHome, "profiles", "default"), { recursive: true });
  await Bun.write(
    join(idpHome, "profiles", "default", "response-config.ts"),
    `export const responseConfig = ${JSON.stringify({
      idp: { entityId: IDP_ENTITY_ID, certificatePath: IDP.certPath, privateKeyPath: IDP.keyPath },
      sp: { entityId: "replaced by the AuthnRequest's Issuer", assertionConsumerServiceURL: "replaced by the request" },
      subject: { nameId: "ada@example.com" },
      attributes: { email: "ada@example.com", displayName: "Ada Lovelace" },
      signing: { signResponse: true, signAssertion: false },
    })};\n`,
  );
  idpUrl = await startReceiver(idpHome, idpPort);

  // The SP: trusts the IdP by its metadata, whose SSO endpoints are the IdP receiver.
  const metadata = join(root, "idp-metadata.xml");
  await Bun.write(
    metadata,
    buildIdpMetadata({
      entityId: IDP_ENTITY_ID,
      ssoUrl: `${idpUrl}/receive`,
      sloUrl: `${idpUrl}/receive`,
      keys: [{ use: "signing", certificate: IDP.certificate }],
    }),
  );
  spUrl = await startReceiver(join(root, "sp"), spPort, ["--idp-metadata", metadata]);
}, 30_000);

afterAll(() => {
  for (const proc of processes) proc.kill();
  if (process.env.SAML_TOOL_E2E_KEEP) console.error(`e2e logs kept in ${root}`);
  else rmSync(root, { recursive: true, force: true });
});

/** The action and hidden fields of an auto-posting form. */
function formOf(html: string): { action: string; fields: Record<string, string> } {
  const action = html.match(/<form[^>]*action="([^"]+)"/)?.[1];
  if (!action) throw new Error(`no form in:\n${html}`);
  const fields: Record<string, string> = {};
  for (const [, name, value] of html.matchAll(/<input type="hidden" name="([^"]+)" value="([^"]*)"/g)) {
    fields[name!] = value!.replace(/&quot;/g, '"').replace(/&lt;/g, "<").replace(/&gt;/g, ">").replace(/&amp;/g, "&");
  }
  return { action: action.replace(/&amp;/g, "&"), fields };
}

const post = (url: string, fields: Record<string, string>) =>
  fetch(url, { method: "POST", body: new URLSearchParams(fields), redirect: "manual" });

/** The IdP answers the AuthnRequest it last received; the browser posts the Response to the SP's ACS. */
async function idpAnswers(requestId: string) {
  const answer = await post(`${idpUrl}/respond`, { requestId });
  expect(answer.status).toBe(200);
  const form = formOf(await answer.text());
  expect(form.action).toBe(`${spUrl}/receive`);
  expect((await post(form.action, form.fields)).status).toBe(302);
  return (await (await fetch(`${spUrl}/api/latest`)).json()) as {
    relayState?: string;
    verification: { outcome: string; checks: { id: string; ok: boolean; detail: string; skipped?: boolean }[]; subject?: { nameId: string } };
  };
}

function expectAccepted(latest: Awaited<ReturnType<typeof idpAnswers>>, requestId: string) {
  const failures = latest.verification.checks.filter((c) => !c.ok);
  expect(failures).toEqual([]);
  expect(latest.verification.outcome).toBe("accepted");
  expect(latest.verification.checks.find((c) => c.id === "response-in-response-to")).toMatchObject({ ok: true, detail: requestId });
  expect(latest.verification.subject?.nameId).toBe("ada@example.com");
  expect(latest.relayState).toBe("/after-login");
}

describe("saml-tool's IdP side answers saml-tool's SP side", () => {
  test("HTTP-POST", async () => {
    const login = await fetch(`${spUrl}/login?binding=post&RelayState=/after-login`);
    const form = formOf(await login.text());
    expect(form.action).toBe(`${idpUrl}/receive`);
    expect((await post(form.action, form.fields)).status).toBe(302);

    const requestId = Buffer.from(form.fields.SAMLRequest!, "base64").toString("utf8").match(/ ID="([^"]+)"/)![1]!;
    expectAccepted(await idpAnswers(requestId), requestId);
  }, 15_000);

  test("HTTP-Redirect", async () => {
    const login = await fetch(`${spUrl}/login?binding=redirect&RelayState=/after-login`, { redirect: "manual" });
    expect(login.status).toBe(302);
    const location = login.headers.get("location")!;
    expect(location).toStartWith(`${idpUrl}/receive?SAMLRequest=`);
    expect((await fetch(location, { redirect: "manual" })).status).toBe(302);

    const requestId = ((await (await fetch(`${idpUrl}/api/latest`)).json()) as { parsed: { id: string } }).parsed.id;
    expectAccepted(await idpAnswers(requestId), requestId);
  }, 15_000);

  test("the same Response again is a replay, refused unread", async () => {
    const login = await fetch(`${spUrl}/login?binding=post&RelayState=/after-login`);
    const form = formOf(await login.text());
    await post(form.action, form.fields);
    const requestId = Buffer.from(form.fields.SAMLRequest!, "base64").toString("utf8").match(/ ID="([^"]+)"/)![1]!;
    const answer = formOf(await (await post(`${idpUrl}/respond`, { requestId })).text());
    await post(answer.action, answer.fields);
    expect(((await (await fetch(`${spUrl}/api/latest`)).json()) as { verification: { outcome: string } }).verification.outcome).toBe("accepted");

    await post(answer.action, answer.fields);
    const replay = (await (await fetch(`${spUrl}/api/latest`)).json()) as { verification: { outcome: string; checks: { id: string; ok: boolean }[] } };
    expect(replay.verification.outcome).toBe("rejected");
    expect(replay.verification.checks).toEqual([expect.objectContaining({ id: "response-in-response-to", ok: false })]);
  }, 15_000);
});
