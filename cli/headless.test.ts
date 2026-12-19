/**
 * The headless commands, run as a script would run them: JSON on stdout, the
 * verdict in the exit code.
 */
import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { inflateRawSync } from "node:zlib";
import { prepareLogoutRequest, prepareLogoutResponse } from "../lib/sp-requests";
import { IDP } from "../test/fixtures/keys";
import { idpMetadataFile } from "../test/fixtures/metadata";
import { ACS_URL, IDP_ENTITY_ID, SP_ENTITY_ID, signedResponse } from "../test/fixtures/responses";

const CLI = join(import.meta.dir, "index.ts");
let home: string;
let metadata: string;

beforeAll(async () => {
  home = mkdtempSync(join(tmpdir(), "saml-tool-headless-"));
  metadata = await idpMetadataFile();
});
afterAll(() => rmSync(home, { recursive: true, force: true }));

async function cli(args: string[], stdin?: string) {
  const proc = Bun.spawn(["bun", CLI, ...args], {
    env: { ...process.env, SAML_TOOL_HOME: home, SAML_TOOL_PROFILE: "" },
    stdin: stdin === undefined ? "ignore" : new Blob([stdin]),
    stdout: "pipe",
    stderr: "pipe",
  });
  const [stdout, stderr, code] = await Promise.all([new Response(proc.stdout).text(), new Response(proc.stderr).text(), proc.exited]);
  return { stdout, stderr, code, json: () => JSON.parse(stdout) };
}

async function file(contents: string) {
  const path = join(home, `${crypto.randomUUID()}.txt`);
  await Bun.write(path, contents);
  return path;
}

describe("authn -o json", () => {
  test("HTTP-POST: the request's ID, and the form to post", async () => {
    const run = await cli(["authn", "-o", "json", "--idp-metadata", metadata, "-e", SP_ENTITY_ID, "-a", ACS_URL, "-r", "/after-login"]);
    expect(run.code).toBe(0);
    const out = run.json();
    expect(out).toMatchObject({ binding: "POST", destination: "https://idp.test/sso", form: { RelayState: "/after-login" } });
    expect(Object.keys(out).sort()).toEqual(["binding", "destination", "form", "id"]);
    expect(Buffer.from(out.form.SAMLRequest, "base64").toString("utf8")).toContain(`ID="${out.id}"`);
  });

  test("HTTP-Redirect: the URL to send", async () => {
    const out = (await cli(["authn", "-b", "GET", "-o", "json", "--idp-metadata", metadata])).json();
    expect(out.binding).toBe("GET");
    const xml = inflateRawSync(Buffer.from(new URL(out.url).searchParams.get("SAMLRequest")!, "base64")).toString("utf8");
    expect(xml).toContain(`ID="${out.id}"`);
  });
});

describe("verify response", () => {
  const args = (input: string, ...extra: string[]) => [
    "verify",
    "response",
    "--idp-metadata",
    metadata,
    "--acs",
    ACS_URL,
    "--audience",
    SP_ENTITY_ID,
    "--input",
    input,
    ...extra,
  ];

  test("ACCEPTED: exit 0, with the checks, subject and attributes", async () => {
    const base64 = Buffer.from(signedResponse()).toString("base64");
    const run = await cli(args(await file(base64), "--in-response-to", "_authn_request_1"));
    expect(run.code).toBe(0);
    const out = run.json();
    expect(out.outcome).toBe("accepted");
    expect(out.checks.every((c: { ok: boolean }) => c.ok)).toBe(true);
    expect(out.checks[0]).toEqual({ id: "xml-safety", ok: true, detail: expect.any(String) });
    expect(out.subject.nameId).toBe("ada@example.com");
    expect(out.attributes.groups).toEqual(["users", "admins"]);
  });

  test("reads XML or a form body from stdin", async () => {
    expect((await cli(args("-"), signedResponse())).code).toBe(0);
    const form = new URLSearchParams({ SAMLResponse: Buffer.from(signedResponse()).toString("base64"), RelayState: "/x" }).toString();
    const run = await cli(args("-"), form);
    expect(run.code).toBe(0);
    expect(run.json().relayState).toBe("/x");
  });

  test("REJECTED: exit 1, naming the failing check", async () => {
    const run = await cli(args(await file(signedResponse()), "--in-response-to", "_another_request"));
    expect(run.code).toBe(1);
    const out = run.json();
    expect(out.outcome).toBe("rejected");
    expect(out.checks.filter((c: { ok: boolean }) => !c.ok).map((c: { id: string }) => c.id)).toContain("response-in-response-to");
  });

  test("a usage error: exit 2", async () => {
    expect((await cli(["verify", "response", "--idp-metadata", metadata])).code).toBe(2);
    expect((await cli(["verify", "nonsense"])).code).toBe(2);
  });
});

describe("logout -o json and verify logout", () => {
  test("logout -o json: the LogoutRequest's ID and form", async () => {
    const run = await cli(["logout", "-o", "json", "--idp-metadata", metadata, "--name-id", "ada@example.com", "--session-index", "_s1"]);
    expect(run.code).toBe(0);
    const out = run.json();
    expect(out).toMatchObject({ binding: "POST", destination: "https://idp.test/slo" });
    const xml = Buffer.from(out.form.SAMLRequest, "base64").toString("utf8");
    expect(xml).toContain("<samlp:LogoutRequest");
    expect(xml).toContain(`ID="${out.id}"`);
    expect(xml).toContain(">ada@example.com</saml:NameID>");
    expect(xml).toContain("<samlp:SessionIndex>_s1</samlp:SessionIndex>");
  });

  test("verify logout: a LogoutResponse answering the request", async () => {
    const answer = prepareLogoutResponse(
      { issuer: IDP_ENTITY_ID, inResponseTo: "_sp_logout_1" },
      { binding: "POST", destination: ACS_URL, signing: IDP },
    ).message.form!.SAMLResponse!;
    const base = ["verify", "logout", "--idp-metadata", metadata, "--slo", ACS_URL, "--input", await file(answer)];
    expect((await cli([...base, "--in-response-to", "_sp_logout_1"])).code).toBe(0);
    const wrong = await cli([...base, "--in-response-to", "_sp_logout_2"]);
    expect(wrong.code).toBe(1);
    expect(wrong.json().checks.find((c: { id: string }) => c.id === "logout-in-response-to").ok).toBe(false);
  });

  test("verify logout: an HTTP-Redirect LogoutRequest URL, signed over its query", async () => {
    const { message } = prepareLogoutRequest({ issuer: IDP_ENTITY_ID, nameId: "ada@example.com" }, { binding: "GET", destination: ACS_URL, signing: IDP });
    const run = await cli(["verify", "logout", "--idp-metadata", metadata, "--slo", ACS_URL, "-i", "-"], message.url!);
    expect(run.code).toBe(0);
    expect(run.json()).toMatchObject({ outcome: "accepted", kind: "LogoutRequest", binding: "HTTP-Redirect", nameId: "ada@example.com" });

    // The review's attack: a percent-encoded name smuggling a second, unsigned message.
    const forged = prepareLogoutRequest({ issuer: IDP_ENTITY_ID, nameId: "grace@example.com" }, { binding: "GET", destination: ACS_URL }).message.url!;
    const smuggled = message.url!.replace("?", `?SAML%52equest=${new URL(forged).search.slice(1).split("&")[0]!.split("=")[1]}&`);
    const attack = await cli(["verify", "logout", "--idp-metadata", metadata, "--slo", ACS_URL, "-i", "-"], smuggled);
    expect(attack.code).toBe(1);
    expect(attack.json().checks.find((c: { id: string }) => c.id === "logout-signature").detail).toContain("percent-encoded");

    const tampered = message.url!.replace(/Signature=[^&]+/, "Signature=AAAA");
    expect((await cli(["verify", "logout", "--idp-metadata", metadata, "--slo", ACS_URL, "-i", "-"], tampered)).code).toBe(1);
  });
});
