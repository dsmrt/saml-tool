/** Throwaway key pairs for tests (see README.md beside them). */
import { readFileSync } from "node:fs";

const read = (name: string) => readFileSync(new URL(`./keys/${name}`, import.meta.url), "utf8");
const pair = (name: string) => ({
  certificate: read(`${name}.cert.pem`),
  privateKey: read(`${name}.key.pem`),
  certPath: new URL(`./keys/${name}.cert.pem`, import.meta.url).pathname,
  keyPath: new URL(`./keys/${name}.key.pem`, import.meta.url).pathname,
});

export const IDP = pair("idp");
export const IDP_NEXT = pair("idp-next");
export const ATTACKER = pair("attacker");
export const SP = pair("sp");
