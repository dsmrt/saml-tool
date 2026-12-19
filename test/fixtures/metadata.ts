import { buildIdpMetadata, type IdpMetadataOptions } from "../../lib/metadata-lib";
import { IDP } from "./keys";
import { IDP_ENTITY_ID } from "./responses";

/** IdP metadata for the test IdP, written to a temp file; returns its path. */
export async function idpMetadataFile(overrides: Partial<IdpMetadataOptions> = {}): Promise<string> {
  const path = `${process.env.TMPDIR ?? "/tmp"}/saml-tool-idp-${crypto.randomUUID()}.xml`;
  await Bun.write(
    path,
    buildIdpMetadata({
      entityId: IDP_ENTITY_ID,
      ssoUrl: "https://idp.test/sso",
      sloUrl: "https://idp.test/slo",
      keys: [{ use: "signing", certificate: IDP.certificate }],
      ...overrides,
    }),
  );
  return path;
}
