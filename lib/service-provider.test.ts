import { describe, expect, test } from "bun:test";
import { ServiceProvider } from "./service-provider";
import { idpMetadataFile } from "../test/fixtures/metadata";
import { ACS_URL, SP_ENTITY_ID, signedResponse } from "../test/fixtures/responses";

describe("ServiceProvider.verifyResponse", () => {
  test("verifies against the IdP's metadata", async () => {
    const sp = new ServiceProvider({ entityId: SP_ENTITY_ID, acsUrl: ACS_URL, idpMetadata: await idpMetadataFile() });
    expect((await sp.verifyResponse(signedResponse())).outcome).toBe("accepted");
  });

  test("says it can't verify without metadata, or when it fails to load", async () => {
    const none = new ServiceProvider({ entityId: SP_ENTITY_ID, acsUrl: ACS_URL });
    expect(await none.verifyResponse(signedResponse())).toMatchObject({ outcome: "not-verified", reason: expect.stringContaining("--idp-metadata") });
    const missing = new ServiceProvider({ entityId: SP_ENTITY_ID, acsUrl: ACS_URL, idpMetadata: "/nonexistent/md.xml" });
    expect(await missing.verifyResponse(signedResponse())).toMatchObject({ outcome: "not-verified", reason: expect.stringContaining("not found") });
  });
});
