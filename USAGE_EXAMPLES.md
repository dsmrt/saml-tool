# SAML Tool Usage Examples

## Quick Testing

### Test with Default Configuration

```bash
# View the generated XML
bun run authn:xml

# Send POST binding (auto-opens browser)
bun run authn:post

# Send GET binding (auto-opens browser)
bun run authn:get
```

### Test with Real IdP

```bash
# Test against your IdP (POST binding)
bun cli/index.ts authn -d https://your-idp.com/sso -b POST

# Test against your IdP (GET binding)
bun cli/index.ts authn -d https://your-idp.com/sso -b GET
```

### Discover the IdP from its Metadata

```bash
# Print the entityID, SSO/SLO endpoints and signing certificates
saml-tool metadata inspect https://idp.example.com/saml/app_123/metadata

# Send to the SSO endpoint the metadata advertises for the binding
saml-tool authn -b POST --idp-metadata https://idp.example.com/saml/app_123/metadata
saml-tool authn -b GET  --idp-metadata ./idp-metadata.xml -o url
```

Or set it once in the profile's `saml-config.ts`:

```ts
idp: {
    metadata: "https://idp.example.com/saml/app_123/metadata",
    ssoUrl: "https://idp.example.com/sso", // used only without metadata
    entityId: "https://idp.example.com",   // replaced by the metadata's entityID
},
```

### Verify the IdP's Responses

```bash
# The receiver verifies each Response against the IdP's metadata
saml-tool receiver --idp-metadata https://idp.example.com/saml/app_123/metadata

# Sign on from the receiver, so it checks InResponseTo against the request it sent
open "http://localhost:3000/login?binding=post&RelayState=/after-login"
open "http://localhost:3000/login?binding=redirect"
```

Each request ID is answered once: posting the same Response again is refused
as a replay (`replay: AuthnRequest "_…" was already answered at …`).

### Signed AuthnRequests

```bash
# Generate the profile's cert/key once
saml-tool init

# POST: enveloped XML signature; GET: SigAlg + Signature on the query
saml-tool authn -b POST --sign --idp-metadata ./idp-metadata.xml -o xml
saml-tool authn -b GET  --sign --idp-metadata ./idp-metadata.xml -o url

# Never sign, even when the IdP's metadata asks
saml-tool authn --no-sign --idp-metadata ./idp-metadata.xml
```

Give the IdP the SP's certificate: it's in the receiver's `/metadata`.

### Single Logout

```bash
# SP-initiated: log out the last signed-on subject, or a given NameID
open "http://localhost:3000/logout?binding=post"
open "http://localhost:3000/logout?binding=redirect&nameId=ada@example.com"
```

For IdP-initiated logout, point the app's SLO URL at the receiver
(`http://localhost:3000/receive`). The receiver verifies the IdP's
LogoutRequest and offers **Send LogoutResponse** to answer it.

### Headless Sign-on Check

```bash
MD=https://idp.example.com/saml/app_123/metadata
REQ=$(saml-tool authn -o json --idp-metadata "$MD" -r /after-login)
ID=$(jq -r .id <<<"$REQ")

# Post it to the IdP with a session, as a browser would
curl -s -X POST "$(jq -r .destination <<<"$REQ")" \
  -H "Cookie: session=$TOKEN" \
  --data-urlencode "SAMLRequest=$(jq -r .form.SAMLRequest <<<"$REQ")" \
  --data-urlencode "RelayState=/after-login" -o idp-form.html

# Verify the Response in the IdP's form; exit 1 when REJECTED
sed -n 's/.*name="SAMLResponse" value="\([^"]*\)".*/\1/p' idp-form.html |
  saml-tool verify response --idp-metadata "$MD" --in-response-to "$ID" \
    --acs http://localhost:3000/receive --audience http://localhost:3000/metadata --input -
```

## Custom Configuration

### Using CLI Arguments

```bash
# Specify all parameters via CLI
bun cli/index.ts authn \
  -d "https://sso.example.com/idp/SSO.saml2" \
  -e "https://myapp.com/saml/metadata" \
  -a "https://myapp.com/saml/acs" \
  -b POST \
  -f \
  -r "https://myapp.com/dashboard"
```

### Using Configuration File

Create `my-idp-config.ts`:

```typescript
import type { SAMLConfig } from "./saml-config";

export const config: SAMLConfig = {
  sp: {
    entityId: "https://myapp.com/saml/metadata",
    assertionConsumerServiceURL: "https://myapp.com/saml/acs",
    nameIDFormat: "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent",
  },
  idp: {
    ssoUrl: "https://sso.example.com/idp/SSO.saml2",
    entityId: "https://sso.example.com/idp/metadata",
  },
  request: {
    binding: "POST",
    forceAuthn: false,
    isPassive: false,
  },
};
```

Then use it:

```bash
bun cli/index.ts authn -c my-idp-config.ts
```

## Output Formats

### Get Redirect URL (GET binding)

```bash
# Output just the URL
bun cli/index.ts authn -b GET -d https://idp.example.com/sso -o url

# Output:
# https://idp.example.com/sso?SAMLRequest=...
```

### Get HTML Form (POST binding)

```bash
# Output the HTML form
bun cli/index.ts authn -b POST -d https://idp.example.com/sso -o html

# Outputs complete HTML page with auto-submitting form
```

### Get Raw XML

```bash
# Output the raw SAML request
bun cli/index.ts authn -o xml

# Useful for debugging or manual inspection
```

## Common Scenarios

### Testing with SimpleSAMLphp

```bash
# SimpleSAMLphp typically uses POST binding
bun cli/index.ts authn \
  -d "https://your-domain.com/simplesaml/saml2/idp/SSOService.php" \
  -e "https://your-sp.com/metadata" \
  -a "https://your-sp.com/saml/acs" \
  -b POST
```

### Testing with Okta

```bash
# Okta IdP URL format
bun cli/index.ts authn \
  -d "https://your-domain.okta.com/app/your-app-id/sso/saml" \
  -e "https://your-app.com/saml/metadata" \
  -a "https://your-app.com/saml/acs" \
  -b POST
```

### Testing with Azure AD

```bash
# Azure AD IdP URL format
bun cli/index.ts authn \
  -d "https://login.microsoftonline.com/your-tenant-id/saml2" \
  -e "https://your-app.com/saml/metadata" \
  -a "https://your-app.com/saml/acs" \
  -b POST
```

### Testing with Auth0

```bash
# Auth0 IdP URL format
bun cli/index.ts authn \
  -d "https://your-domain.auth0.com/samlp/your-client-id" \
  -e "urn:your-app:saml" \
  -a "https://your-app.com/saml/acs" \
  -b POST
```

## Advanced Usage

### Force Authentication

```bash
# Force user to re-authenticate even if session exists
bun cli/index.ts authn -d https://idp.example.com/sso -f
```

### Passive Authentication

```bash
# Don't prompt user, only authenticate if session exists
bun cli/index.ts authn -d https://idp.example.com/sso -p
```

### With RelayState

```bash
# Pass a RelayState parameter (returned after authentication)
bun cli/index.ts authn \
  -d https://idp.example.com/sso \
  -r "https://myapp.com/protected/resource"
```

### Multiple Configurations

Create separate config files for different environments:

```bash
# Development
bun cli/index.ts authn -c dev-config.ts

# Staging
bun cli/index.ts authn -c staging-config.ts

# Production
bun cli/index.ts authn -c prod-config.ts
```

## Programmatic Usage

You can also import and use the library in your own code:

```typescript
import { buildAuthnRequest, encodeForPost, buildPostForm } from "./saml-lib";
import type { SAMLConfig } from "./saml-config";

const config: SAMLConfig = {
  sp: {
    entityId: "https://myapp.com/metadata",
    assertionConsumerServiceURL: "https://myapp.com/acs",
  },
  idp: {
    ssoUrl: "https://idp.example.com/sso",
    entityId: "https://idp.example.com/metadata",
  },
  request: {
    binding: "POST",
  },
};

// Generate SAML request
const authnRequest = buildAuthnRequest(config);
console.log("Raw XML:", authnRequest);

// Encode for POST
const encoded = encodeForPost(authnRequest);
console.log("Encoded:", encoded);

// Generate HTML form
const form = buildPostForm(config, encoded, "optional-relay-state");
console.log("HTML Form:", form);
```

## Debugging

### View All Configuration

```bash
# Run with verbose output
bun cli/index.ts authn -d https://idp.example.com/sso -o xml

# This shows:
# - Configuration being used
# - Raw XML of the request
# - Encoded values (if applicable)
```

### Test Encoding

```bash
# View raw XML
bun cli/index.ts authn -o xml

# View encoded request in URL
bun cli/index.ts authn -b GET -o url

# View POST form HTML
bun cli/index.ts authn -b POST -o html
```

## Tips

1. **Start Simple**: Use the default config first, then customize as needed
2. **Use GET for Testing**: GET binding URLs are easier to inspect and debug
3. **Check XML First**: Always verify the raw XML looks correct before encoding
4. **Save Configs**: Create separate config files for each IdP you test against
5. **RelayState**: Use RelayState to track where users should return after auth
