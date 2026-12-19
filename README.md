# SAML Testing Tool

A Bun-based testing tool for sending and receiving SAML messages. Send SAML AuthNRequest messages to Service Providers (SP) or Identity Providers (IdP), and receive/decode SAML messages locally for debugging. Supports both HTTP-POST and HTTP-Redirect (GET) bindings.

## Installation

### Standalone binary (no Bun required)

macOS and Linux:

```bash
curl -fsSL https://raw.githubusercontent.com/dsmrt/saml-tool/main/scripts/install.sh | sh
```

This installs `saml-tool` to `~/.local/bin`. Set `SAML_TOOL_INSTALL_DIR` to install somewhere else, or `SAML_TOOL_VERSION=v0.1.0` to pin a version.
On Windows, download `saml-tool-windows-x64.zip` from the [releases page](https://github.com/dsmrt/saml-tool/releases).

`saml-tool init` and `saml-tool metadata --gen-cert` call `openssl`, so it needs to be installed for those two commands.

### From source

```bash
bun install
bun cli/index.ts --help    # or `bun link` to put `saml-tool` on your PATH
```

## Quick Start

### Receive and Decode SAML Messages (Local Debugging Server)

Start the local SAML receiver server:

```bash
bun run receiver
```

Then open http://localhost:3000 in your browser. The receiver will display and decode any SAML messages sent to http://localhost:3000/receive, including:
- Full XML content
- Parsed SAML attributes
- **RelayState parameter** (displayed prominently)
- Encoded request data
- Message type detection (AuthnRequest, Response, LogoutRequest, etc.)

Test it by sending a message:

```bash
bun run authn:post -d http://localhost:3000/receive -r "https://example.com/return"
```

### Send AuthNRequest via POST Binding

```bash
bun run authn:post -d https://idp.example.com/sso
```

### Send AuthNRequest via GET Binding

```bash
bun run authn:get -d https://idp.example.com/sso
```

### Generate Raw XML

```bash
bun run authn:xml
```

## Configuration & Profiles

Configs and signing certificates live under `~/.saml-tool/profiles/<name>/` (override the root directory with `SAML_TOOL_HOME`). By default, commands target the `default` profile, and you can switch profiles with `--profile <name>` (or `SAML_TOOL_PROFILE`):

```bash
# Scaffold the default profile (~/.saml-tool/profiles/default/)
saml-tool init

# Scaffold a named profile (~/.saml-tool/profiles/project-a/)
saml-tool --profile project-a init

# Run commands against that profile
saml-tool --profile project-a receiver
saml-tool --profile project-a response
saml-tool --profile project-a authn
saml-tool --profile project-a metadata idp --sso-url http://localhost:3000/receive

# List, inspect, or remove profiles
saml-tool profiles
saml-tool profiles path project-a
saml-tool profiles rm project-a
```

Each profile directory holds:
- `response-config.ts` — IdP response config used by `response`, `receiver`, and `metadata idp`
- `saml-config.ts` — SP config used by `authn` and `metadata sp`
- `certs/` — self-signed signing certificates and private keys

You can still pass `-c, --config <path>` to any command to load a one-off config file from anywhere on disk:

```bash
saml-tool authn -c my-config.ts
saml-tool response -c my-response-config.ts
```

## CLI Options

```
Usage: saml-tool authn [options]

Options:
  -b, --binding <POST|GET>      Binding type (default: POST)
  -d, --destination <url>       IdP SSO URL destination (default: from --idp-metadata, else config)
      --idp-metadata <url|file> IdP metadata: sets the IdP entityID and the SSO URL for the binding
  -e, --entityId <id>           SP entity ID
  -a, --acsUrl <url>            Assertion Consumer Service URL
  -o, --output <type>           Output type: url, html, xml, browser (default: browser)
      --sign / --no-sign        Sign with the SP's key (default: request.sign, else as the IdP's metadata asks)
  -r, --relayState <state>      RelayState parameter
  -f, --forceAuthn              Force authentication
  -p, --isPassive               Passive authentication
  -c, --config <file>           Load configuration from file
  -h, --help                    Show this help message
```

## Testing an IdP (Service Provider mode)

saml-tool can act as a test SP against a real IdP.

### IdP metadata

Point any SP-side command at the IdP's metadata with `--idp-metadata <url|file>`,
or set `idp.metadata` in the profile's `saml-config.ts`. saml-tool reads the
IdP's entityID, its SSO and SLO endpoints with their bindings, and **every**
signing certificate (a `KeyDescriptor` with `use="signing"` or no `use`; two
during a key rotation). With metadata, `-d` defaults to the SSO endpoint for
the chosen binding. A document outside the metadata namespace, without an
entityID, or carrying a DOCTYPE is refused.

```bash
# See what the IdP publishes
saml-tool metadata inspect https://idp.example.com/saml/app_123/metadata
saml-tool metadata inspect ./idp-metadata.xml --json

# Sign on with the SSO endpoint taken from the metadata
saml-tool authn -b GET --idp-metadata https://idp.example.com/saml/app_123/metadata
```

### Response verification

Start the receiver with the IdP's metadata and it verifies every Response it
receives, showing a clear **ACCEPTED** or **REJECTED** verdict with one row per
check, then the decoded XML:

```bash
saml-tool receiver --idp-metadata https://idp.example.com/saml/app_123/metadata
```

The SP's entityID and ACS URL default to `sp.entityId` and
`sp.assertionConsumerServiceURL` from the profile's `saml-config.ts`, else
`http://localhost:<port>/metadata` and `http://localhost:<port>/receive`
(override with `--sp-entity-id` and `--acs-url`).

| Check | Passes when |
| --- | --- |
| `xml-safety` | no DOCTYPE or entity declarations (XXE, billion laughs), well-formed |
| `response-root-element`, `response-namespace` | the root is `<samlp:Response>` in the protocol namespace |
| `signature-present` | the Response or its Assertion carries a `ds:Signature` as a direct child |
| `signature-valid` | one Reference to that element's own, unique `ID`; transforms enveloped + exclusive c14n only; RSA-SHA256/384/512 over SHA-256/384/512 (SHA-1 refused); verifies against a metadata certificate (never a `KeyInfo` in the message) |
| `issuer` | the Response's and the Assertion's Issuer are the IdP's entityID |
| `response-destination` | `Destination` is the ACS URL |
| `response-in-response-to` | `InResponseTo` is the AuthnRequest's ID (skipped for IdP-initiated; when the Response omits it, the Assertion's `SubjectConfirmationData` must carry it) |
| `status-success` | StatusCode is `…:status:Success` |
| `assertion-present`, `assertion-namespace` | exactly one Assertion, in `urn:oasis:names:tc:SAML:2.0:assertion` |
| `subject-name-id` | the Subject has a NameID |
| `subject-confirmation` | bearer, `Recipient` is the ACS URL, `NotOnOrAfter` is in the future, `InResponseTo` (if any) is the request's; an Assertion answering a request can't arrive as IdP-initiated |
| `conditions-window` | now is within `NotBefore`..`NotOnOrAfter` (60 s skew); each bound is optional, but one that's present must be a valid instant |
| `audience-restriction` | the AudienceRestriction contains the SP entityID |
| `authn-statement`, `authn-context-class-ref` | an AuthnStatement with SessionIndex, AuthnInstant and a class ref |
| `attribute-structure` | each attribute is `<Attribute Name=…><AttributeValue>…` |
| `assertion-replay` | (receiver only) the Assertion's ID hasn't been accepted before; it's remembered until its `NotOnOrAfter` |

### SP-initiated sign-on and InResponseTo

With metadata, the receiver can start sign-on itself: the **Sign on** buttons
in its UI, or `GET /login?binding=post|redirect&RelayState=…`. It remembers
each AuthnRequest's ID for 15 minutes, and each is answered **once**:

- the request a Response answers is its `InResponseTo` or, when that's absent,
  its Assertion's `SubjectConfirmationData/@InResponseTo`;
- a Response naming an ID the receiver didn't send is refused unread
  (`unsolicited: …`), and one already answered likewise (`replay: … was
  already answered at …`);
- the ID is used up only once a Response's signature verifies, so a forged
  Response can't burn it before the IdP's real one arrives (its row says
  `still awaited`);
- a Response naming no request is IdP-initiated, verified without that check;
  its Assertion ID is remembered, so posting it again is refused
  (`assertion-replay`).

Requests sent with `saml-tool authn` come from another process, so the
receiver doesn't know their IDs: sign on from the receiver to have
`InResponseTo` checked.

### SP metadata

The receiver serves its own SP metadata at `/metadata`, so the default SP
entityID (`http://localhost:3000/metadata`) resolves. It lists the ACS URL,
the SLO URL (`--slo-url`, else the ACS URL: the receiver takes both),
`AuthnRequestsSigned` (true when requests will be signed: `--sign`, or
following an IdP whose metadata sets `WantAuthnRequestsSigned`), and the signing
certificate when there is one: `sp.certificatePath` / `sp.privateKeyPath` in
`saml-config.ts`, else the profile's `certs/idp-cert.pem` from `saml-tool init`.

```bash
curl http://localhost:3000/metadata
```

### Signed AuthnRequests

For IdPs set to `WantAuthnRequestsSigned`, `authn` and the receiver sign with
the SP's key (the profile's cert from `saml-tool init`, or `sp.certificatePath`
/ `sp.privateKeyPath`):

- **HTTP-POST:** an enveloped signature on the AuthnRequest: exclusive c14n,
  RSA-SHA256, `Reference URI="#<ID>"`, right after `Issuer`.
- **HTTP-Redirect:** `SigAlg` and `Signature` over the exact query, in
  saml-bindings §3.4.4.1 order: `SAMLRequest`, `RelayState` if present, `SigAlg`.

`--sign` / `--no-sign` decide; without either, `request.sign` in
`saml-config.ts` does, and without that, requests are signed when the IdP's
metadata says `WantAuthnRequestsSigned="true"` and there's a key.

```bash
saml-tool authn -b GET --sign --idp-metadata https://idp.example.com/saml/app_123/metadata
saml-tool receiver --sign --idp-metadata https://idp.example.com/saml/app_123/metadata
```

### Single Logout

The receiver is also the SP's SLO URL, and takes logout messages over
HTTP-POST and HTTP-Redirect. Over HTTP-Redirect, the signature is the
query's `SigAlg`/`Signature`, and it's verified over the query exactly as
received.

- **SP-initiated:** the **Log out** buttons, or
  `GET /logout?binding=post|redirect[&nameId=…&nameIdFormat=…&sessionIndex=…]`,
  send a LogoutRequest to the IdP's SLO endpoint from metadata. It names the
  last signed-on subject by default (NameID with its Format, and its
  SessionIndex), is signed as AuthnRequests are, and its ID is remembered.
  The LogoutResponse that comes back is verified: signature against the
  metadata's certificates, `Destination`, `InResponseTo` the request it sent
  (once), and `StatusCode` Success.
- **IdP-initiated:** an incoming LogoutRequest's signature and `Destination`
  are verified. When it's ACCEPTED, **Send LogoutResponse** answers it to the
  IdP's SLO endpoint with `InResponseTo` its ID, signed when signing is on.

| Check | Passes when |
| --- | --- |
| `xml-safety` | no DOCTYPE or entity declarations |
| `logout-root-element` | a protocol `LogoutRequest` or `LogoutResponse` |
| `logout-signature` | one enveloped root signature (POST) or a query signature (Redirect) verifies against a metadata certificate; SAML parameter names in a Redirect query must be sent literally (a percent-encoded `SAML%52equest` is refused) |
| `logout-issuer` | `Issuer` is the IdP's entityID |
| `logout-destination` | `Destination` is the SLO URL |
| `logout-freshness` | `IssueInstant` is at most 5 minutes old and not in the future (60 s skew); a LogoutRequest's `NotOnOrAfter` hasn't passed |
| `logout-replay` | (receiver) a signed LogoutRequest's ID hasn't been received before |
| `logout-in-response-to` | a LogoutResponse answers a LogoutRequest this SP sent and awaits; only a signed one uses the request up |
| `logout-status` | a LogoutResponse's StatusCode is Success |

### Headless, for scripts and CI

Every verifying flow runs without a browser, printing JSON and exiting 1 when
the verdict is REJECTED (2 on a usage error):

```bash
# Build a request; a script sends it and knows its ID
saml-tool authn -o json --idp-metadata "$MD"
# { "id": "_…", "binding": "POST", "destination": "…", "form": { "SAMLRequest": "…", "RelayState": "…" } }
saml-tool authn -b GET -o json --idp-metadata "$MD"     # { id, binding, destination, url }
saml-tool logout -o json --idp-metadata "$MD" --name-id ada@example.com

# Verify what the IdP sent back: XML, base64, a form body, or (logout) a Redirect URL
saml-tool verify response --idp-metadata "$MD" \
  --acs http://localhost:3000/receive --audience http://localhost:3000/metadata \
  --in-response-to "$ID" --input response.b64
# { "outcome": "accepted", "checks": [{ "id": "…", "ok": true, "detail": "…" }, …], "subject": {…}, "attributes": {…} }

saml-tool verify logout --idp-metadata "$MD" --slo http://localhost:3000/receive \
  --in-response-to "$LOGOUT_ID" --input -
```

### How the verifier is proven

`bun test` runs the verifier's controls (`test/controls.test.ts`):

- **Negative controls**, each REJECTED for the right check id: unsigned; signed
  with another key; tampered after signing; RSA-SHA1 or a SHA-1 digest; an
  XPath transform; signature wrapping (the assertion moved, a duplicate ID, a
  dangling reference, a wrapper root); DOCTYPE, XXE and billion laughs;
  expired or not yet valid; wrong audience, Recipient, Destination or Issuer;
  a status other than Success; an unsolicited or replayed `InResponseTo`.
- **Positive controls**, ACCEPTED: Responses signed by saml-tool's own IdP
  side (Response, Assertion, or both), and one signed by `xmlsec1` when it's
  installed (skipped otherwise).
- **End to end** (`test/e2e.test.ts`): one receiver plays the IdP and answers
  another receiver playing the SP, over HTTP on both bindings, and the SP
  comes back ACCEPTED; a replay is refused.

Check ids are stable, so a failure reads the same wherever it's reported.
Every field is read from the element the signature covered,
so signature wrapping (XSW) is rejected. Encrypted assertions aren't supported.

## Examples

### Basic Usage

```bash
# Send POST binding request and open in browser
bun cli/index.ts authn -b POST -d https://idp.example.com/sso

# Send GET binding request and open in browser
bun cli/index.ts authn -b GET -d https://idp.example.com/sso
```

### Output Options

```bash
# Generate redirect URL only (for GET binding)
bun cli/index.ts authn -b GET -d https://idp.example.com/sso -o url

# Generate HTML form only (for POST binding)
bun cli/index.ts authn -b POST -d https://idp.example.com/sso -o html

# Output raw XML
bun cli/index.ts authn -o xml
```

### Advanced Options

```bash
# Force authentication with RelayState
bun cli/index.ts authn -d https://idp.example.com/sso -f -r "https://myapp.com/dashboard"

# Custom entity ID and ACS URL
bun cli/index.ts authn \
  -d https://idp.example.com/sso \
  -e "https://myapp.com/metadata" \
  -a "https://myapp.com/saml/acs"

# Use custom config with specific options
bun cli/index.ts authn -c production-config.ts -b GET -f
```

## Package Scripts

```bash
# Start SAML receiver/decoder server
bun run receiver

# Send POST binding (default)
bun run authn

# Send GET binding
bun run authn:get

# Send POST binding
bun run authn:post

# Output raw XML
bun run authn:xml
```

## SAML Bindings

### HTTP-POST Binding

- Encodes the SAML request in base64
- Generates an HTML form that auto-submits to the IdP
- Suitable for larger SAML requests

### HTTP-Redirect (GET) Binding

- Deflates and base64 encodes the SAML request, which the query string then URL-encodes (once)
- Creates a redirect URL with the request as a query parameter
- Suitable for smaller SAML requests due to URL length limitations

## Features

### SAML Message Sender
- Supports HTTP-POST and HTTP-Redirect bindings
- Configurable via file or CLI arguments
- Multiple output formats (browser, URL, HTML, XML)
- RelayState support
- ForceAuthn and IsPassive options
- Automatic request ID and timestamp generation
- Browser integration for testing

### SAML Message Receiver (Debugging Tool)
- **Local web server for receiving SAML messages**
- **Decodes both POST and GET bindings**
- **Displays RelayState parameter prominently** (unlike samltool.io)
- Parses and displays all SAML attributes
- Shows raw encoded data
- Auto-detects message types (AuthnRequest, Response, LogoutRequest, etc.)
- Beautiful web interface
- Real-time message display
- Copy XML to clipboard

## Project Structure

```
saml-tool/
├── cli/
│   ├── index.ts            # CLI entry point / subcommand dispatcher (`saml-tool`)
│   ├── profiles.ts         # Home config (~/.saml-tool) & profile path resolution
│   ├── util.ts             # Shared helpers (config loading, opening the browser)
│   └── commands/           # authn, response, init, metadata, receiver, profiles
├── lib/                    # SAML libraries (encode, decode, sign, metadata) + tests
│   ├── saml-config.ts      # SP config interface
│   └── response-config.ts  # IdP response config interface
├── src/                    # Receiver web UI (React + Tailwind + shadcn/ui)
├── examples/
│   └── example-config.ts   # Example custom configuration
└── scripts/
    ├── build.ts            # Compiles standalone executables into dist/
    └── test-receiver.ts    # Sends a test message to a running receiver
```

Config files are loaded at runtime from `~/.saml-tool/profiles/<name>/` (never bundled into the binary).

## Building a Standalone Binary

```bash
bun run build        # current platform → dist/saml-tool
bun run build:all    # macOS/Linux (x64 + arm64) and Windows x64 → dist/saml-tool-<os>-<arch>
```

The binaries embed the Bun runtime and the receiver UI, so they run without Bun installed.
During development, `bun cli/index.ts <command>` (or `bun link` to put `saml-tool` on your PATH) runs from source.

### Releasing

Releases are automated on push to `main` using [Conventional Commits](https://www.conventionalcommits.org/):

| Commit prefix | Semver bump |
| --- | --- |
| `fix:`, `perf:`, `revert:` | Patch (`0.1.0` → `0.1.1`) |
| `feat:` | Minor (`0.1.0` → `0.2.0`) |
| `feat!:`, `fix!:`, or `BREAKING CHANGE:` footer | Major (`0.1.0` → `1.0.0`) |
| `chore:`, `docs:`, `refactor:`, `test:`, `ci:`, `build:`, `style:` | No release |

1. PR titles are validated against Conventional Commits in [test.yml](.github/workflows/test.yml) (use Squash & Merge so the PR title becomes the commit message on `main`).
2. On push to `main`, [version.yml](.github/workflows/version.yml) runs `scripts/bump-version.ts` against commits since the last `v*` tag, commits the updated `package.json` (`chore(release): vX.Y.Z`), and pushes the `vX.Y.Z` tag directly using a GitHub App token.
3. Pushing the tag triggers [release.yml](.github/workflows/release.yml), which verifies the tag matches `package.json`, runs tests, builds every target, and publishes a GitHub Release with `.tar.gz`/`.zip` archives and `checksums.txt`.

#### GitHub App setup

Configure two repository secrets for `version.yml`:
- `RELEASE_APP_ID`: your GitHub App's ID
- `RELEASE_APP_PRIVATE_KEY`: the App's PEM private key

Grant the App **Contents: Read and write** permission, install it on this repository, and (if `main` has branch protection / rulesets) add the App to the bypass list.

## Complete Testing Workflow

1. **Start the receiver server**:
   ```bash
   bun run receiver
   ```

2. **Open http://localhost:3000 in your browser**

3. **Send a test SAML message**:
   ```bash
   # In another terminal
   bun cli/index.ts authn -d http://localhost:3000/receive -r "mystate123"
   ```

4. **View the decoded message** in your browser, including:
   - Message type and binding
   - All SAML attributes (Issuer, Destination, Request ID, etc.)
   - RelayState value (if provided)
   - Full XML content (with copy button)
   - Raw encoded data

## Future Enhancements

- SAML Response handling
- LogoutRequest/LogoutResponse
- Signature support (signing requests)
- Metadata generation
- Response validation
- Multiple SP/IdP profiles

This project was created using `bun init` in bun v1.3.6. [Bun](https://bun.com) is a fast all-in-one JavaScript runtime.
