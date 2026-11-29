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

## Configuration

### Default Configuration

Create a `.saml-config.ts` file (gitignored) for your test site configurations:

```typescript
import type { SAMLConfig } from "./saml-config";

export const defaultConfig: SAMLConfig = {
  sp: {
    entityId: "http://localhost:3000/metadata",
    assertionConsumerServiceURL: "http://localhost:3000/acs",
    nameIDFormat: "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress",
  },
  idp: {
    ssoUrl: "https://idp.example.com/sso",
    entityId: "https://idp.example.com/metadata",
  },
  request: {
    binding: "POST",
    forceAuthn: false,
    isPassive: false,
  },
};
```

The `.saml-config.ts` file is gitignored by default, so you can safely add your test site URLs without committing them to the repository. The `saml-config.ts` file contains only the TypeScript interface definition.

### Custom Configuration File

Create a custom config file (e.g., `my-config.ts`) based on `examples/example-config.ts`:

```typescript
import type { SAMLConfig } from "./saml-config";

export const config: SAMLConfig = {
  sp: {
    entityId: "https://my-app.com/metadata",
    assertionConsumerServiceURL: "https://my-app.com/saml/acs",
  },
  idp: {
    ssoUrl: "https://my-idp.com/sso",
    entityId: "https://my-idp.com/metadata",
  },
  request: {
    binding: "POST",
  },
};
```

Then use it:

```bash
bun cli/index.ts authn -c my-config.ts
```

## CLI Options

```
Usage: saml-tool authn [options]

Options:
  -b, --binding <POST|GET>      Binding type (default: POST)
  -d, --destination <url>        IdP SSO URL destination
  -e, --entityId <id>           SP entity ID
  -a, --acsUrl <url>            Assertion Consumer Service URL
  -o, --output <type>           Output type: url, html, xml, browser (default: browser)
  -r, --relayState <state>      RelayState parameter
  -f, --forceAuthn              Force authentication
  -p, --isPassive               Passive authentication
  -c, --config <file>           Load configuration from file
  -h, --help                    Show this help message
```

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

- Deflates, base64 encodes, and URL encodes the SAML request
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
│   ├── util.ts             # Shared helpers (config loading, opening the browser)
│   └── commands/           # authn, response, init, metadata, receiver
├── lib/                    # SAML libraries (encode, decode, sign, metadata) + tests
│   ├── saml-config.ts      # SP config interface
│   └── response-config.ts  # IdP response config interface
├── src/                    # Receiver web UI (React + Tailwind + shadcn/ui)
├── examples/
│   └── example-config.ts   # Example custom configuration
├── scripts/
│   ├── build.ts            # Compiles standalone executables into dist/
│   └── test-receiver.ts    # Sends a test message to a running receiver
├── .saml-config.ts         # Your SP config values (gitignored)
└── .saml-response-config.ts # Your IdP response config (gitignored, `saml-tool init`)
```

Config files are loaded from the directory you run the CLI in, never bundled into the binary.

## Building a Standalone Binary

```bash
bun run build        # current platform → dist/saml-tool
bun run build:all    # macOS/Linux (x64 + arm64) and Windows x64 → dist/saml-tool-<os>-<arch>
```

The binaries embed the Bun runtime and the receiver UI, so they run without Bun installed.
During development, `bun cli/index.ts <command>` (or `bun link` to put `saml-tool` on your PATH) runs from source.

### Releasing

1. Bump `version` in `package.json` and commit.
2. Tag and push: `git tag v0.2.0 && git push origin v0.2.0`

The [Release workflow](.github/workflows/release.yml) checks that the tag matches `package.json`, runs the tests, builds every target, and publishes a GitHub Release with `.tar.gz`/`.zip` archives and a `checksums.txt` that the install script verifies against.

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
