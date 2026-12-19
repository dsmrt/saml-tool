Throwaway keys for `bun test` only. Never trust them anywhere else.

Regenerate one with:

    openssl req -x509 -nodes -newkey rsa:2048 -sha256 -keyout <name>.key.pem -out <name>.cert.pem -days 36500 -subj "/CN=saml-tool test <name>"
