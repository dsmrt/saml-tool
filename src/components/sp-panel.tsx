import { useEffect, useState } from "react";
import { LogIn, LogOut, ServerCog } from "lucide-react";
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardAction, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { InfoGrid, InfoItem } from "@/components/info-item";

interface Endpoint {
  binding: string;
  location: string;
}

export interface SpState {
  settings: { entityId: string; acsUrl: string; sloUrl?: string; idpMetadata?: string; sign?: boolean; signReason?: string };
  idp: {
    entityId: string;
    ssoEndpoints: Endpoint[];
    sloEndpoints: Endpoint[];
    signingCertificatesPem: string[];
    wantAuthnRequestsSigned: boolean;
  } | null;
  idpError?: string;
  pendingRequests: { id: string; issuedAt: string; binding: string; relayState?: string }[];
  pendingLogouts?: { id: string; issuedAt: string; binding: string; nameId: string }[];
  session?: { nameId: string; nameIdFormat?: string; sessionIndex?: string } | null;
}

const shortBinding = (uri: string) => uri.replace(/^.*:HTTP-/, "HTTP-");

/** This SP and the IdP it trusts, with buttons to start SP-initiated sign-on. */
export function SpPanel({ refreshKey }: { refreshKey: unknown }) {
  const [state, setState] = useState<SpState | null>(null);
  const [relayState, setRelayState] = useState("/after-login");
  const [nameId, setNameId] = useState("");

  useEffect(() => {
    fetch("/api/sp")
      .then((res) => res.json())
      .then(setState)
      .catch(() => setState(null));
  }, [refreshKey]);

  if (!state) return null;
  const { settings, idp } = state;
  const login = (binding: "post" | "redirect") => {
    const params = new URLSearchParams({ binding });
    if (relayState) params.set("RelayState", relayState);
    window.location.href = `/login?${params}`;
  };
  const advertises = (binding: string) => idp?.ssoEndpoints.some((e) => e.binding.endsWith(binding)) ?? false;
  const advertisesSlo = (binding: string) => idp?.sloEndpoints.some((e) => e.binding.endsWith(binding)) ?? false;
  const logoutNameId = nameId || state.session?.nameId || "";
  const logout = (binding: "post" | "redirect") => {
    const params = new URLSearchParams({ binding });
    if (nameId && nameId !== state.session?.nameId) params.set("nameId", nameId);
    window.location.href = `/logout?${params}`;
  };

  return (
    <Card>
      <CardHeader>
        <CardTitle className="flex items-center gap-2">
          <ServerCog className="size-5" /> Service Provider
        </CardTitle>
        <CardDescription>
          {idp ? `Verifying Responses from ${idp.entityId}` : "No IdP metadata: Responses are decoded, not verified"}
        </CardDescription>
        {state.pendingRequests.length > 0 && (
          <CardAction>
            <Badge variant="outline">{state.pendingRequests.length} awaiting a Response</Badge>
          </CardAction>
        )}
      </CardHeader>
      <CardContent className="flex flex-col gap-4">
        <InfoGrid>
          <InfoItem label="SP entityID">{settings.entityId}</InfoItem>
          <InfoItem label="ACS URL">{settings.acsUrl}</InfoItem>
          {settings.sloUrl && <InfoItem label="SLO URL">{settings.sloUrl}</InfoItem>}
          {idp && (
            <>
              <InfoItem label="IdP entityID">{idp.entityId}</InfoItem>
              <InfoItem label="IdP SSO">
                {idp.ssoEndpoints.map((e) => `${shortBinding(e.binding)} ${e.location}`).join(" · ") || "none"}
              </InfoItem>
              <InfoItem label="IdP signing certificates">{idp.signingCertificatesPem.length}</InfoItem>
            </>
          )}
        </InfoGrid>

        {state.idpError && (
          <Alert variant="destructive">
            <AlertTitle>IdP metadata could not be loaded</AlertTitle>
            <AlertDescription>{state.idpError}</AlertDescription>
          </Alert>
        )}

        {idp && (
          <div className="flex flex-wrap items-center gap-2">
            <label className="text-muted-foreground text-sm" htmlFor="relay-state">
              RelayState
            </label>
            <input
              id="relay-state"
              className="bg-background h-9 rounded-md border px-3 font-mono text-sm"
              value={relayState}
              onChange={(e) => setRelayState(e.target.value)}
            />
            <Button onClick={() => login("post")} disabled={!advertises("HTTP-POST")}>
              <LogIn /> Sign on (HTTP-POST)
            </Button>
            <Button variant="outline" onClick={() => login("redirect")} disabled={!advertises("HTTP-Redirect")}>
              <LogIn /> Sign on (HTTP-Redirect)
            </Button>
          </div>
        )}

        {idp && idp.sloEndpoints.length > 0 && (
          <div className="flex flex-wrap items-center gap-2">
            <label className="text-muted-foreground text-sm" htmlFor="logout-name-id">
              NameID
            </label>
            <input
              id="logout-name-id"
              className="bg-background h-9 min-w-64 rounded-md border px-3 font-mono text-sm"
              placeholder={state.session?.nameId ?? "sign on first, or type a NameID"}
              value={nameId}
              onChange={(e) => setNameId(e.target.value)}
            />
            <Button variant="secondary" onClick={() => logout("post")} disabled={!logoutNameId || !advertisesSlo("HTTP-POST")}>
              <LogOut /> Log out (HTTP-POST)
            </Button>
            <Button variant="outline" onClick={() => logout("redirect")} disabled={!logoutNameId || !advertisesSlo("HTTP-Redirect")}>
              <LogOut /> Log out (HTTP-Redirect)
            </Button>
          </div>
        )}
      </CardContent>
    </Card>
  );
}
