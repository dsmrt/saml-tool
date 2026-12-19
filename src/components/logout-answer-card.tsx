import { LogOut, Send } from "lucide-react";
import type { ReceivedMessage } from "../../lib/service-provider";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardAction, CardContent, CardDescription, CardFooter, CardHeader, CardTitle } from "@/components/ui/card";
import { InfoGrid, InfoItem } from "@/components/info-item";

/** For an accepted IdP-initiated LogoutRequest: send the LogoutResponse that answers it. */
export function LogoutAnswerCard({ answer }: { answer: NonNullable<ReceivedMessage["logoutAnswer"]> }) {
  return (
    <Card>
      <CardHeader>
        <CardTitle className="flex items-center gap-2">
          <LogOut className="size-5" /> Answer the IdP's logout
        </CardTitle>
        <CardDescription>Send a Success LogoutResponse back to the IdP's SLO endpoint.</CardDescription>
        <CardAction className="flex gap-2">
          <Badge variant="outline">{answer.binding === "GET" ? "HTTP-Redirect" : "HTTP-POST"}</Badge>
          {answer.signed ? <Badge>Signed</Badge> : <Badge variant="secondary">Unsigned</Badge>}
        </CardAction>
      </CardHeader>
      <CardContent>
        <InfoGrid>
          <InfoItem label="InResponseTo">{answer.requestId}</InfoItem>
          <InfoItem label="Destination">{answer.destination}</InfoItem>
        </InfoGrid>
      </CardContent>
      <CardFooter>
        <form method="POST" action="/logout/respond">
          <input type="hidden" name="requestId" value={answer.requestId} />
          <Button type="submit">
            <Send /> Send LogoutResponse
          </Button>
        </form>
      </CardFooter>
    </Card>
  );
}
