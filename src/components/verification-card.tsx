import { CircleCheck, CircleMinus, CircleX, ShieldAlert, ShieldCheck, ShieldQuestion } from "lucide-react";
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Card, CardAction, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";

export interface VerificationLike {
  outcome: "accepted" | "rejected" | "not-verified";
  reason?: string;
  checks?: readonly { id: string; ok: boolean; detail: string; skipped?: true }[];
  subject?: { nameId: string; nameIdFormat?: string; sessionIndex?: string; authnContextClassRef?: string };
  attributes?: Readonly<Record<string, readonly string[]>>;
  /** A short note about what was and wasn't checked (e.g. a Redirect signature). */
  note?: string;
}

/** The SP's verdict on a received message: ACCEPTED / REJECTED, then one row per check. */
export function VerificationCard({ verification, what }: { verification: VerificationLike; what: string }) {
  if (verification.outcome === "not-verified") {
    return (
      <Alert>
        <ShieldQuestion />
        <AlertTitle>NOT VERIFIED</AlertTitle>
        <AlertDescription>{verification.reason}</AlertDescription>
      </Alert>
    );
  }

  const accepted = verification.outcome === "accepted";
  const checks = verification.checks ?? [];
  const failures = checks.filter((check) => !check.ok).length;

  return (
    <Card className={accepted ? "border-emerald-500/50" : "border-destructive/60"}>
      <CardHeader>
        <CardTitle className="flex items-center gap-2 text-xl">
          {accepted ? <ShieldCheck className="size-6 text-emerald-500" /> : <ShieldAlert className="text-destructive size-6" />}
          <span className={accepted ? "text-emerald-600 dark:text-emerald-400" : "text-destructive"}>
            {accepted ? "ACCEPTED" : "REJECTED"}
          </span>
        </CardTitle>
        <CardDescription>
          {accepted
            ? `This SP would act on this ${what}.`
            : `${failures} check${failures === 1 ? "" : "s"} failed: this SP would refuse this ${what}.`}
          {verification.note ? ` ${verification.note}` : ""}
        </CardDescription>
        <CardAction>
          <Badge variant="outline">
            {checks.length - failures}/{checks.length} checks
          </Badge>
        </CardAction>
      </CardHeader>
      <CardContent className="flex flex-col gap-4">
        {verification.subject && (
          <div className="grid gap-2 text-sm sm:grid-cols-2">
            <Field label="NameID" value={verification.subject.nameId} />
            {verification.subject.nameIdFormat && <Field label="Format" value={verification.subject.nameIdFormat} />}
            {verification.subject.sessionIndex && <Field label="SessionIndex" value={verification.subject.sessionIndex} />}
            {verification.subject.authnContextClassRef && (
              <Field label="AuthnContextClassRef" value={verification.subject.authnContextClassRef} />
            )}
            {Object.entries(verification.attributes ?? {}).map(([name, values]) => (
              <Field key={name} label={name} value={values.join(", ")} />
            ))}
          </div>
        )}
        <div className="rounded-lg border">
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead className="w-8" />
                <TableHead>Check</TableHead>
                <TableHead>Detail</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {checks.map((check) => (
                <TableRow key={check.id} className={check.ok ? "" : "bg-destructive/5"}>
                  <TableCell className="align-top">
                    {check.skipped ? (
                      <CircleMinus className="text-muted-foreground size-4" />
                    ) : check.ok ? (
                      <CircleCheck className="size-4 text-emerald-500" />
                    ) : (
                      <CircleX className="text-destructive size-4" />
                    )}
                  </TableCell>
                  <TableCell className="font-mono text-xs align-top">{check.id}</TableCell>
                  <TableCell className="text-xs whitespace-normal break-all align-top">{check.detail}</TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </div>
      </CardContent>
    </Card>
  );
}

function Field({ label, value }: { label: string; value: string }) {
  return (
    <div className="bg-muted/40 rounded-md border px-3 py-2">
      <div className="text-muted-foreground text-xs font-medium break-all">{label}</div>
      <div className="font-mono text-xs break-all">{value}</div>
    </div>
  );
}
