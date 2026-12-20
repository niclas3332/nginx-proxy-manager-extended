import { useEffect, useRef, useState, type FormEvent } from "react";
import type { Problem } from "../../api/client";
import { FormField } from "../../components/FormField";
import { ProblemAlert } from "../../components/ProblemAlert";
import { Button } from "../../components/ui/button";
import { Card, CardContent, CardHeader } from "../../components/ui/card";
import { Input } from "../../components/ui/input";
import { useInstance } from "../fleet/instance";
import { openNPMImportApi } from "./api";

/**
 * Source "NPM API (URL and login)": npme logs in to NPM's admin interface and reads its configuration.
 * The password is sent once and cleared from the state right after the request; a 2FA code needs it again.
 */
export function NPMApiSource({
  busy,
  onOpen,
  problem,
}: {
  busy: string | null;
  onOpen: (fn: () => Promise<unknown>) => Promise<void>;
  problem: Problem | null;
}) {
  const inst = useInstance();
  const [v, setV] = useState({ url: "", email: "", password: "", totp: "" });
  const [needs2fa, setNeeds2fa] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const totpRef = useRef<HTMLInputElement>(null);
  const set = (k: keyof typeof v) => (e: { target: { value: string } }) => setV((o) => ({ ...o, [k]: e.target.value }));

  // Adjusting state while rendering: the code field appears (and stays) once NPM asks for it.
  if (problem?.code === "npm_api_2fa_required" && !needs2fa) setNeeds2fa(true);
  useEffect(() => {
    if (needs2fa) totpRef.current?.focus();
  }, [needs2fa]);

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    if (!v.url.trim() || !v.email.trim() || !v.password) {
      setError("Enter the URL, the email and the password of an NPM administrator.");
      return;
    }
    setError(null);
    const body = { url: v.url.trim(), email: v.email.trim(), password: v.password, ...(needs2fa && v.totp.trim() ? { totp_code: v.totp.trim() } : {}) };
    // Clear before the request: the closure holds the only copy until it is sent.
    setV((o) => ({ ...o, password: "", totp: "" }));
    await onOpen(() => openNPMImportApi(body, inst));
  };

  const is2fa = problem?.code === "npm_api_2fa_required";
  return (
    <Card>
      <CardHeader
        title="NPM API (URL and login)"
        description="npme logs in to the admin interface of a running NPM and reads its configuration. The login is used for this request only."
      />
      <CardContent>
        <form noValidate onSubmit={submit} className="space-y-4">
          <fieldset disabled={busy !== null} className="grid min-w-0 gap-4 sm:grid-cols-2">
            <FormField label="URL" required>
              <Input mono type="url" value={v.url} onChange={set("url")} placeholder="http://npm.example.test:81" autoComplete="off" />
            </FormField>
            <FormField label="Email" required>
              <Input type="email" value={v.email} onChange={set("email")} autoComplete="off" />
            </FormField>
            <FormField label="Password" required help={is2fa ? "Enter the password again together with the code." : undefined}>
              <Input type="password" value={v.password} onChange={set("password")} autoComplete="off" />
            </FormField>
            {needs2fa && (
              <FormField label="2FA code" required help="The current code of NPM's two-factor authentication.">
                <Input ref={totpRef} mono inputMode="numeric" value={v.totp} onChange={set("totp")} autoComplete="one-time-code" />
              </FormField>
            )}
          </fieldset>
          <p className="text-[13px] text-muted">
            NPM&apos;s API does not return private keys of uploaded certificates, DNS credentials or access-list passwords; the plan shows what to redo.
          </p>
          <ProblemAlert problem={problem ?? (error ? { status: 0, code: "invalid_input", detail: error } : null)} />
          <Button type="submit" disabled={busy !== null} pending={busy === "api"}>
            Log in and read NPM
          </Button>
        </form>
      </CardContent>
    </Card>
  );
}
