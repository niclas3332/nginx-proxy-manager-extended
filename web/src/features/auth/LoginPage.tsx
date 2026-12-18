import { useMutation, useQuery } from "@tanstack/react-query";
import { ArrowLeft, KeyRound } from "lucide-react";
import { useEffect, useState, type ReactNode } from "react";
import { useForm } from "react-hook-form";
import { Navigate, useNavigate, useSearchParams } from "react-router";
import { api, unwrap, type Problem } from "../../api/client";
import { qk } from "../../api/keys";
import { queryClient } from "../../api/queryClient";
import { FormField } from "../../components/FormField";
import { ProblemAlert } from "../../components/ProblemAlert";
import { ThemeToggle } from "../../components/ThemeToggle";
import { Button } from "../../components/ui/button";
import { Input } from "../../components/ui/input";
import { isCancelled, getPasskey, passkeysSupported } from "../../lib/passkeys";
import { toProblem } from "../../lib/problem";
import { safeNext } from "../../lib/redirect";

/** Frame of the pages outside the login (login, setup): brand, theme switch, one centered card. */
export function AuthFrame({ title, description, children }: { title: string; description?: ReactNode; children: ReactNode }) {
  useEffect(() => {
    document.title = `${title} – npme`;
  }, [title]);
  return (
    <div className="flex min-h-dvh flex-col px-4 py-5 sm:px-8">
      <div className="flex items-center justify-between">
        <div className="flex items-center gap-2 text-sm font-semibold tracking-tight">
          <svg viewBox="0 0 28 28" className="size-6" aria-hidden>
            <rect width="28" height="28" rx="7" className="fill-accent" />
            <path d="M6 14h16" className="stroke-accent-ink" strokeWidth="1.6" strokeLinecap="round" opacity=".55" />
            <circle cx="6.5" cy="14" r="2" className="fill-accent-ink" opacity=".7" />
            <circle cx="14" cy="14" r="3.6" className="fill-accent-ink" />
            <circle cx="21.5" cy="14" r="2" className="fill-accent-ink" opacity=".7" />
          </svg>
          npme
        </div>
        <ThemeToggle />
      </div>
      <main className="flex flex-1 items-center justify-center py-10">
        <div className="w-full max-w-sm">
          <h1 className="text-2xl font-semibold tracking-tight">{title}</h1>
          {description && <p className="mt-1.5 text-sm text-muted">{description}</p>}
          <div className="mt-6">{children}</div>
        </div>
      </main>
    </div>
  );
}

type LoginValues = { username: string; password: string; totp_code: string };

export function LoginPage() {
  const navigate = useNavigate();
  const [params] = useSearchParams();
  const [step, setStep] = useState<"password" | "totp">("password");
  const [problem, setProblem] = useState<Problem | null>(null);
  const form = useForm<LoginValues>({ defaultValues: { username: "", password: "", totp_code: "" } });
  const { register, handleSubmit, setError, setFocus, formState } = form;

  // A fresh instance has no account yet: send the visitor to the setup page.
  const status = useQuery({
    queryKey: qk.setupStatus,
    queryFn: async () => unwrap(await api.GET("/api/v1/setup/status")),
  });

  const login = useMutation({
    mutationFn: async (v: LoginValues) =>
      unwrap(
        await api.POST("/api/v1/auth/login", {
          body: { username: v.username, password: v.password, totp_code: step === "totp" ? v.totp_code.trim() : undefined },
        }),
      ),
    onSuccess: () => {
      queryClient.clear();
      navigate(safeNext(params.get("next")), { replace: true });
    },
    onError: (e) => {
      const p = toProblem(e);
      if (p.code === "totp_required") {
        setProblem(null);
        setStep("totp");
        return;
      }
      if (p.code === "totp_invalid") {
        setProblem(null);
        setError("totp_code", { message: `${p.detail} ${p.hint ?? ""}`.trim() }, { shouldFocus: true });
        return;
      }
      setProblem(p);
    },
  });

  const [cancelled, setCancelled] = useState(false);
  const passkeyLogin = useMutation({
    mutationFn: async () => {
      const begin = unwrap(await api.POST("/api/v1/auth/passkey-login/options"));
      const credential = await getPasskey(begin.options);
      return unwrap(
        await api.POST("/api/v1/auth/passkey-login", {
          body: { ceremony_id: begin.ceremony_id, credential: credential as Record<string, unknown> },
        }),
      );
    },
    onMutate: () => {
      setProblem(null);
      setCancelled(false);
    },
    onSuccess: () => {
      queryClient.clear();
      navigate(safeNext(params.get("next")), { replace: true });
    },
    onError: (e) => {
      if (isCancelled(e)) setCancelled(true);
      else setProblem(toProblem(e));
    },
  });
  const showPasskey = step === "password" && status.data?.passkeys_available === true && passkeysSupported();

  useEffect(() => {
    if (step === "totp") setFocus("totp_code");
  }, [step, setFocus]);

  if (status.data && !status.data.claimed) return <Navigate to="/setup" replace />;

  return (
    <AuthFrame
      title={step === "password" ? "Log in" : "Two-factor login"}
      description={
        step === "password"
          ? "Manage your proxy hosts, certificates and traffic."
          : "Enter the 6-digit code from your authenticator app."
      }
    >
      {showPasskey && (
        <div className="mb-5 space-y-3">
          <Button variant="secondary" className="w-full justify-center" pending={passkeyLogin.isPending} onClick={() => passkeyLogin.mutate()}>
            <KeyRound aria-hidden />
            Sign in with a passkey
          </Button>
          {cancelled && <p className="text-sm text-muted">Passkey sign-in was cancelled. You can try again or use your password.</p>}
          <p className="text-center text-xs text-muted">or use your password</p>
        </div>
      )}
      {params.get("restored") === "1" && (
        <p role="status" className="mb-4 rounded-lg border border-ok/30 bg-ok-soft px-3.5 py-2.5 text-sm">
          Restore finished. Log in with an account from the backup. The Backups page shows the details of the restore.
        </p>
      )}
      <form onSubmit={handleSubmit((v) => login.mutate(v))} className="space-y-4" noValidate>
        {step === "password" ? (
          <>
            <FormField label="Username" error={formState.errors.username?.message}>
              <Input
                autoComplete="username"
                autoFocus
                {...register("username", { required: "Enter your username." })}
              />
            </FormField>
            <FormField label="Password" error={formState.errors.password?.message}>
              <Input
                type="password"
                autoComplete="current-password"
                {...register("password", { required: "Enter your password." })}
              />
            </FormField>
          </>
        ) : (
          <FormField label="Code" error={formState.errors.totp_code?.message} help="The code changes every 30 seconds.">
            <Input
              mono
              inputMode="numeric"
              autoComplete="one-time-code"
              placeholder="123456"
              maxLength={8}
              className="text-base tracking-[0.3em]"
              {...register("totp_code", { required: "Enter the code from your app." })}
            />
          </FormField>
        )}
        <ProblemAlert problem={problem} />
        <Button type="submit" className="w-full justify-center" pending={login.isPending}>
          {step === "password" ? "Log in" : "Verify and log in"}
        </Button>
        {step === "totp" && (
          <Button
            variant="ghost"
            size="sm"
            className="w-full justify-center text-muted"
            onClick={() => {
              setStep("password");
              setProblem(null);
              form.setValue("totp_code", "");
            }}
          >
            <ArrowLeft aria-hidden />
            Use a different account
          </Button>
        )}
      </form>
    </AuthFrame>
  );
}
