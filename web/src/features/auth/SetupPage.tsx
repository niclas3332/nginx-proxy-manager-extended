import { useMutation, useQuery } from "@tanstack/react-query";
import { useState } from "react";
import { useForm } from "react-hook-form";
import { Link, Navigate, useNavigate } from "react-router";
import { api, unwrap, type Problem } from "../../api/client";
import { qk } from "../../api/keys";
import { queryClient } from "../../api/queryClient";
import { FormField } from "../../components/FormField";
import { ProblemAlert } from "../../components/ProblemAlert";
import { Button } from "../../components/ui/button";
import { Input } from "../../components/ui/input";
import { Skeleton } from "../../components/ui/skeleton";
import { toProblem } from "../../lib/problem";
import { AuthFrame } from "./LoginPage";
import { SetupRestore } from "./SetupRestore";

type ClaimValues = { code: string; username: string; password: string; repeat: string };

// Problems that belong to one field are shown there (detail + hint), not in the alert.
const fieldOf: Record<string, keyof ClaimValues> = {
  invalid_setup_code: "code",
  invalid_username: "username",
  password_too_short: "password",
};

/** First start: create the admin account with the one-time setup code from the server log. */
export function SetupPage() {
  const navigate = useNavigate();
  const [problem, setProblem] = useState<Problem | null>(null);
  // Set after our own claim: the status refetch then says claimed, but this browser goes to the wizard, not the login.
  const [claimedHere, setClaimedHere] = useState(false);
  // Restore a backup instead of creating an account (P18); the restore page navigates to the login itself.
  const [restoring, setRestoring] = useState(false);
  const { register, handleSubmit, setError, getValues, formState } = useForm<ClaimValues>({
    defaultValues: { code: "", username: "admin", password: "", repeat: "" },
  });
  const status = useQuery({
    queryKey: qk.setupStatus,
    queryFn: async () => unwrap(await api.GET("/api/v1/setup/status")),
  });

  const claim = useMutation({
    mutationFn: async (v: ClaimValues) =>
      unwrap(await api.POST("/api/v1/setup/claim", { body: { code: v.code.trim(), username: v.username.trim(), password: v.password } })),
    onSuccess: () => {
      setClaimedHere(true);
      queryClient.clear();
      navigate("/wizard", { replace: true });
    },
    onError: (e) => {
      const p = toProblem(e);
      const field = fieldOf[p.code];
      if (field) {
        setProblem(null);
        setError(field, { message: `${p.detail} ${p.hint ?? ""}`.trim() }, { shouldFocus: true });
      } else {
        setProblem(p);
      }
    },
  });

  if (status.data?.claimed && !claimedHere && !restoring) return <Navigate to="/login" replace />;

  return (
    <AuthFrame
      title={restoring ? "Restore npme" : "Set up npme"}
      description={
        restoring
          ? "Restore a backup on this new instance. You need the setup code that npme printed when it started."
          : "Create the admin account. You need the setup code that npme printed when it started."
      }
    >
      {status.isPending ? (
        <Skeleton className="h-64" />
      ) : restoring ? (
        <div className="space-y-4">
          <SetupRestore />
          <button type="button" className="text-sm font-medium text-accent underline underline-offset-2" onClick={() => setRestoring(false)}>
            Create an account instead
          </button>
        </div>
      ) : (
        <form onSubmit={handleSubmit((v) => claim.mutate(v))} className="space-y-4" noValidate>
          <FormField
            label="Setup code"
            required
            error={formState.errors.code?.message}
            help={<>Printed in the container log as <q>setup code</q>, e.g. Unraid → Docker → npme → Logs. It works only once.</>}
          >
            <Input mono autoComplete="off" spellCheck={false} autoFocus placeholder="XXXX-XXXX-XXXX" {...register("code", { required: "Enter the setup code." })} />
          </FormField>
          <FormField label="Username" required error={formState.errors.username?.message} help="The name you log in with.">
            <Input autoComplete="username" {...register("username", { required: "Enter a username.", validate: (v) => v.trim() !== "" || "Enter a username." })} />
          </FormField>
          <FormField label="Password" required error={formState.errors.password?.message} help="At least 12 characters.">
            <Input
              type="password"
              autoComplete="new-password"
              {...register("password", { required: "Enter a password.", minLength: { value: 12, message: "Use at least 12 characters." } })}
            />
          </FormField>
          <FormField label="Repeat password" required error={formState.errors.repeat?.message}>
            <Input
              type="password"
              autoComplete="new-password"
              {...register("repeat", { validate: (v) => v === getValues("password") || "The passwords do not match." })}
            />
          </FormField>
          <ProblemAlert problem={problem} />
          {problem?.code === "already_claimed" && (
            <p className="text-sm">
              <Link to="/login" className="font-medium text-accent underline underline-offset-2">
                Go to the login
              </Link>
            </p>
          )}
          <Button type="submit" className="w-full justify-center" pending={claim.isPending}>
            Create account and log in
          </Button>
          <p className="text-center text-sm">
            <button type="button" className="font-medium text-accent underline underline-offset-2" onClick={() => setRestoring(true)}>
              Restore a backup instead
            </button>
          </p>
        </form>
      )}
    </AuthFrame>
  );
}
