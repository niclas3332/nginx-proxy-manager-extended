import { useMutation, useQuery } from "@tanstack/react-query";
import QRCode from "qrcode";
import { useEffect, useState } from "react";
import { useForm } from "react-hook-form";
import { api, clientFor, unwrap, type Problem } from "../../api/client";
import { qk } from "../../api/keys";
import { queryClient } from "../../api/queryClient";
import { ConfirmDialog } from "../../components/ConfirmDialog";
import { CopyButton } from "../../components/CopyButton";
import { FormField } from "../../components/FormField";
import { PageHeader } from "../../components/PageHeader";
import { ProblemAlert } from "../../components/ProblemAlert";
import { Badge } from "../../components/ui/badge";
import { Button } from "../../components/ui/button";
import { Card, CardContent, CardHeader } from "../../components/ui/card";
import { Dialog, DialogClose, DialogContent, DialogFooter, DialogTrigger } from "../../components/ui/dialog";
import { Input } from "../../components/ui/input";
import { toast } from "../../components/ui/toast";
import { formatDateTime } from "../../lib/format";
import { createPasskey, isCancelled, passkeysSupported } from "../../lib/passkeys";
import { toProblem } from "../../lib/problem";
import { useAdminDomain } from "./useAdminDomain";
import { OidcLinks } from "./OidcLinks";
import { useMe } from "./useMe";
import { RemoteOnly, useSelectedRemote } from "../fleet/RunsOn";
import { ikey, InstanceProvider, useInstance, type InstanceRef } from "../fleet/instance";
import { useFleetInstances, useSelection } from "../fleet/lists";

function withHint(p: Problem): string {
  return `${p.detail ?? p.code} ${p.hint ?? ""}`.trim();
}

type PasswordValues = { current_password: string; new_password: string; repeat: string };

function PasswordCard({ username }: { username: string }) {
  const inst = useInstance();
  const [problem, setProblem] = useState<Problem | null>(null);
  const { register, handleSubmit, setError, getValues, reset, formState } = useForm<PasswordValues>({
    defaultValues: { current_password: "", new_password: "", repeat: "" },
  });
  const change = useMutation({
    mutationFn: async (v: PasswordValues) =>
      unwrap(await clientFor(inst).POST("/api/v1/auth/password", { body: { current_password: v.current_password, new_password: v.new_password } })),
    onSuccess: () => {
      setProblem(null);
      reset();
      void queryClient.invalidateQueries({ queryKey: ikey(inst, qk.me) });
      toast({ title: "Password changed", description: inst === null ? "Other browsers were logged out." : "Its other browsers were logged out." });
    },
    onError: (e) => {
      const p = toProblem(e);
      if (p.code === "wrong_password") {
        setProblem(null);
        setError("current_password", { message: withHint(p) }, { shouldFocus: true });
      } else if (p.code === "password_too_short") {
        setProblem(null);
        setError("new_password", { message: withHint(p) }, { shouldFocus: true });
      } else {
        setProblem(p);
      }
    },
  });
  return (
    <Card>
      <CardHeader
        title="Password"
        description={
          inst === null
            ? "Changing the password logs out every other browser. API tokens keep working; revoke them on the Tokens page if needed."
            : `The password of ${username} on this instance. Changing it logs out every browser there. API tokens keep working.`
        }
      />
      <CardContent>
        <form onSubmit={handleSubmit((v) => change.mutate(v))} className="max-w-sm space-y-4" noValidate>
          {/* Hidden username: password managers store the new password for the right account. */}
          <input type="text" name="username" autoComplete="username" value={username} readOnly hidden />
          <FormField label="Current password" required error={formState.errors.current_password?.message}>
            <Input type="password" autoComplete="current-password" {...register("current_password", { required: "Enter your current password." })} />
          </FormField>
          <FormField label="New password" required error={formState.errors.new_password?.message} help="At least 12 characters.">
            <Input
              type="password"
              autoComplete="new-password"
              {...register("new_password", { required: "Enter a new password.", minLength: { value: 12, message: "Use at least 12 characters." } })}
            />
          </FormField>
          <FormField label="Repeat new password" required error={formState.errors.repeat?.message}>
            <Input
              type="password"
              autoComplete="new-password"
              {...register("repeat", { validate: (v) => v === getValues("new_password") || "The passwords do not match." })}
            />
          </FormField>
          <ProblemAlert problem={problem} />
          <Button type="submit" pending={change.isPending}>
            Change password
          </Button>
        </form>
      </CardContent>
    </Card>
  );
}

function QRImage({ url }: { url: string }) {
  const [qr, setQr] = useState<{ url: string; src: string | null } | null>(null);
  useEffect(() => {
    let alive = true;
    QRCode.toDataURL(url, { margin: 1, width: 176, errorCorrectionLevel: "M" }).then(
      (src) => alive && setQr({ url, src }),
      () => alive && setQr({ url, src: null }),
    );
    return () => {
      alive = false;
    };
  }, [url]);
  const current = qr?.url === url ? qr : null;
  if (current && !current.src) {
    return (
      <div className="grid size-[192px] shrink-0 place-items-center rounded-lg border border-dashed border-line p-4 text-center text-sm text-muted">
        The QR code could not be drawn. Use the key below.
      </div>
    );
  }
  return (
    <div className="grid size-[192px] shrink-0 place-items-center rounded-lg border border-line bg-white p-2">
      {current?.src ? <img src={current.src} width={176} height={176} alt="QR code for your authenticator app" /> : null}
    </div>
  );
}

/** Enrolls and confirms TOTP; also used by the setup wizard. */
export function EnableTOTP() {
  const enroll = useMutation({ mutationFn: async () => unwrap(await api.POST("/api/v1/auth/totp/enroll")) });
  const { register, handleSubmit, setError, formState } = useForm<{ code: string }>({ defaultValues: { code: "" } });
  const [problem, setProblem] = useState<Problem | null>(null);
  const confirm = useMutation({
    mutationFn: async (code: string) => unwrap(await api.POST("/api/v1/auth/totp/confirm", { body: { code } })),
    onSuccess: () => {
      setProblem(null);
      enroll.reset();
      void queryClient.invalidateQueries({ queryKey: qk.me });
      toast({ title: "Two-factor login turned on" });
    },
    onError: (e) => {
      setProblem(null);
      const p = toProblem(e);
      if (p.code === "totp_invalid") setError("code", { message: withHint(p) }, { shouldFocus: true });
      else setProblem(p);
    },
  });

  if (!enroll.data) {
    return (
      <div className="space-y-3">
        <p className="max-w-prose text-sm text-muted">
          After turning it on, the login asks for your password and a 6-digit code from an authenticator app (for example
          Aegis, 2FAS, Google Authenticator or 1Password).
        </p>
        <ProblemAlert problem={enroll.error ? toProblem(enroll.error) : null} />
        <Button onClick={() => enroll.mutate()} pending={enroll.isPending}>
          Set up two-factor login
        </Button>
      </div>
    );
  }

  const { secret, otpauth_url } = enroll.data;
  return (
    <div className="flex flex-col gap-6 sm:flex-row">
      <QRImage url={otpauth_url} />
      <form onSubmit={handleSubmit((v) => confirm.mutate(v.code.trim()))} className="min-w-0 flex-1 space-y-4" noValidate>
        <ol className="list-decimal space-y-1 pl-5 text-sm">
          <li>Scan the QR code with your authenticator app.</li>
          <li>Enter the code the app shows to confirm.</li>
        </ol>
        <div>
          <p className="mb-1.5 text-sm font-medium">Can't scan? Enter this key in the app</p>
          <div className="flex items-center gap-1 rounded-md border border-line bg-canvas py-0.5 pr-0.5 pl-3">
            <code className="min-w-0 flex-1 font-mono text-[13px] break-all">{secret}</code>
            <CopyButton value={secret} label="Copy key" />
          </div>
        </div>
        <FormField label="Code from the app" required error={formState.errors.code?.message}>
          <Input
            mono
            inputMode="numeric"
            autoComplete="one-time-code"
            placeholder="123456"
            className="max-w-40 tracking-[0.2em]"
            {...register("code", { required: "Enter the code from your app." })}
          />
        </FormField>
        <ProblemAlert problem={problem} />
        <div className="flex flex-wrap gap-2">
          <Button type="submit" pending={confirm.isPending}>
            Turn on
          </Button>
          <Button variant="secondary" onClick={() => enroll.reset()}>
            Cancel
          </Button>
        </div>
      </form>
    </div>
  );
}

function DisableTOTP() {
  const inst = useInstance();
  const [open, setOpen] = useState(false);
  const { register, handleSubmit, setError, reset, formState } = useForm<{ code: string }>({ defaultValues: { code: "" } });
  const [problem, setProblem] = useState<Problem | null>(null);
  const disable = useMutation({
    mutationFn: async (code: string) => unwrap(await clientFor(inst).POST("/api/v1/auth/totp/disable", { body: { code } })),
    onSuccess: () => {
      setProblem(null);
      setOpen(false);
      void queryClient.invalidateQueries({ queryKey: ikey(inst, qk.me) });
      toast({ title: "Two-factor login turned off" });
    },
    onError: (e) => {
      setProblem(null);
      const p = toProblem(e);
      if (p.code === "totp_invalid") setError("code", { message: withHint(p) }, { shouldFocus: true });
      else setProblem(p);
    },
  });
  return (
    <Dialog
      open={open}
      onOpenChange={(o) => {
        setOpen(o);
        if (!o) {
          reset();
          setProblem(null);
        }
      }}
    >
      <DialogTrigger asChild>
        <Button variant="secondary">Turn off two-factor login</Button>
      </DialogTrigger>
      <DialogContent title="Turn off two-factor login?" description="The login will only ask for your password. Enter a current code to confirm.">
        <form onSubmit={handleSubmit((v) => disable.mutate(v.code.trim()))} noValidate>
          <FormField label="Code from the app" required error={formState.errors.code?.message}>
            <Input
              mono
              inputMode="numeric"
              autoComplete="one-time-code"
              placeholder="123456"
              autoFocus
              className="max-w-40 tracking-[0.2em]"
              {...register("code", { required: "Enter the code from your app." })}
            />
          </FormField>
          <ProblemAlert problem={problem} className="mt-4" />
          <DialogFooter>
            <DialogClose asChild>
              <Button variant="secondary">Cancel</Button>
            </DialogClose>
            <Button type="submit" variant="destructive" pending={disable.isPending}>
              Turn off
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}

type PasskeyItem = { id: string; name: string; rp_id: string; created_at: string; last_used_at: string | null };

function RenamePasskey({ passkey }: { passkey: PasskeyItem }) {
  const inst = useInstance();
  const [open, setOpen] = useState(false);
  const [problem, setProblem] = useState<Problem | null>(null);
  const { register, handleSubmit, reset, formState } = useForm<{ name: string }>({ defaultValues: { name: passkey.name } });
  const rename = useMutation({
    mutationFn: async (name: string) =>
      unwrap(await clientFor(inst).PUT("/api/v1/auth/passkeys/{id}", { params: { path: { id: passkey.id } }, body: { name } })),
    onSuccess: () => {
      setOpen(false);
      void queryClient.invalidateQueries({ queryKey: ikey(inst, qk.passkeys) });
      toast({ title: "Passkey renamed" });
    },
    onError: (e) => setProblem(toProblem(e)),
  });
  return (
    <Dialog
      open={open}
      onOpenChange={(o) => {
        setOpen(o);
        if (o) reset({ name: passkey.name });
        setProblem(null);
      }}
    >
      <DialogTrigger asChild>
        <Button variant="secondary" size="sm">
          Rename
        </Button>
      </DialogTrigger>
      <DialogContent title="Rename passkey">
        <form onSubmit={handleSubmit((v) => rename.mutate(v.name.trim()))} noValidate>
          <FormField label="Name" required error={formState.errors.name?.message}>
            <Input autoFocus maxLength={64} {...register("name", { required: "Enter a name.", validate: (v) => v.trim() !== "" || "Enter a name." })} />
          </FormField>
          <ProblemAlert problem={problem} className="mt-4" />
          <DialogFooter>
            <DialogClose asChild>
              <Button variant="secondary">Cancel</Button>
            </DialogClose>
            <Button type="submit" pending={rename.isPending}>
              Save
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}

function DeletePasskey({ passkey }: { passkey: PasskeyItem }) {
  const inst = useInstance();
  const del = useMutation({
    mutationFn: async () => unwrap(await clientFor(inst).DELETE("/api/v1/auth/passkeys/{id}", { params: { path: { id: passkey.id } } })),
    onSettled: () => void queryClient.invalidateQueries({ queryKey: ikey(inst, qk.passkeys) }),
    onSuccess: () => toast({ title: "Passkey deleted" }),
  });
  return (
    <ConfirmDialog
      trigger={
        <Button variant="secondary" size="sm">
          Delete
        </Button>
      }
      title={`Delete passkey "${passkey.name}"?`}
      description="You can no longer sign in with it. Also remove it from your password manager or device if you want."
      confirmLabel="Delete passkey"
      destructive
      onConfirm={() => del.mutateAsync()}
      pending={del.isPending}
      problem={del.error ? toProblem(del.error) : null}
    />
  );
}

/** Adds a passkey for rpId (the admin domain); also used by the setup wizard. */
export function AddPasskey({ rpId }: { rpId: string }) {
  const [problem, setProblem] = useState<Problem | null>(null);
  const [cancelled, setCancelled] = useState(false);
  const { register, handleSubmit, formState } = useForm<{ name: string }>({
    defaultValues: { name: `Passkey ${new Date().toISOString().slice(0, 10)}` },
  });
  const add = useMutation({
    mutationFn: async (name: string) => {
      const begin = unwrap(await api.POST("/api/v1/auth/passkeys/registration"));
      const credential = await createPasskey(begin.options);
      return unwrap(
        await api.POST("/api/v1/auth/passkeys", {
          body: { ceremony_id: begin.ceremony_id, name, credential: credential as Record<string, unknown> },
        }),
      );
    },
    onMutate: () => {
      setProblem(null);
      setCancelled(false);
    },
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: qk.passkeys });
      toast({ title: "Passkey added", description: `You can now sign in at ${rpId} with it.` });
    },
    onError: (e) => {
      if (isCancelled(e)) setCancelled(true);
      else setProblem(toProblem(e));
    },
  });
  if (!passkeysSupported()) {
    return <p className="text-sm text-muted">This browser does not support passkeys.</p>;
  }
  return (
    <form onSubmit={handleSubmit((v) => add.mutate(v.name.trim()))} className="max-w-sm space-y-4" noValidate>
      <FormField label="Name" required error={formState.errors.name?.message} help={`The passkey works on ${rpId} only.`}>
        <Input maxLength={64} {...register("name", { required: "Enter a name.", validate: (v) => v.trim() !== "" || "Enter a name." })} />
      </FormField>
      {cancelled && <p className="text-sm text-muted">Adding the passkey was cancelled.</p>}
      <ProblemAlert problem={problem} />
      <Button type="submit" pending={add.isPending}>
        Add a passkey
      </Button>
    </form>
  );
}

function PasskeysCard() {
  const inst = useInstance();
  const list = useQuery({
    queryKey: ikey(inst, qk.passkeys),
    queryFn: async () => unwrap(await clientFor(inst).GET("/api/v1/auth/passkeys")),
  });
  // Only needed to link to the admin domain when passkeys are unavailable on this address.
  const unavailable = inst === null && list.data?.available === false;
  const domain = useAdminDomain(unavailable);
  const passkeys = list.data?.passkeys ?? [];
  return (
    <Card>
      <CardHeader
        title="Passkeys"
        description="Sign in with the fingerprint, face or PIN of a device instead of a password. A passkey works only on the admin domain it was created for."
      />
      <CardContent className="space-y-5">
        <ProblemAlert problem={list.error ? toProblem(list.error) : null} />
        {passkeys.length > 0 && (
          <ul className="divide-y divide-line rounded-lg border border-line">
            {passkeys.map((p) => (
              <li key={p.id} className="flex flex-wrap items-center justify-between gap-3 px-3 py-2.5">
                <div className="min-w-0">
                  <p className="truncate text-sm font-medium">{p.name}</p>
                  <p className="text-xs text-muted">
                    {p.rp_id} · added {formatDateTime(p.created_at)} · {p.last_used_at ? `last used ${formatDateTime(p.last_used_at)}` : "never used"}
                  </p>
                </div>
                <div className="flex gap-2">
                  <RenamePasskey passkey={p} />
                  <DeletePasskey passkey={p} />
                </div>
              </li>
            ))}
          </ul>
        )}
        {list.data && passkeys.length === 0 && <p className="text-sm text-muted">No passkeys yet.</p>}
        {inst === null && list.data?.available && <AddPasskey rpId={list.data.rp_id} />}
        {inst !== null && (
          <p className="text-sm text-muted">
            A passkey is created by the browser for the admin domain of the instance, so add one in that instance&apos;s own UI.
          </p>
        )}
        {unavailable && (
          <p className="text-sm text-muted">
            Passkeys work only on your admin domain. Open npme there to add one.
            {domain && (
              <>
                {" "}
                <a className="font-medium text-accent underline" href={`https://${domain}/account`}>
                  {domain}/account
                </a>
              </>
            )}
          </p>
        )}
      </CardContent>
    </Card>
  );
}

/** The account of instance's user as the controller sees it (get-me through a controller session). */
function useAccountMe(instance: InstanceRef) {
  const local = useMe();
  const remote = useQuery({
    queryKey: ikey(instance, qk.me),
    enabled: instance !== null,
    queryFn: async () => unwrap(await clientFor(instance).GET("/api/v1/auth/me")),
  });
  return instance === null ? local : remote;
}

/**
 * Account of the selected instance: this instance under All and for this instance; another instance through the
 * controller (password, two-factor off, passkeys list/rename/delete, single sign-on links). Pairing steps (turning
 * two-factor on, adding a passkey, linking single sign-on) happen in that instance's own UI.
 */
export function AccountPage() {
  const remote = useSelectedRemote();
  const sel = useSelection();
  const fleet = useFleetInstances();
  const session = useMe().data?.kind === "session";
  const q = useAccountMe(remote);
  const me = q.data;
  if (remote !== null && (!session || q.isError || (me && !me.username))) {
    // Only a session login reaches another instance's account; an instance that does not answer with its user cannot.
    return (
      <>
        <PageHeader title="Account" description="Login settings." />
        {q.isError && <ProblemAlert problem={toProblem(q.error)} className="mb-4" />}
        <RemoteOnly instance={remote} page="The account" />
      </>
    );
  }
  if (!me) return null;
  const enabled = me.totp_enabled === true;
  const name = me.username ?? me.label;
  return (
    <InstanceProvider value={remote}>
      <PageHeader
        title="Account"
        description={remote === null ? `Login settings of ${name}.` : `Login settings of ${name} on ${fleet.nameOf(remote)}.`}
      />
      {fleet.isController && sel.value === "all" && (
        <p role="status" className="mb-4 rounded-lg border border-line bg-raised px-3.5 py-2.5 text-[13px]">
          This is your account on {fleet.localName}. Pick another instance in the selector to change your login there.
        </p>
      )}
      <div className="max-w-3xl space-y-6">
        <PasswordCard username={name} />
        <PasskeysCard />
        <OidcLinks />
        <Card>
          <CardHeader
            title="Two-factor login"
            description="A code from an app on your phone in addition to the password, so a leaked password alone cannot log in."
            actions={
              <Badge tone={enabled ? "ok" : "neutral"} dot>
                {enabled ? "On" : "Off"}
              </Badge>
            }
          />
          <CardContent>
            {enabled ? (
              <DisableTOTP />
            ) : remote === null ? (
              <EnableTOTP />
            ) : (
              <p className="text-sm text-muted">The authenticator app is paired in the instance&apos;s own UI: it shows the secret key only there.</p>
            )}
          </CardContent>
        </Card>
      </div>
    </InstanceProvider>
  );
}
