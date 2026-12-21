import { ArrowDown, ArrowLeft, ArrowUp, Plus, SearchX, Trash2 } from "lucide-react";
import { useCallback, useEffect, useId, useMemo, useRef, type ReactNode } from "react";
import { Controller, useFieldArray, useForm, useWatch, type FieldPath } from "react-hook-form";
import { Link, useLocation, useNavigate, useParams } from "react-router";
import { ApiError, type Problem } from "../../api/client";
import { ChangePreviewDialog } from "../../components/ChangePreviewDialog";
import { EmptyState } from "../../components/EmptyState";
import { FormField } from "../../components/FormField";
import { PageHeader } from "../../components/PageHeader";
import { ProblemAlert } from "../../components/ProblemAlert";
import { QueryState } from "../../components/QueryState";
import { Button } from "../../components/ui/button";
import { Card, CardContent, CardHeader } from "../../components/ui/card";
import { Dialog, DialogContent } from "../../components/ui/dialog";
import { Input } from "../../components/ui/input";
import { RadioCards } from "../../components/ui/radio-cards";
import { Select } from "../../components/ui/select";
import { Switch } from "../../components/ui/switch";
import { toast } from "../../components/ui/toast";
import { describeCIDR } from "../../lib/cidr";
import { cn } from "../../lib/cn";
import { fieldErrors } from "../../lib/problem";
import { savedButNotLoaded, useDryRunSave } from "../../lib/useDryRunSave";
import { useCan } from "../auth/useMe";
import { CopiesProvider, CopiesScope, saveOnCopies, useCopies, type Copy } from "../fleet/copies";
import { useFleetInstances } from "../fleet/lists";
import { useInstance, useListPath } from "../fleet/instance";
import { ShareCard, SharedBadge, SharedNote } from "../fleet/ShareCard";
import { saveAccessList, useAccessList, type AccessList, type AccessListInput } from "./api";
import { StaleNote, useStaleGuard } from "../../lib/useStaleGuard";

type UserValues = { username: string; password: string; /** Username as stored; "" for a user added in this form. */ stored: string };
type Values = {
  name: string;
  satisfy: string;
  pass_auth: boolean;
  users: UserValues[];
  rules: { action: string; cidr: string }[];
};

function toForm(a?: AccessList): Values {
  return {
    name: a?.name ?? "",
    satisfy: a?.satisfy || "all",
    pass_auth: a?.pass_auth ?? false,
    users: (a?.users ?? []).map((u) => ({ username: u.username, password: "", stored: u.username })),
    rules: (a?.rules ?? []).map((r) => ({ action: r.action, cidr: r.cidr })),
  };
}

/** An empty password keeps the stored one (the API keeps the password of the same username). */
function toBody(v: Values): AccessListInput {
  return {
    name: v.name.trim(),
    satisfy: v.satisfy,
    pass_auth: v.pass_auth,
    users: v.users.map((u) => (u.password ? { username: u.username.trim(), password: u.password } : { username: u.username.trim() })),
    rules: v.rules.map((r) => ({ action: r.action, cidr: r.cidr.trim() })),
  };
}

/** "access_list.users.0.username" (service) and "users.0.username" (schema) → the form field; null for list-wide errors. */
function formField(key: string): FieldPath<Values> | null {
  const k = key.replace(/^access_list\./, "").replace(/\.password_hash$/, ".password");
  if (k === "name" || k === "satisfy" || /^users\.\d+\.(username|password)$/.test(k) || /^rules\.\d+\.(action|cidr)$/.test(k)) {
    return k as FieldPath<Values>;
  }
  return null;
}

function mapProblem(p: Problem): { fields: { name: FieldPath<Values>; message: string }[]; alert: Problem | null } {
  if (p.code === "name_taken") return { fields: [{ name: "name", message: [p.detail, p.hint].filter(Boolean).join(" ") }], alert: null };
  const fields: { name: FieldPath<Values>; message: string }[] = [];
  let other = false;
  for (const [k, message] of Object.entries(fieldErrors(p))) {
    const name = formField(k);
    if (name) fields.push({ name, message });
    else other = true;
  }
  if (fields.length > 0 && !other) return { fields, alert: { status: p.status, code: p.code, detail: "Fix the fields marked in red, then preview again." } };
  return { fields, alert: p };
}

const utf8 = new TextEncoder();

/**
 * What happens to addresses no IP rule matches, as nginx renders the list: after an allow rule it adds "deny all";
 * with logins, satisfy any lets a visitor in by login instead, satisfy all needs both.
 */
function otherAddresses(hasRules: boolean, hasAllow: boolean, hasUsers: boolean, satisfy: string): { text: string; blocked: boolean } {
  if (!hasRules) return { text: "No IP rules: visitors from every address may continue.", blocked: false };
  if (hasAllow) {
    if (!hasUsers) return { text: "Every other address is blocked.", blocked: true };
    if (satisfy === "any") return { text: "Every other address must log in.", blocked: false };
    return { text: "Every other address is blocked; allowed addresses must also log in.", blocked: true };
  }
  if (!hasUsers) return { text: "Every other address may continue (there is no allow rule).", blocked: false };
  if (satisfy === "any") {
    return { text: "Every other address may continue without logging in (there is no allow rule); blocked addresses can still log in.", blocked: false };
  }
  return { text: "Every other address may continue to the login (there is no allow rule).", blocked: false };
}

function Section({ title, description, children, actions }: { title: string; description?: ReactNode; children: ReactNode; actions?: ReactNode }) {
  return (
    <Card>
      <CardHeader title={title} description={description} actions={actions} />
      <CardContent className="space-y-4">{children}</CardContent>
    </Card>
  );
}

function SwitchRow({ label, help, checked, onChange }: { label: string; help: ReactNode; checked: boolean; onChange: (v: boolean) => void }) {
  const id = useId();
  return (
    <div className="flex items-start justify-between gap-4">
      <div className="min-w-0">
        <label htmlFor={id} className="text-sm font-medium">
          {label}
        </label>
        <p id={`${id}-help`} className="mt-0.5 text-[13px] text-muted">
          {help}
        </p>
      </div>
      <Switch id={id} checked={checked} onCheckedChange={onChange} aria-describedby={`${id}-help`} className="mt-0.5" />
    </div>
  );
}

const satisfyOptions = [
  { value: "all", title: "Both", description: "Visitors must pass the IP rules and log in." },
  { value: "any", title: "Either", description: "Either is enough: an allowed address or a valid login." },
];

const actionOptions = [
  { value: "allow", label: "Allow" },
  { value: "deny", label: "Block" },
];

/**
 * The access list form. onDone (inline create, e.g. from the host form): called with the saved list instead of going
 * to the access lists page; Cancel calls onCancel.
 */
function AccessListForm({ list, readOnly, onDone, onCancel }: { list?: AccessList; readOnly: boolean; onDone?: (a: AccessList) => void; onCancel?: () => void }) {
  const navigate = useNavigate();
  const inst = useInstance();
  const listPath = useListPath();
  const id = list?.id;
  const form = useForm<Values>({ defaultValues: toForm(list), shouldFocusError: false });
  const users = useFieldArray({ control: form.control, name: "users" });
  const rules = useFieldArray({ control: form.control, name: "rules" });
  const [userValues, ruleValues] = useWatch({ control: form.control, name: ["users", "rules"] });
  const copies = useCopies();
  const fleet = useFleetInstances();
  const send = useCallback(
    async (body: AccessListInput, dryRun: boolean) => {
      const r = await saveAccessList(body, id, dryRun, inst);
      // The other identical copies of a grouped row get the same change.
      if (!dryRun && id) await saveOnCopies(copies, (c) => saveAccessList(body, c.id, false, c.ref), fleet.nameOf(inst));
      return r;
    },
    [id, inst, copies, fleet],
  );
  const save = useDryRunSave(send);
  const formRef = useRef<HTMLFormElement>(null);
  const alertRef = useRef<HTMLDivElement>(null);
  const focusFirstError = useCallback(() => formRef.current?.querySelector<HTMLElement>('[aria-invalid="true"]')?.focus(), []);
  const mapped = useMemo(() => (save.problem ? mapProblem(save.problem) : null), [save.problem]);
  const err = (name: FieldPath<Values>) => form.getFieldState(name, form.formState).error?.message;
  const guard = useStaleGuard(form, list?.updated_at, () => toForm(list), save.pending);

  useEffect(() => {
    if (!mapped) return;
    for (const f of mapped.fields) form.setError(f.name, { type: "server", message: f.message });
    if (mapped.fields.length === 0) {
      alertRef.current?.scrollIntoView({ block: "center", behavior: "smooth" });
      return;
    }
    const t = requestAnimationFrame(focusFirstError);
    return () => cancelAnimationFrame(t);
  }, [mapped, form, focusFirstError]);

  const satisfy = useWatch({ control: form.control, name: "satisfy" });
  const hasAllow = ruleValues.some((r) => r.action === "allow");
  const hasUsers = userValues.length > 0;
  const both = hasUsers && ruleValues.length > 0;
  const rest = otherAddresses(ruleValues.length > 0, hasAllow, hasUsers, satisfy);

  return (
    <form
      ref={formRef}
      noValidate
      onSubmit={(e) => {
        // React passes events up through portals: inside a dialog the submit must not reach a form around it.
        e.stopPropagation();
        form.clearErrors();
        return form.handleSubmit((v) => save.preview(toBody(v)), () => requestAnimationFrame(focusFirstError))(e);
      }}
      className="space-y-5"
    >
      <CopiesScope />
      {guard.stale && <StaleNote what="access list" onReload={guard.reload} />}
      <fieldset disabled={readOnly} className="min-w-0 space-y-5">
        <Section title="General">
          <FormField label="Name" required help='Shown when you pick the list on a host, for example "Family" or "Office only".' error={err("name")}>
            <Input placeholder="Family" {...form.register("name", { validate: (v) => v.trim() !== "" || "Enter a name." })} />
          </FormField>
        </Section>

        <Section
          title="Logins"
          description="Visitors get a login prompt in the browser and must enter one of these usernames and passwords."
        >
          {users.fields.length === 0 && <p className="text-sm text-muted">No logins. Visitors are not asked for a password.</p>}
          <ul className="space-y-3">
            {users.fields.map((f, i) => {
              const u = userValues[i];
              const keeps = Boolean(u?.stored) && u?.stored === u?.username.trim();
              return (
                <li key={f.id} className="grid items-start gap-3 rounded-lg border border-line bg-canvas/50 p-3 sm:grid-cols-[1fr_1fr_auto]">
                  <FormField
                    label="Username"
                    required
                    error={err(`users.${i}.username`)}
                    help="What visitors type at the login prompt; letters, digits and . _ @ -"
                  >
                    <Input
                      autoComplete="off"
                      {...form.register(`users.${i}.username`, {
                        validate: (v, all) => {
                          const t = v.trim();
                          if (!/^[A-Za-z0-9._@-]{1,64}$/.test(t)) return "Use 1 to 64 letters, digits or . _ @ -";
                          return all.users.filter((x) => x.username.trim() === t).length === 1 || "This username is already in the list.";
                        },
                      })}
                    />
                  </FormField>
                  <FormField
                    label="Password"
                    required={!keeps}
                    error={err(`users.${i}.password`)}
                    help={keeps ? "Leave empty to keep the current password." : u?.stored ? "The username changed: enter a password." : undefined}
                  >
                    <Input
                      type="password"
                      autoComplete="new-password"
                      placeholder={keeps ? "Keep the current password" : "Password"}
                      {...form.register(`users.${i}.password`, {
                        validate: (v, all) => {
                          const row = all.users[i];
                          const keep = Boolean(row?.stored) && row?.stored === row?.username.trim();
                          if (!v && !keep) return "Enter a password.";
                          return utf8.encode(v).length <= 72 || "Use at most 72 bytes.";
                        },
                      })}
                    />
                  </FormField>
                  {!readOnly && (
                    <Button
                      variant="ghost"
                      size="icon"
                      className="text-muted sm:mt-6"
                      aria-label={`Remove login ${u?.username || i + 1}`}
                      onClick={() => users.remove(i)}
                    >
                      <Trash2 aria-hidden />
                    </Button>
                  )}
                </li>
              );
            })}
          </ul>
          {!readOnly && (
            <Button variant="secondary" size="sm" onClick={() => users.append({ username: "", password: "", stored: "" })}>
              <Plus aria-hidden />
              Add login
            </Button>
          )}
          <Controller
            control={form.control}
            name="pass_auth"
            render={({ field }) => (
              <SwitchRow
                label="Send the login on to the app"
                help="Passes the username and password (the Authorization header) to the service behind the host. Turn on only if that service checks the same login itself."
                checked={field.value}
                onChange={field.onChange}
              />
            )}
          />
        </Section>

        <Section
          title="IP rules"
          description="Checked from top to bottom; the first rule that matches the visitor's address decides. Use the arrows to change the order."
        >
          {rules.fields.length > 0 && (
            <ol className="space-y-2">
              {rules.fields.map((f, i) => {
                const r = ruleValues[i];
                const hint = r?.cidr.trim() ? describeCIDR(r.cidr) : null;
                return (
                  <li
                    key={f.id}
                    className="grid grid-cols-[1.25rem_minmax(0,1fr)_auto] items-start gap-2 rounded-lg border border-line bg-canvas/50 p-2.5 sm:grid-cols-[1.25rem_8rem_minmax(0,1fr)_auto]"
                  >
                    <span className="col-start-1 row-start-1 mt-2 text-right text-xs text-muted tabular-nums" aria-hidden>
                      {i + 1}
                    </span>
                    {/* Narrow screens: action and buttons in the first row, the address below; wider: one row. */}
                    <div className="col-start-2 row-start-1">
                      <span id={`${f.id}-action`} className="sr-only">
                        Action of rule {i + 1}
                      </span>
                      <Controller
                        control={form.control}
                        name={`rules.${i}.action`}
                        render={({ field }) => (
                          <Select
                            value={field.value}
                            onValueChange={field.onChange}
                            options={actionOptions}
                            disabled={readOnly}
                            aria-labelledby={`${f.id}-action`}
                            aria-invalid={err(`rules.${i}.action`) ? true : undefined}
                            className={cn(field.value === "deny" && "text-danger")}
                          />
                        )}
                      />
                    </div>
                    <div className="col-span-2 col-start-2 row-start-2 min-w-0 sm:col-span-1 sm:col-start-3 sm:row-start-1">
                      <Input
                        mono
                        placeholder="192.0.2.0/24"
                        aria-label={`Address range of rule ${i + 1}`}
                        aria-invalid={err(`rules.${i}.cidr`) ? true : undefined}
                        {...form.register(`rules.${i}.cidr`, { validate: (v) => v.trim() !== "" || "Enter an address range." })}
                      />
                      {err(`rules.${i}.cidr`) ? (
                        <p className="mt-1 text-[13px] text-danger">{err(`rules.${i}.cidr`)}</p>
                      ) : (
                        hint && <p className="mt-1 text-[13px] text-muted">{hint}</p>
                      )}
                    </div>
                    {!readOnly && (
                      <div className="col-start-3 row-start-1 flex sm:col-start-4">
                        <Button variant="ghost" size="icon" className="text-muted" aria-label={`Move rule ${i + 1} up`} disabled={i === 0} onClick={() => rules.move(i, i - 1)}>
                          <ArrowUp aria-hidden />
                        </Button>
                        <Button
                          variant="ghost"
                          size="icon"
                          className="text-muted"
                          aria-label={`Move rule ${i + 1} down`}
                          disabled={i === rules.fields.length - 1}
                          onClick={() => rules.move(i, i + 1)}
                        >
                          <ArrowDown aria-hidden />
                        </Button>
                        <Button variant="ghost" size="icon" className="text-muted" aria-label={`Remove rule ${i + 1}`} onClick={() => rules.remove(i)}>
                          <Trash2 aria-hidden />
                        </Button>
                      </div>
                    )}
                  </li>
                );
              })}
            </ol>
          )}
          {/* What nginx does with addresses no rule matches (it adds "deny all" after an allow rule). */}
          <p
            className={cn(
              "rounded-lg border border-dashed px-3 py-2.5 text-[13px]",
              rest.blocked ? "border-danger/40 text-danger" : "border-line text-muted",
            )}
          >
            {rest.text}
          </p>
          {!readOnly && (
            <Button variant="secondary" size="sm" onClick={() => rules.append({ action: "allow", cidr: "" })}>
              <Plus aria-hidden />
              Add rule
            </Button>
          )}
        </Section>

        <Section title="Logins and IP rules together" description="Only matters when the list has both logins and IP rules.">
          <Controller
            control={form.control}
            name="satisfy"
            render={({ field }) => (
              <RadioCards value={field.value} onValueChange={field.onChange} options={satisfyOptions} aria-label="Logins and IP rules together" />
            )}
          />
          {!both && <p className="text-[13px] text-muted">This list has {userValues.length > 0 ? "no IP rules" : "no logins"} yet, so this choice has no effect.</p>}
        </Section>
      </fieldset>

      <div ref={alertRef} className="scroll-mt-4">
        <ProblemAlert problem={mapped?.alert ?? null} fields={[]} />
      </div>

      {!readOnly && (
        <div className="sticky bottom-0 z-10 -mx-4 flex flex-wrap items-center justify-end gap-2 border-t border-line bg-canvas/95 px-4 py-3 backdrop-blur sm:mx-0 sm:rounded-xl sm:border sm:bg-surface/95">
          <p className="mr-auto hidden text-[13px] text-muted sm:block">You see the nginx changes before anything is saved.</p>
          {onCancel ? (
            <Button variant="secondary" onClick={onCancel}>
              Cancel
            </Button>
          ) : (
            <Button asChild variant="secondary">
              <Link to={listPath("/access-lists")}>Cancel</Link>
            </Button>
          )}
          <Button type="submit" pending={save.pending && save.diff === null}>
            Preview changes
          </Button>
        </div>
      )}

      <ChangePreviewDialog
        open={save.diff !== null}
        diff={save.diff ?? ""}
        pending={save.pending}
        title={id ? `Save "${list?.name}"` : "Create access list"}
        confirmLabel={id ? "Save access list" : "Create access list"}
        onOpenChange={(o) => !o && save.reset()}
        onConfirm={() =>
          save.confirm().then(
            (r) => {
              toast({ title: id ? "Access list saved" : "Access list created", description: r.access_list.name });
              if (onDone) onDone(r.access_list);
              else navigate(listPath("/access-lists"));
            },
            (e) => {
              if (!savedButNotLoaded(e, "access list")) return;
              if (onCancel) onCancel();
              else navigate(listPath("/access-lists"));
            },
          )
        }
      />
    </form>
  );
}

function BackLink() {
  const listPath = useListPath();
  return (
    <Link to={listPath("/access-lists")} className="mb-3 inline-flex items-center gap-1.5 rounded text-sm text-muted hover:text-ink">
      <ArrowLeft className="size-4" aria-hidden />
      Access lists
    </Link>
  );
}

const description = "Asks visitors to log in, checks their address, or both. A host that uses this list applies it to every request.";

function EditAccessList({ id }: { id: string }) {
  const can = useCan();
  const listPath = useListPath();
  const list = useAccessList(id);
  // "Edit" of a grouped row on the list page passes the other identical copies; a save changes them too.
  const location = useLocation();
  const copies = ((location.state as { copies?: Copy[] } | null)?.copies ?? []).filter((c) => c.id !== id);
  if (list.error instanceof ApiError && list.error.status === 404) {
    return (
      <>
        <BackLink />
        <EmptyState
          icon={<SearchX />}
          title="Access list not found"
          description="It may have been deleted. The access lists page shows all lists."
          action={
            <Button asChild variant="secondary">
              <Link to={listPath("/access-lists")}>Back to access lists</Link>
            </Button>
          }
        />
      </>
    );
  }
  return (
    <>
      <BackLink />
      <QueryState query={list}>
        {(a) => (
          <>
            <PageHeader title={a.name} description={description} actions={a.fleet_managed && <SharedBadge />} />
            {a.fleet_managed && <SharedNote className="mb-4 text-[13px] text-muted" />}
            <CopiesProvider value={copies}>
              <AccessListForm key={a.id} list={a} readOnly={!can("hosts:write") || Boolean(a.fleet_managed)} />
            </CopiesProvider>
            {!a.fleet_managed && (
              <div className="mt-5">
                <ShareCard kind="access_list" id={a.id} />
              </div>
            )}
          </>
        )}
      </QueryState>
    </>
  );
}

/**
 * "New access list" in place (host form): the whole form in a dialog on the instance of the surrounding provider;
 * onCreated gets the new list, which the caller selects.
 */
export function NewAccessListDialog({ open, onOpenChange, onCreated }: { open: boolean; onOpenChange: (o: boolean) => void; onCreated: (a: AccessList) => void }) {
  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent title="New access list" description={description} wide>
        {open && (
          <AccessListForm
            readOnly={false}
            onCancel={() => onOpenChange(false)}
            onDone={(a) => {
              onCreated(a);
              onOpenChange(false);
            }}
          />
        )}
      </DialogContent>
    </Dialog>
  );
}

/** /access-lists/new and /access-lists/:id. */
export function AccessListEditPage() {
  const { id } = useParams();
  if (id) return <EditAccessList id={id} />;
  return (
    <>
      <BackLink />
      <PageHeader title="New access list" description={description} />
      <AccessListForm readOnly={false} />
    </>
  );
}
