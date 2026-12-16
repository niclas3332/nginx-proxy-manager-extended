import { CopyButton } from "../../components/CopyButton";
import { cn } from "../../lib/cn";
import { formatDateTime } from "../../lib/format";
import type { AuditEntry } from "./api";
import { changedKeys, jsonLines } from "./changes";

/**
 * Pretty JSON as text, one line per row. Lines of changed values are tinted (tone) and carry a screen-reader note;
 * values the server hid are marked "hidden".
 */
function JsonView({ value, changed, tone, label }: { value: unknown; changed?: Set<string>; tone?: "before" | "after"; label: string }) {
  const lines = jsonLines(value);
  return (
    <div className="min-w-0 overflow-auto rounded-lg border border-line bg-canvas">
      <pre className="min-w-max py-2 font-mono text-[12.5px] leading-5" aria-label={label}>
        {lines.map((l, i) => {
          const hit = changed !== undefined && l.path !== "" && changed.has(l.path);
          return (
            <div
              key={i}
              className={cn(
                "border-l-2 border-transparent px-3",
                hit && tone === "before" && "border-danger bg-danger-soft",
                hit && tone === "after" && "border-ok bg-ok-soft",
              )}
            >
              {l.text}
              {l.redacted && (
                <span
                  className="ml-2 rounded bg-raised px-1.5 py-px font-sans text-[11px] text-muted"
                  title="Hidden: only logins with the hosts:snippets scope see snippets."
                >
                  hidden
                </span>
              )}
              {hit && <span className="sr-only"> (changed)</span>}
            </div>
          );
        })}
      </pre>
    </div>
  );
}

function Missing({ text }: { text: string }) {
  return <p className="rounded-lg border border-dashed border-line px-3 py-4 text-center text-[13px] text-muted">{text}</p>;
}

/** Expanded audit row: who/what/where in full, before and after side by side with the changed values marked. */
export function AuditDetails({ entry }: { entry: AuditEntry }) {
  const { before, after, ...rest } = entry.details ?? {};
  const hasChange = before !== undefined || after !== undefined;
  // A created or deleted object is not "changed" line by line: the missing side says it all.
  const changed = before !== undefined && after !== undefined ? changedKeys(before, after) : [];
  const set = new Set(changed);

  return (
    <div className="space-y-4">
      <dl className="grid gap-x-6 gap-y-1.5 text-[13px] sm:grid-cols-2 lg:grid-cols-4">
        <div className="min-w-0">
          <dt className="text-muted">Time</dt>
          <dd>{formatDateTime(entry.time)}</dd>
        </div>
        <div className="min-w-0">
          <dt className="text-muted">By</dt>
          <dd className="break-words">
            {entry.actor_label || "–"} <span className="text-muted">({entry.actor_kind || "unknown"})</span>
            {entry.actor_id && <span className="block truncate font-mono text-xs text-muted">{entry.actor_id}</span>}
          </dd>
        </div>
        <div className="min-w-0">
          <dt className="text-muted">Object</dt>
          <dd className="flex min-w-0 items-center gap-1">
            <span className="min-w-0 truncate font-mono text-xs">{entry.target_id ? `${entry.target_kind} ${entry.target_id}` : entry.target_kind || "–"}</span>
            {entry.target_id && <CopyButton value={entry.target_id} label="Copy object ID" className="size-6" />}
          </dd>
        </div>
        <div className="min-w-0">
          <dt className="text-muted">IP address</dt>
          <dd className="font-mono text-xs">{entry.ip || "–"}</dd>
        </div>
      </dl>

      {hasChange && (
        <div className="space-y-2">
          {changed.length > 0 ? (
            <p className="text-[13px]">
              <span className="text-muted">Changed: </span>
              <span className="font-mono">{changed.join(", ")}</span>
            </p>
          ) : (
            before !== undefined && after !== undefined && <p className="text-[13px] text-muted">No stored value changed.</p>
          )}
          <div className="grid gap-3 lg:grid-cols-2">
            <section className="min-w-0 space-y-1.5">
              <h4 className="text-xs font-medium text-muted">Before</h4>
              {before === undefined ? <Missing text="Did not exist yet." /> : <JsonView value={before} changed={set} tone="before" label="Before" />}
            </section>
            <section className="min-w-0 space-y-1.5">
              <h4 className="text-xs font-medium text-muted">After</h4>
              {after === undefined ? <Missing text="Deleted." /> : <JsonView value={after} changed={set} tone="after" label="After" />}
            </section>
          </div>
        </div>
      )}

      {Object.keys(rest).length > 0 && (
        <section className="min-w-0 space-y-1.5">
          <h4 className="text-xs font-medium text-muted">{hasChange ? "Other details" : "Details"}</h4>
          <JsonView value={rest} label="Details" />
        </section>
      )}
      {!hasChange && Object.keys(rest).length === 0 && <p className="text-[13px] text-muted">This entry has no further details.</p>}
    </div>
  );
}
