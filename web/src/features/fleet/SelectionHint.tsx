// The URL side of the user's selection (selection.ts) and the hint banner of links to another instance's data.
import { Filter, Info, X } from "lucide-react";
import { useEffect, useRef } from "react";
import { useLocation, useNavigate, useNavigationType } from "react-router";
import { Button } from "../../components/ui/button";
import type { InstanceRef } from "./context";
import { pathInstance, useIsDetailPage } from "./instance";
import { useFleetInstances, useSelection } from "./lists";
import { getHint, hintShown, nextHint, setHint, setSelection, syncedSearch, useHint, useStoredSelection, withoutHint } from "./selection";

/**
 * Keeps ?instance= of the URL equal to the selection (replace, no history entry), so a reload or a shared link keeps
 * it. A link that arrives with another ?instance= does not change the selection: the URL is rewritten and that
 * instance becomes the hint ?on=. A new selection drops ?on=. Reads ?on= into the hint of the page. Drops a stored
 * selection the instance list does not know once the list is loaded. Renders nothing.
 */
export function SelectionSync() {
  const location = useLocation();
  const pop = useNavigationType() === "POP";
  const navigate = useNavigate();
  const stored = useStoredSelection();
  const fleet = useFleetInstances();
  const last = useRef(stored);

  const loaded = fleet.query.isSuccess;
  const known = stored === "all" || (fleet.isController && (stored === "local" || fleet.find(stored) !== undefined));
  useEffect(() => {
    if (loaded && !known) setSelection("all");
  }, [loaded, known]);

  useEffect(() => {
    const changed = last.current !== stored;
    last.current = stored;
    const search = syncedSearch(location.search, stored, pop, changed);
    if (search !== null) {
      navigate({ pathname: location.pathname, search, hash: location.hash }, { replace: true, state: location.state });
      return;
    }
    setHint(nextHint(location.search, location.pathname, getHint()));
  }, [location, stored, pop, navigate]);
  return null;
}

/**
 * The hint of a page a link opened for data of one instance (?on=). Under All: the page-local filter chip "Instance is
 * <name>" (the page shows only that instance, useSelection value; × removes it, the selection stays All). With another
 * instance chosen: "This is on <name>." with Show <name> and Show all (the user decides; both set the selection) and a
 * dismiss button. Nothing when the chosen instance is the hinted one, on detail pages (they name their instance) and
 * without a fleet controller.
 */
export function SelectionHint() {
  const hint = useHint();
  const sel = useSelection();
  const fleet = useFleetInstances();
  const location = useLocation();
  const navigate = useNavigate();
  const detail = useIsDetailPage();
  if (!fleet.isController || sel.pending || detail) return null;
  if (pathInstance(location.pathname) !== null) return null;
  const on = sel.hint ?? hint?.on;
  if (!on) return null;
  const name = fleet.nameOf(on === "local" ? null : on);
  const dismiss = () => {
    setHint(null);
    navigate({ pathname: location.pathname, search: withoutHint(location.search), hash: location.hash }, { replace: true, state: location.state });
  };
  if (sel.hint !== null) {
    return (
      <div className="mb-4 flex flex-wrap items-center gap-2 text-[13px]">
        <span className="inline-flex items-center gap-1 rounded-full border border-accent/40 bg-accent-soft py-0.5 pr-1 pl-2.5">
          <Filter className="size-3.5 text-accent" aria-hidden />
          Instance is <span className="font-medium">{name}</span>
          <button type="button" onClick={dismiss} className="rounded-full p-0.5 text-muted hover:bg-raised hover:text-ink" aria-label={`Remove the filter Instance is ${name}`}>
            <X className="size-3.5" aria-hidden />
          </button>
        </span>
        <span className="text-muted">Only this page is narrowed; the instance selection stays All.</span>
      </div>
    );
  }
  const known = (id: string) => id === "local" || fleet.find(id) !== undefined;
  if (!hintShown(on, sel.chosen, known)) return null;
  return (
    <div role="status" className="mb-4 flex flex-wrap items-center gap-x-3 gap-y-2 rounded-lg border border-accent/40 bg-accent-soft px-3.5 py-2.5 text-[13px]">
      <Info className="size-4 shrink-0 text-accent" aria-hidden />
      <span className="min-w-0">
        This is on <span className="font-medium">{name}</span>.
      </span>
      <span className="flex flex-wrap items-center gap-2">
        <Button size="sm" variant="secondary" onClick={() => setSelection(on)}>
          Show {name}
        </Button>
        <Button size="sm" variant="ghost" onClick={() => setSelection("all")}>
          Show all
        </Button>
      </span>
      <button type="button" onClick={dismiss} className="ml-auto rounded p-1 text-muted hover:bg-raised hover:text-ink" aria-label="Dismiss">
        <X className="size-4" aria-hidden />
      </button>
    </div>
  );
}

/**
 * Explicit switch of the selection to one instance (null = this instance), for a row of an instance table whose page
 * shows one instance only when it is selected (its rules, its settings). It says that it switches; links never do.
 * label: the visible text (default "Switch to <name>").
 */
export function SwitchInstanceButton({ instance, label, className }: { instance: InstanceRef; label?: string; className?: string }) {
  const fleet = useFleetInstances();
  const name = fleet.nameOf(instance);
  return (
    <button
      type="button"
      onClick={() => setSelection(instance ?? "local")}
      className={className ?? "text-[13px] font-medium text-accent hover:underline"}
      aria-label={`Switch the instance selection to ${name}`}
    >
      {label ?? `Switch to ${name}`}
    </button>
  );
}
