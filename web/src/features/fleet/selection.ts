// The instance selection of the user (owner UX round 2026-12-21, item 28: "Der User entscheidet die Instanz").
//
// A small module store: All, local (this instance) or an instance ID. Only explicit controls set it (the instance
// selector of the sidebar and the mobile header, the instance tabs of a list page). It starts with ?instance= of the
// first URL, so a reload or a shared link keeps the selection; after that, following a link never changes it. The URL
// carries the store's value (?instance=, absent = All; SelectionSync writes it with replace).
//
// A link to data of one instance does not switch the selection: it carries the hint ?on=<id|local>. The page shows
// SelectionHint ("This is on <name>. Show <name> · Show all") while the selection does not include that instance.
import { useSyncExternalStore } from "react";

/** Value of the instance selector: all, local (this instance) or an instance ID. */
export type Selection = "all" | "local" | (string & {});

/** The instance a link pointed at (on: "local" or an ID) and the page path it arrived on. */
export type Hint = { on: string; path: string };

/** URL parameter of the selection. */
export const SELECTION_PARAM = "instance";
/** URL parameter of the hint. */
export const HINT_PARAM = "on";

/** The selection of a URL search: ?instance=, absent or empty = all. */
export function selectionOfSearch(search: string): Selection {
  const v = new URLSearchParams(search).get(SELECTION_PARAM);
  return v ? v : "all";
}

let selection: Selection = typeof window === "undefined" ? "all" : selectionOfSearch(window.location.search);
let hint: Hint | null = null;
const listeners = new Set<() => void>();

function emit() {
  for (const l of listeners) l();
}

export function subscribeSelection(l: () => void): () => void {
  listeners.add(l);
  return () => listeners.delete(l);
}

export function getSelection(): Selection {
  return selection;
}

/** Sets the selection (explicit controls only). A new selection drops the hint: the user decided. */
export function setSelection(v: Selection): void {
  if (v === selection) return;
  selection = v;
  hint = null;
  emit();
}

export function getHint(): Hint | null {
  return hint;
}

export function setHint(h: Hint | null): void {
  if (h === hint || (h && hint && h.on === hint.on && h.path === hint.path)) return;
  hint = h;
  emit();
}

/** The stored selection (not validated against the instance list; useSelection does that). */
export function useStoredSelection(): Selection {
  return useSyncExternalStore(subscribeSelection, getSelection, getSelection);
}

/** The hint of the current page, null without one. */
export function useHint(): Hint | null {
  return useSyncExternalStore(subscribeSelection, getHint, getHint);
}

/** path with its query changed by edit; a #hash stays at the end. */
function editQuery(path: string, edit: (q: URLSearchParams) => void): string {
  const i = path.indexOf("#");
  const base = i < 0 ? path : path.slice(0, i);
  const hash = i < 0 ? "" : path.slice(i);
  const j = base.indexOf("?");
  const pathname = j < 0 ? base : base.slice(0, j);
  const q = new URLSearchParams(j < 0 ? "" : base.slice(j + 1));
  edit(q);
  const s = q.toString();
  return `${pathname}${s ? `?${s}` : ""}${hash}`;
}

/** path with ?on=<on> before a #hash; on undefined, empty or "all" = path unchanged. */
export function withHint(path: string, on: string | undefined): string {
  if (on === undefined || on === "all" || on === "") return path;
  return editQuery(path, (q) => q.set(HINT_PARAM, on));
}

/** path with ?instance= of the selection (all = without) before a #hash. */
export function withSelectionParam(path: string, sel: Selection): string {
  return editQuery(path, (q) => (sel === "all" ? q.delete(SELECTION_PARAM) : q.set(SELECTION_PARAM, sel)));
}

/**
 * The search the URL must have for the selection sel, or null when it already has it. ?instance= is set to sel (all
 * = removed). A different ?instance= that arrived by a link (pop false) becomes the hint ?on= (unless the URL has one);
 * after back/forward (pop true) it is only rewritten. dropHint removes ?on= (the user changed the selection).
 */
export function syncedSearch(search: string, sel: Selection, pop: boolean, dropHint = false): string | null {
  const q = new URLSearchParams(search);
  const raw = q.get(SELECTION_PARAM) ?? "";
  const inURL: Selection = raw === "" ? "all" : raw;
  let changed = false;
  if (inURL !== sel) {
    if (!pop && inURL !== "all" && !q.has(HINT_PARAM)) q.set(HINT_PARAM, inURL);
    if (sel === "all") q.delete(SELECTION_PARAM);
    else q.set(SELECTION_PARAM, sel);
    changed = true;
  }
  if (dropHint && q.has(HINT_PARAM)) {
    q.delete(HINT_PARAM);
    changed = true;
  }
  if (!changed) return null;
  const s = q.toString();
  return s ? `?${s}` : "";
}

/** The search without ?on=. */
export function withoutHint(search: string): string {
  const q = new URLSearchParams(search);
  q.delete(HINT_PARAM);
  const s = q.toString();
  return s ? `?${s}` : "";
}

/**
 * The hint of a page after a navigation: ?on= of the URL; without one the previous hint stays while the page path is
 * the same (a page that rewrites its URL may drop ?on=), else none.
 */
export function nextHint(search: string, pathname: string, prev: Hint | null): Hint | null {
  const on = new URLSearchParams(search).get(HINT_PARAM);
  if (on) return { on, path: pathname };
  return prev && prev.path === pathname ? prev : null;
}

/**
 * Whether the hint on shows its banner under the selection sel: not under All (All includes every instance), not when
 * the selection is that instance, and only for an instance the selector knows (known).
 */
export function hintShown(on: string, sel: Selection, known: (on: string) => boolean): boolean {
  return sel !== "all" && on !== sel && known(on);
}

/**
 * The selection a page view works on. Under All a hint of this page (?on=, hint.path = pathname) for a known instance
 * narrows the view to that instance: a page-local filter ("Instance is <name>", SelectionHint), never the chosen
 * selection. Otherwise the chosen selection.
 */
export function viewSelection(chosen: Selection, h: Hint | null, pathname: string, known: (on: string) => boolean): Selection {
  if (chosen === "all" && h && h.path === pathname && known(h.on)) return h.on;
  return chosen;
}

/**
 * The list page of the section of a /i/<id>/… detail page: /i/b/hosts/1 → /hosts, /i/b/uptime/monitors/2 → /uptime;
 * the setup wizard has no list (→ /). Other paths: null.
 */
export function sectionPath(pathname: string): string | null {
  const m = /^\/i\/[^/]+\/([^/?#]+)/.exec(pathname);
  if (!m) return null;
  return m[1] === "wizard" ? "/" : `/${m[1]}`;
}

/** Test helper: resets the store. */
export function resetSelectionStore(v: Selection = "all"): void {
  selection = v;
  hint = null;
  emit();
}
