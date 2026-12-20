import { CircleAlert, CircleCheck, TriangleAlert, X } from "lucide-react";
import { Toast as T } from "radix-ui";
import { useSyncExternalStore } from "react";

type ToastItem = { id: number; title: string; description?: string; tone: "ok" | "warn" | "danger" };

let items: ToastItem[] = [];
let nextId = 1;
const listeners = new Set<() => void>();

function emit() {
  for (const l of listeners) l();
}

/** Shows a short confirmation after an action: toast({ title: "Host saved" }). Errors stay in the page (ProblemAlert). */
export function toast(t: { title: string; description?: string; tone?: "ok" | "warn" | "danger" }): void {
  items = [...items, { id: nextId++, tone: "ok", ...t }];
  emit();
}

function remove(id: number) {
  items = items.filter((t) => t.id !== id);
  emit();
}

function subscribe(l: () => void) {
  listeners.add(l);
  return () => listeners.delete(l);
}

/** Mounted once in main.tsx. */
export function Toaster() {
  const list = useSyncExternalStore(subscribe, () => items);
  return (
    <T.Provider swipeDirection="right" duration={5000}>
      {list.map((t) => (
        <T.Root
          key={t.id}
          onOpenChange={(open) => !open && remove(t.id)}
          className="relative flex items-start gap-3 rounded-lg border border-line bg-surface p-3 pr-9 shadow-lg animate-pop-in"
        >
          {t.tone === "ok" ? (
            <CircleCheck className="mt-0.5 size-4 shrink-0 text-ok" aria-hidden />
          ) : t.tone === "warn" ? (
            <TriangleAlert className="mt-0.5 size-4 shrink-0 text-warn" aria-hidden />
          ) : (
            <CircleAlert className="mt-0.5 size-4 shrink-0 text-danger" aria-hidden />
          )}
          <div className="min-w-0">
            <T.Title className="text-sm font-medium">{t.title}</T.Title>
            {t.description && <T.Description className="mt-0.5 text-[13px] text-muted">{t.description}</T.Description>}
          </div>
          <T.Close className="absolute top-2 right-2 grid size-6 place-items-center rounded text-muted hover:bg-raised" aria-label="Dismiss">
            <X className="size-3.5" />
          </T.Close>
        </T.Root>
      ))}
      <T.Viewport className="fixed right-0 bottom-0 z-[60] flex w-full max-w-sm flex-col gap-2 p-4 outline-none" />
    </T.Provider>
  );
}
