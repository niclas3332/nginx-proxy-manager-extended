import { Monitor, Moon, Sun } from "lucide-react";
import { ToggleGroup } from "radix-ui";
import { useSyncExternalStore } from "react";
import { cn } from "../lib/cn";

export type Theme = "system" | "light" | "dark";

// The theme preference is the only thing the UI keeps in localStorage.
const storageKey = "npme-theme";
const listeners = new Set<() => void>();

function readTheme(): Theme {
  try {
    const v = localStorage.getItem(storageKey);
    return v === "light" || v === "dark" ? v : "system";
  } catch {
    return "system";
  }
}

let current: Theme = typeof window === "undefined" ? "system" : readTheme();

// One listener for the whole app: follows system changes while the theme is "system".
const systemDark = typeof window === "undefined" ? null : window.matchMedia("(prefers-color-scheme: dark)");
systemDark?.addEventListener("change", () => {
  if (current === "system") applyTheme();
});

/**
 * Sets "dark" or "light" on <html> for the current theme (Tailwind dark: variant and the color-scheme of the tokens).
 * Called once in main.tsx before the first render; before that, styles.css follows the system preference.
 */
export function applyTheme(): void {
  const dark = current === "dark" || (current === "system" && systemDark?.matches === true);
  document.documentElement.classList.toggle("dark", dark);
  document.documentElement.classList.toggle("light", !dark);
}

export function setTheme(t: Theme): void {
  current = t;
  try {
    if (t === "system") localStorage.removeItem(storageKey);
    else localStorage.setItem(storageKey, t);
  } catch {
    // Storage blocked: the choice lasts until reload.
  }
  applyTheme();
  for (const l of listeners) l();
}

export function useTheme(): Theme {
  return useSyncExternalStore(
    (l) => {
      listeners.add(l);
      return () => listeners.delete(l);
    },
    () => current,
  );
}

export const themeOptions: { value: Theme; label: string; icon: typeof Sun }[] = [
  { value: "system", label: "System", icon: Monitor },
  { value: "light", label: "Light", icon: Sun },
  { value: "dark", label: "Dark", icon: Moon },
];

/** Three-way switch System / Light / Dark (login page; the app shell has it in the user menu). */
export function ThemeToggle({ className }: { className?: string }) {
  const theme = useTheme();
  return (
    <ToggleGroup.Root
      type="single"
      value={theme}
      onValueChange={(v) => v && setTheme(v as Theme)}
      aria-label="Color theme"
      className={cn("inline-flex rounded-lg border border-line bg-surface p-0.5", className)}
    >
      {themeOptions.map(({ value, label, icon: Icon }) => (
        <ToggleGroup.Item
          key={value}
          value={value}
          aria-label={label}
          title={label}
          className="grid size-7 place-items-center rounded-md text-muted hover:text-ink data-[state=on]:bg-raised data-[state=on]:text-ink"
        >
          <Icon className="size-3.5" aria-hidden />
        </ToggleGroup.Item>
      ))}
    </ToggleGroup.Root>
  );
}
