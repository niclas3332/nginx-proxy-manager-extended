import type { LucideIcon } from "lucide-react";
import type { ReactNode } from "react";

export type Tone = "danger" | "warn" | "accent";

/**
 * One row of "Needs attention": what, why, an optional error text, a link to act on it and (fix) an action that
 * fixes it right there, e.g. "Renew now".
 */
export type Attention = { key: string; tone: Tone; icon: LucideIcon; title: string; detail?: ReactNode; code?: string; to: string; action: string; fix?: ReactNode };
