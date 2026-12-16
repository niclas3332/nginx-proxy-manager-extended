import { LoaderCircle } from "lucide-react";
import { Slot } from "radix-ui";
import type { ComponentProps } from "react";
import { cn } from "../../lib/cn";

const variants = {
  primary: "bg-accent text-accent-ink hover:bg-accent/90 border border-transparent",
  secondary: "bg-surface text-ink border border-line hover:bg-raised",
  ghost: "text-ink hover:bg-raised border border-transparent",
  destructive: "bg-danger text-white dark:text-canvas hover:bg-danger/90 border border-transparent",
};

const sizes = {
  sm: "h-8 px-2.5 text-[13px] gap-1.5",
  md: "h-9 px-3.5 text-sm gap-2",
  icon: "size-9 justify-center",
};

export type ButtonProps = ComponentProps<"button"> & {
  variant?: keyof typeof variants;
  size?: keyof typeof sizes;
  /** Shows a spinner and disables the button. */
  pending?: boolean;
  /** Renders the child element (e.g. a <Link>) with button styles. */
  asChild?: boolean;
};

/**
 * <Button>Save changes</Button>  <Button variant="destructive" pending={del.isPending}>Delete</Button>
 * <Button asChild variant="secondary"><Link to="/hosts/new">Add host</Link></Button>
 */
export function Button({ variant = "primary", size = "md", pending, asChild, className, disabled, children, ...props }: ButtonProps) {
  const cls = cn(
    "inline-flex shrink-0 items-center rounded-md font-medium whitespace-nowrap transition-colors select-none",
    "disabled:pointer-events-none disabled:opacity-50 [&_svg]:size-4 [&_svg]:shrink-0",
    variants[variant],
    sizes[size],
    className,
  );
  if (asChild) {
    return (
      <Slot.Root className={cls} {...props}>
        {children}
      </Slot.Root>
    );
  }
  return (
    <button type="button" className={cls} disabled={disabled || pending} aria-busy={pending || undefined} {...props}>
      {pending && <LoaderCircle className="animate-spin" aria-hidden />}
      {children}
    </button>
  );
}
