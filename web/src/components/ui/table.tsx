import type { ComponentProps } from "react";
import { cn } from "../../lib/cn";

/**
 * Dense data table; scrolls sideways on narrow screens.
 * <Table><THead><TR><TH>Name</TH></TR></THead><TBody><TR><TD>…</TD></TR></TBody></Table>
 * Rows that open something contain a <Link> or <button> (keyboard reachable), not an onClick on <tr>.
 */
export function Table({ className, ...props }: ComponentProps<"table">) {
  return (
    <div className="overflow-x-auto rounded-xl border border-line bg-surface">
      <table className={cn("w-full border-collapse text-sm", className)} {...props} />
    </div>
  );
}

export function THead(props: ComponentProps<"thead">) {
  return <thead className="border-b border-line bg-raised/50 text-left" {...props} />;
}

export function TBody({ className, ...props }: ComponentProps<"tbody">) {
  return <tbody className={cn("divide-y divide-line", className)} {...props} />;
}

export function TR({ className, ...props }: ComponentProps<"tr">) {
  return <tr className={cn("hover:bg-raised/40", className)} {...props} />;
}

export function TH({ className, ...props }: ComponentProps<"th">) {
  return <th className={cn("px-3 py-2 text-xs font-medium whitespace-nowrap text-muted", className)} {...props} />;
}

export function TD({ className, ...props }: ComponentProps<"td">) {
  return <td className={cn("px-3 py-2.5 align-middle", className)} {...props} />;
}
