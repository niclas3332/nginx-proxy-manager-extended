import type { ReactNode } from "react";

/**
 * Shown when a list has no entries: what the list is for, and the action that fills it.
 * <EmptyState icon={<Globe />} title="No hosts yet" description="A host tells nginx where to send requests for a domain."
 *   action={<Button asChild><Link to="/hosts/new">Add host</Link></Button>} />
 */
export function EmptyState({ icon, title, description, action }: { icon?: ReactNode; title: string; description?: ReactNode; action?: ReactNode }) {
  return (
    <div className="flex flex-col items-center rounded-xl border border-dashed border-line px-6 py-12 text-center">
      {icon && <div className="mb-3 grid size-10 place-items-center rounded-full bg-raised text-muted [&_svg]:size-5">{icon}</div>}
      <h2 className="text-[15px] font-semibold">{title}</h2>
      {description && <p className="mt-1 max-w-md text-sm text-muted">{description}</p>}
      {action && <div className="mt-4">{action}</div>}
    </div>
  );
}
