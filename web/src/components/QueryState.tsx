import type { UseQueryResult } from "@tanstack/react-query";
import { RotateCw } from "lucide-react";
import type { ReactNode } from "react";
import { toProblem } from "../lib/problem";
import { ProblemAlert } from "./ProblemAlert";
import { Button } from "./ui/button";
import { SkeletonRows } from "./ui/skeleton";

/**
 * Loading, error and empty states of a query in one place; children render the data.
 * <QueryState query={hosts} empty={<EmptyState … />}>{(list) => <HostsTable hosts={list} />}</QueryState>
 * Arrays with no entries count as empty; pass isEmpty for other shapes.
 */
export function QueryState<T>({
  query,
  empty,
  isEmpty,
  loading,
  children,
}: {
  query: UseQueryResult<T>;
  empty?: ReactNode;
  isEmpty?: (data: T) => boolean;
  loading?: ReactNode;
  children: (data: T) => ReactNode;
}) {
  if (query.isPending) return <>{loading ?? <SkeletonRows />}</>;
  if (query.isError) {
    return (
      <div className="space-y-3">
        <ProblemAlert problem={toProblem(query.error)} />
        <Button variant="secondary" size="sm" onClick={() => query.refetch()} pending={query.isFetching}>
          <RotateCw aria-hidden />
          Try again
        </Button>
      </div>
    );
  }
  const data = query.data;
  const none = isEmpty ? isEmpty(data) : Array.isArray(data) && data.length === 0;
  if (none && empty) return <>{empty}</>;
  return <>{children(data)}</>;
}
