import { ArrowLeft, SearchX } from "lucide-react";
import { Link, useParams } from "react-router";
import { ApiError } from "../../api/client";
import { ConfirmDialog } from "../../components/ConfirmDialog";
import { EmptyState } from "../../components/EmptyState";
import { PageHeader } from "../../components/PageHeader";
import { ProblemAlert } from "../../components/ProblemAlert";
import { QueryState } from "../../components/QueryState";
import { Button } from "../../components/ui/button";
import { toast } from "../../components/ui/toast";
import { formatDateTime } from "../../lib/format";
import { toProblem } from "../../lib/problem";
import { useCan } from "../auth/useMe";
import { useInstancePath, useListPath } from "../fleet/instance";
import { isActive, useBuild, useCancelBuild, type Build } from "./api";
import { BuildLog } from "./BuildLog";
import { BuildStatusBadge } from "./BuildStatusBadge";
import { targetPath } from "./BuildsPage";

function Fact({
  label,
  children,
}: {
  label: string;
  children: React.ReactNode;
}) {
  return (
    <div>
      <dt className="text-[13px] text-muted">{label}</dt>
      <dd className="text-sm break-words">{children}</dd>
    </div>
  );
}

function Detail({ b }: { b: Build }) {
  const can = useCan();
  const path = useInstancePath();
  const cancel = useCancelBuild();
  const family = b.target.kind === "app" ? "apps" : "sites";
  const canCancel =
    isActive(b) &&
    can(
      `${family}:deploy`,
      b.target.kind === "app" ? "app" : "site",
      b.target.id,
    );
  return (
    <>
      <PageHeader
        title={`Build ${b.number} of ${b.target.name || "a deleted target"}`}
        description={b.commit.subject || undefined}
        actions={
          canCancel && (
            <ConfirmDialog
              trigger={<Button variant="secondary">Cancel build</Button>}
              title="Cancel this build?"
              description="The live version stays."
              confirmLabel="Cancel build"
              destructive
              pending={cancel.isPending}
              problem={cancel.error ? toProblem(cancel.error) : null}
              onOpenChange={(o) => !o && cancel.reset()}
              onConfirm={async () => {
                await cancel.mutateAsync(b.id);
                toast({ title: "Build cancelled" });
              }}
            />
          )
        }
      />
      <dl className="mb-5 grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <Fact label="Status">
          <BuildStatusBadge status={b.status} stage={b.stage} />
          {isActive(b) && b.stage && (
            <span className="ml-1.5 text-[13px] text-muted">{b.stage}</span>
          )}
        </Fact>
        <Fact label="Branch">
          <span className="font-mono text-[13px]">{b.branch}</span>
          {b.preview_slug && (
            <span className="ml-1.5 text-muted">(preview)</span>
          )}
        </Fact>
        <Fact label="Commit">
          <span className="font-mono text-[13px]">
            {b.commit.sha.slice(0, 12) || "–"}
          </span>
          {b.commit.author && (
            <span className="text-muted"> by {b.commit.author}</span>
          )}
        </Fact>
        <Fact label="Started by">{b.created_by || "–"}</Fact>
        <Fact label="Queued">
          {b.queued_at ? formatDateTime(b.queued_at) : "–"}
        </Fact>
        <Fact label="Started">
          {b.started_at ? formatDateTime(b.started_at) : "–"}
        </Fact>
        <Fact label="Finished">
          {b.finished_at ? formatDateTime(b.finished_at) : "–"}
        </Fact>
        <Fact label="Target">
          {b.target.name ? (
            <Link to={path(targetPath(b))} className="text-accent hover:underline">
              {b.target.name}
            </Link>
          ) : (
            "deleted"
          )}
        </Fact>
      </dl>
      {b.error && (
        <ProblemAlert
          problem={{ status: 0, code: "build_failed", detail: b.error }}
        />
      )}
      <BuildLog buildId={b.id} label={`build-${b.number}`} />
    </>
  );
}

/** One build: facts and the live log. */
export function BuildDetailPage() {
  const { id = "" } = useParams();
  const listPath = useListPath();
  const build = useBuild(id);
  if (build.error instanceof ApiError && build.error.status === 404) {
    return (
      <EmptyState
        icon={<SearchX />}
        title="Build not found"
        description="It may have been deleted with its source."
        action={
          <Button asChild variant="secondary">
            <Link to={listPath("/builds")}>Back to builds</Link>
          </Button>
        }
      />
    );
  }
  return (
    <>
      <Link
        to={listPath("/builds")}
        className="mb-3 inline-flex items-center gap-1.5 rounded text-sm text-muted hover:text-ink"
      >
        <ArrowLeft className="size-4" aria-hidden />
        Builds
      </Link>
      <QueryState query={build}>
        {(b) => <Detail key={b.id} b={b} />}
      </QueryState>
    </>
  );
}
