import { Construction } from "lucide-react";
import { useMatches } from "react-router";
import { EmptyState } from "../components/EmptyState";
import { PageHeader } from "../components/PageHeader";

/** Stand-in for feature pages that later tasks build. The title comes from the route's handle. */
export function PlaceholderPage() {
  const match = useMatches().at(-1);
  const title = (match?.handle as { title?: string } | undefined)?.title ?? "Page";
  return (
    <>
      <PageHeader title={title} />
      <EmptyState icon={<Construction />} title="Not built yet" description={`The ${title.toLowerCase()} page comes in a later version of the web UI.`} />
    </>
  );
}
