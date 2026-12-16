import { CircleAlert, RefreshCw, SearchX } from "lucide-react";
import { useEffect, type ReactNode } from "react";
import { isRouteErrorResponse, Link, useRouteError } from "react-router";
import { isChunkLoadError } from "../lib/errors";
import { Button } from "./ui/button";

function Message({ icon, title, text, children }: { icon: ReactNode; title: string; text: string; children: ReactNode }) {
  return (
    <div className="mx-auto flex max-w-md flex-col items-center py-16 text-center">
      <div className="mb-4 grid size-11 place-items-center rounded-full bg-raised text-muted [&_svg]:size-5">{icon}</div>
      <h1 className="text-lg font-semibold">{title}</h1>
      <p className="mt-1.5 text-sm text-muted">{text}</p>
      <div className="mt-5 flex gap-2">{children}</div>
    </div>
  );
}

/** errorElement of every route. A failed chunk load (npme was updated while the tab was open) asks for a reload. */
export function RouteError() {
  const error = useRouteError();
  if (isChunkLoadError(error)) {
    return (
      <Message
        icon={<RefreshCw />}
        title="A new version is available, or the connection dropped."
        text="Part of this page could not be loaded. Reload to get the current version of npme."
      >
        <Button onClick={() => window.location.reload()}>
          <RefreshCw aria-hidden />
          Reload
        </Button>
      </Message>
    );
  }
  if (isRouteErrorResponse(error) && error.status === 404) return <NotFoundPage />;
  const text = error instanceof Error ? error.message : "The page failed to render.";
  return (
    <Message icon={<CircleAlert />} title="This page failed to load" text={text}>
      <Button variant="secondary" onClick={() => window.location.reload()}>
        Reload
      </Button>
      <Button asChild>
        <Link to="/">Go to dashboard</Link>
      </Button>
    </Message>
  );
}

/** Unknown routes. */
export function NotFoundPage() {
  useEffect(() => {
    document.title = "Page not found – npme";
  }, []);
  return (
    <Message icon={<SearchX />} title="Page not found" text="This address does not match any page in npme.">
      <Button asChild>
        <Link to="/">Go to dashboard</Link>
      </Button>
    </Message>
  );
}
