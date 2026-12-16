import { useQuery } from "@tanstack/react-query";
import { createBrowserRouter } from "react-router";
import { api, unwrap } from "./api/client";
import { qk } from "./api/keys";

// Placeholder until the app shell exists: shows that the UI loads and reaches the API.
function Placeholder() {
  const version = useQuery({
    queryKey: qk.version,
    queryFn: async () => unwrap(await api.GET("/api/v1/system/version")),
  });
  return (
    <main className="mx-auto max-w-xl p-8 font-sans">
      <h1 className="text-2xl font-semibold">npme</h1>
      <p className="mt-2 text-sm text-gray-600 dark:text-gray-400">
        {version.isPending && "Loading version…"}
        {version.isError && `API error: ${version.error.message}`}
        {version.data && `Version ${version.data.version} (${version.data.commit})`}
      </p>
    </main>
  );
}

export const router = createBrowserRouter([{ path: "/", Component: Placeholder }]);
