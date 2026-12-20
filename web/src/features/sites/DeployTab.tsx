import { Link } from "react-router";
import { CodeBlock } from "../../components/CodeBlock";
import { shellQuote } from "../../lib/shell";
import { Card, CardContent, CardHeader } from "../../components/ui/card";
import { useCan } from "../auth/useMe";
import { useInstance } from "../fleet/instance";
import { useFleetInstances } from "../fleet/lists";
import type { Site } from "./api";
import { WorkflowCard } from "./WorkflowCard";

const image = "ghcr.io/niclas3332/nginx-proxy-manager-extended";

/** "From your computer": the npme deploy command (run from the npme image) for this site. */
function CommandCard({ site }: { site: Site }) {
  const can = useCan();
  const inst = useInstance();
  const fleet = useFleetInstances();
  // On another instance the command goes through this controller (--instance); its token needs the deploy scope on all sites.
  const instName = inst === null ? null : (fleet.find(inst)?.name ?? inst);
  const command = [
    "export NPME_TOKEN=<deploy token>",
    `docker run --rm -e NPME_TOKEN -v "$PWD/dist:/dist:ro" ${image} \\`,
    `  deploy --url ${shellQuote(window.location.origin)}${instName === null ? "" : ` --instance ${shellQuote(instName)}`} --site ${shellQuote(site.name)} /dist`,
  ].join("\n");
  return (
    <Card>
      <CardHeader title="From your computer" description="Upload a build folder with the npme deploy command. It runs from the npme image on any machine with Docker." />
      <CardContent className="space-y-3">
        <CodeBlock text={command} copy />
        <ul className="list-disc space-y-1 pl-5 text-[13px] text-muted">
          <li>
            {instName === null ? (
              <>
                The token needs the preset <span className="text-ink">Deploy one site</span> for {site.name}.{" "}
              </>
            ) : (
              <>
                The token belongs to this controller and needs <span className="font-mono">sites:deploy</span> on all resources; a token limited to one site cannot deploy to {instName}.{" "}
              </>
            )}
            {can("tokens:write", "*") && instName === null && (
              <Link to="/tokens" className="text-accent hover:underline">
                Create a token
              </Link>
            )}
          </li>
          <li>Add --no-activate to upload without making the version live, and --label to name it.</li>
          <li>On port 8081 with its self-signed certificate, add --fingerprint with the SHA-256 fingerprint from the npme log.</li>
        </ul>
      </CardContent>
    </Card>
  );
}

/** Deploy tab: the CLI command and the GitHub Actions workflow (push or pull). */
export function DeployTab({ site }: { site: Site }) {
  return (
    <div className="space-y-6">
      <CommandCard site={site} />
      <WorkflowCard site={site} />
    </div>
  );
}
