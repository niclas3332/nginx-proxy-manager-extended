import { useState } from "react";
import { CodeBlock } from "../../components/CodeBlock";
import { providerName, providerOf, webhookSteps } from "./model";
import { SecretOnce } from "./SecretOnce";

/**
 * Webhook URL and (once) its secret with the steps for the provider of the repository.
 * secret = "" after the user confirmed or when no new secret was issued.
 */
export function WebhookCard({ repoUrl, urls, secret, urlPath }: { repoUrl: string; urls: string[]; secret?: string; urlPath?: string }) {
  const [shown, setShown] = useState(!!secret);
  const provider = providerOf(repoUrl);
  return (
    <div className="space-y-3">
      {urls.length === 0 ? (
        <p className="rounded-lg border border-warn/40 bg-warn-soft px-3.5 py-2.5 text-[13px]">
          No enabled host has a deploy endpoint yet, so the webhook has no public address. Turn on “Deploy endpoint” on a host with a certificate
          {urlPath ? (
            <>
              ; the webhook path is <span className="font-mono">{urlPath}</span>.
            </>
          ) : (
            "."
          )}{" "}
          Until then npme polls the repository.
        </p>
      ) : (
        <div className="space-y-1.5">
          <p className="text-sm font-medium">Webhook URL</p>
          {urls.map((u) => (
            <CodeBlock key={u} text={u} copy />
          ))}
        </div>
      )}
      {secret && shown && <SecretOnce label="Webhook secret" secret={secret} onDone={() => setShown(false)} />}
      {secret && !shown && <p className="text-[13px] text-muted">The secret is hidden now. Use “Rotate webhook secret” if you lost it.</p>}
      <div>
        <p className="mb-1 text-sm font-medium">Add it at {providerName[provider]}</p>
        <ol className="list-decimal space-y-0.5 pl-5 text-[13px] text-muted">
          {webhookSteps(provider).map((s) => (
            <li key={s}>{s}</li>
          ))}
        </ol>
      </div>
    </div>
  );
}
