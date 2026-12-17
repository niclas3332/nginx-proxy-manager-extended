import { useQuery } from "@tanstack/react-query";
import { useState } from "react";
import { qk } from "../../api/keys";
import { Button } from "../../components/ui/button";
import { toast } from "../../components/ui/toast";
import { formatDateTime } from "../../lib/format";
import { toProblem } from "../../lib/problem";
import {
  currentEndpoint,
  isPermissionDenied,
  pushSupported,
  sha256Hex,
  subscribeBrowser,
  unsubscribeBrowser,
} from "../../lib/webpush";
import { useAdminDomain } from "../auth/useAdminDomain";
import {
  addPushSubscription,
  deletePushSubscription,
  useWebPushInfo,
  type NotifyChannel,
} from "./api";

/** Subscribed browsers of a Web Push channel, with subscribe and remove. Endpoints never reach the UI, only their hash. */
export function WebPushDevices({
  channel,
  write,
}: {
  channel: NotifyChannel;
  write: boolean;
}) {
  const supported = pushSupported();
  const info = useWebPushInfo(true);
  const available = info.data?.available === true;
  const adminDomain = useAdminDomain(info.data?.available === false);
  // The browser keeps its own subscription; its endpoint hash tells which row belongs to this browser.
  const own = useQuery({
    queryKey: [...qk.webPush, "this-browser"],
    enabled: supported,
    queryFn: async () => {
      const endpoint = await currentEndpoint();
      return endpoint ? sha256Hex(endpoint) : null;
    },
  });
  const [busy, setBusy] = useState(false);
  const [blocked, setBlocked] = useState(false);
  const subs = channel.subscriptions ?? [];
  const mine = subs.find((s) => s.endpoint_hash === own.data);

  const run = async (fn: () => Promise<void>) => {
    setBusy(true);
    setBlocked(false);
    try {
      await fn();
    } catch (e) {
      if (isPermissionDenied(e)) setBlocked(true);
      else
        toast({
          title: "Not saved",
          description: toProblem(e).detail,
          tone: "danger",
        });
    } finally {
      if (supported) await own.refetch();
      setBusy(false);
    }
  };

  const subscribe = () =>
    run(async () => {
      const sub = await subscribeBrowser(info.data?.public_key ?? "");
      try {
        await addPushSubscription(channel.id, sub);
      } catch (e) {
        // No orphan push subscription in the browser when the server did not store it. A subscription the
        // browser already had before (same endpoint hash, maybe used by another channel) stays.
        if ((await sha256Hex(sub.endpoint)) !== own.data) {
          await unsubscribeBrowser().catch(() => undefined);
        }
        throw e;
      }
      toast({ title: "This browser is subscribed", description: channel.name });
    });

  const remove = (id: string, isThisBrowser: boolean) =>
    run(async () => {
      await deletePushSubscription(channel.id, id);
      if (isThisBrowser) await unsubscribeBrowser();
    });

  return (
    <div className="mt-1 space-y-1.5 text-xs text-muted">
      {subs.length === 0 && <p>No browser subscribed yet.</p>}
      {subs.map((s) => (
        <div key={s.id} className="flex flex-wrap items-center gap-x-2 gap-y-1">
          <p className="min-w-0 truncate">
            {s.label} ({s.endpoint_host}), added {formatDateTime(s.created_at)},{" "}
            {s.last_success_at
              ? `last delivery ${formatDateTime(s.last_success_at)}`
              : "nothing delivered yet"}
          </p>
          {write && (
            <Button
              variant="ghost"
              size="sm"
              disabled={busy}
              aria-label={`Remove ${s.label}`}
              onClick={() => void remove(s.id, s.id === mine?.id)}
            >
              Remove
            </Button>
          )}
        </div>
      ))}
      {write && available && supported && (
        <div className="flex flex-wrap items-center gap-2">
          {mine ? (
            <>
              <span className="font-medium text-ok">
                This browser is subscribed
              </span>
              <Button
                variant="secondary"
                size="sm"
                disabled={busy}
                onClick={() => void remove(mine.id, true)}
              >
                Unsubscribe
              </Button>
            </>
          ) : (
            <Button
              variant="secondary"
              size="sm"
              disabled={busy}
              onClick={() => void subscribe()}
            >
              Subscribe this browser
            </Button>
          )}
        </div>
      )}
      {blocked && (
        <p className="text-danger">
          Notifications are blocked for this site in your browser settings.
        </p>
      )}
      {info.data && !available && (
        <p>
          Web Push works only on your admin domain. Open npme there to subscribe
          this browser.
          {adminDomain && (
            <>
              {" "}
              <a
                className="font-medium text-accent underline"
                href={`https://${adminDomain}/notifications`}
              >
                {adminDomain}/notifications
              </a>
            </>
          )}
        </p>
      )}
      {info.data && available && !supported && (
        <p>
          This browser cannot receive Web Push here. On iPhone and iPad, add
          npme to the home screen first.
        </p>
      )}
    </div>
  );
}
