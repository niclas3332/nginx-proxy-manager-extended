import { useQuery } from "@tanstack/react-query";
import { useState } from "react";
import { qk } from "../../api/keys";
import { ConfirmDialog } from "../../components/ConfirmDialog";
import { Button } from "../../components/ui/button";
import { toast } from "../../components/ui/toast";
import { formatDateTime } from "../../lib/format";
import { toProblem } from "../../lib/problem";
import {
  currentEndpoint,
  isPermissionDenied,
  isPermissionDismissed,
  pushSupported,
  sha256Hex,
  subscribeBrowser,
  unsubscribeBrowser,
} from "../../lib/webpush";
import { useAdminDomain } from "../auth/useAdminDomain";
import { useInstance } from "../fleet/instance";
import { useFleetInstances } from "../fleet/lists";
import {
  addPushSubscription,
  deletePushSubscription,
  useChannels,
  useWebPushInfo,
  type NotifyChannel,
} from "./api";

/**
 * Subscribed browsers of a Web Push channel of another fleet instance: the list with Remove (through the controller).
 * Subscribing works only on that instance's own admin domain: the browser's push subscription belongs to the service
 * worker of the page's origin and the VAPID key of the instance that sends.
 */
function RemoteWebPushDevices({ channel, write }: { channel: NotifyChannel; write: boolean }) {
  const inst = useInstance();
  const fleet = useFleetInstances();
  const [busy, setBusy] = useState(false);
  const subs = channel.subscriptions ?? [];
  const remove = async (id: string) => {
    setBusy(true);
    try {
      await deletePushSubscription(channel.id, id, inst);
    } catch (e) {
      toast({ title: "Not removed", description: toProblem(e).detail, tone: "danger" });
    } finally {
      setBusy(false);
    }
  };
  return (
    <div className="mt-1 space-y-1.5 text-xs text-muted">
      {subs.length === 0 && <p>No browser subscribed yet.</p>}
      {subs.map((s) => (
        <div key={s.id} className="flex flex-wrap items-center gap-x-2 gap-y-1">
          <p className="min-w-0 truncate">
            {s.label} ({s.endpoint_host}), added {formatDateTime(s.created_at)},{" "}
            {s.last_success_at ? `last delivery ${formatDateTime(s.last_success_at)}` : "nothing delivered yet"}
          </p>
          {write && (
            <Button variant="ghost" size="sm" disabled={busy} aria-label={`Remove ${s.label}`} onClick={() => void remove(s.id)}>
              Remove
            </Button>
          )}
        </div>
      ))}
      <p>A browser subscribes on the admin domain of {fleet.nameOf(inst)} itself.</p>
    </div>
  );
}

/** Subscribed browsers of a Web Push channel, with subscribe and remove. Endpoints never reach the UI, only their hash. */
export function WebPushDevices(props: { channel: NotifyChannel; write: boolean }) {
  return useInstance() === null ? <LocalWebPushDevices {...props} /> : <RemoteWebPushDevices {...props} />;
}

function LocalWebPushDevices({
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
  const channels = useChannels();
  const [busy, setBusy] = useState(false);
  const [permission, setPermission] = useState<"denied" | "dismissed" | null>(
    null,
  );
  // The channel that has this browser now, and the browser's endpoint hash read at that moment.
  const [moveFrom, setMoveFrom] = useState<{ channel: NotifyChannel; before: string | null } | null>(null);
  const subs = channel.subscriptions ?? [];
  const mine = subs.find((s) => s.endpoint_hash === own.data);
  // A browser belongs to one push channel: the channel that has this browser now, if it is another one.
  const elsewhereOf = (
    hash: string | null | undefined,
    list = channels.data,
  ) =>
    hash
      ? list?.find(
          (c) =>
            c.id !== channel.id &&
            (c.subscriptions ?? []).some((s) => s.endpoint_hash === hash),
        )
      : undefined;
  const elsewhere = mine ? undefined : elsewhereOf(own.data);

  const run = async (fn: () => Promise<void>) => {
    setBusy(true);
    setPermission(null);
    try {
      await fn();
    } catch (e) {
      if (isPermissionDenied(e)) setPermission("denied");
      else if (isPermissionDismissed(e)) setPermission("dismissed");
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

  // before = endpoint hash of the browser's subscription before subscribing (null: none).
  const subscribe = (before: string | null) =>
    run(async () => {
      const sub = await subscribeBrowser(info.data?.public_key ?? "");
      try {
        await addPushSubscription(channel.id, sub);
      } catch (e) {
        // No orphan push subscription in the browser when the server did not store it. A subscription the
        // browser already had before (same endpoint hash, maybe used by another channel) stays.
        if ((await sha256Hex(sub.endpoint)) !== before) {
          await unsubscribeBrowser().catch(() => undefined);
        }
        throw e;
      }
      toast({ title: "This browser is subscribed", description: channel.name });
    });

  // Reads the browser's subscription and the channels again, then subscribes or asks before moving the browser.
  // refetch() does not throw; a failed read leaves the cached data.
  const startSubscribe = async () => {
    setBusy(true);
    const [ownNow, channelsNow] = await Promise.all([
      own.refetch(),
      channels.refetch(),
    ]);
    setBusy(false);
    const before = ownNow.data ?? null;
    const from = elsewhereOf(before, channelsNow.data);
    if (from) setMoveFrom({ channel: from, before });
    else await subscribe(before);
  };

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
            <>
              {elsewhere && (
                <span>
                  This browser receives the channel “{elsewhere.name}”.
                </span>
              )}
              <Button
                variant="secondary"
                size="sm"
                disabled={busy}
                onClick={() => void startSubscribe()}
              >
                Subscribe this browser
              </Button>
            </>
          )}
        </div>
      )}
      {permission === "denied" && (
        <p className="text-danger">
          Notifications are blocked for this site in your browser settings.
        </p>
      )}
      {permission === "dismissed" && (
        <p className="text-warn">
          Allow notifications to subscribe this browser.
        </p>
      )}
      <ConfirmDialog
        open={moveFrom !== null}
        onOpenChange={(o) => !o && setMoveFrom(null)}
        title={`Move this browser to "${channel.name}"?`}
        description={`This browser receives the channel "${moveFrom?.channel.name ?? ""}". A browser belongs to one push channel: subscribing it here removes it from "${moveFrom?.channel.name ?? ""}".`}
        confirmLabel="Move browser"
        onConfirm={async () => {
          const before = moveFrom?.before ?? null;
          setMoveFrom(null);
          await subscribe(before);
        }}
      />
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
