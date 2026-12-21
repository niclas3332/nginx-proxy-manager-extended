import { queryOptions, useMutation, useQuery } from "@tanstack/react-query";
import { api, clientFor, unwrap } from "../../api/client";
import { qk } from "../../api/keys";
import { queryClient } from "../../api/queryClient";
import type { components } from "../../api/schema";
import { ikey, invalidateFor, useInstance, type InstanceRef } from "../fleet/instance";
import { useLivePages } from "../fleet/lists";

export type NotifyChannel = components["schemas"]["NotificationChannelBody"];
export type NotifyChannelInput =
  components["schemas"]["NotificationChannelInputBody"];
export type NotifyChannelType =
  components["schemas"]["NotificationChannelTypeBody"];
export type NotifyRule = components["schemas"]["NotificationRuleBody"];
export type NotifyRuleInput =
  components["schemas"]["NotificationRuleInputBody"];
export type NotifyEventType =
  components["schemas"]["NotificationEventTypeBody"];
export type NotifyEvent = components["schemas"]["NotificationEventBody"];
export type NotifyDelivery = components["schemas"]["NotificationDeliveryBody"];
export type NotifySettings = components["schemas"]["NotificationSettingsBody"];
export type NotifySettingsInput =
  components["schemas"]["NotificationSettingsInputBody"];
export type UpdateStatus = components["schemas"]["UpdateStatusOutputBody"];

// Channels and rules work on an instance (null = this one); invalidateFor also refreshes the merged lists of every
// instance, which live under the plain keys.
export const invalidateChannels = (instance: InstanceRef = null) =>
  invalidateFor(instance, qk.notifyChannels);
export const invalidateRules = (instance: InstanceRef = null) =>
  invalidateFor(instance, qk.notifyRules);

/** The event types are part of the binary: loaded once per session. */
export function useEventTypes() {
  return useQuery({
    queryKey: qk.notifyEventTypes,
    queryFn: async (): Promise<NotifyEventType[]> =>
      unwrap(await api.GET("/api/v1/notifications/event-types")).event_types ??
      [],
    staleTime: Infinity,
  });
}

/** The channel types (with their fields) are part of the binary: loaded once per session. */
export function useChannelTypes() {
  return useQuery({
    queryKey: qk.notifyChannelTypes,
    queryFn: async (): Promise<NotifyChannelType[]> =>
      unwrap(await api.GET("/api/v1/notifications/channel-types"))
        .channel_types ?? [],
    staleTime: Infinity,
  });
}

export const pickChannels = (b: unknown) =>
  (b as { channels?: NotifyChannel[] | null }).channels ?? [];

/** The channels of this instance: the local part of the merged channel list (the cached list-notification-channels). */
export const channelsQuery = queryOptions({
  queryKey: qk.notifyChannels,
  queryFn: async (): Promise<NotifyChannel[]> =>
    pickChannels(unwrap(await api.GET("/api/v1/notifications/channels"))),
});

/** The channels of the current instance (InstanceProvider; this instance without one). */
export function useChannels() {
  const inst = useInstance();
  return useQuery({
    queryKey: ikey(inst, qk.notifyChannels),
    queryFn: async (): Promise<NotifyChannel[]> =>
      pickChannels(unwrap(await clientFor(inst).GET("/api/v1/notifications/channels"))),
  });
}

/** Creates (id undefined) or updates a channel on instance. Secrets are never cached and never come back from the API. */
export async function saveChannel(
  body: NotifyChannelInput,
  id: string | undefined,
  instance: InstanceRef = null,
): Promise<NotifyChannel> {
  const client = clientFor(instance);
  try {
    const res = id
      ? unwrap(
          await client.PUT("/api/v1/notifications/channels/{id}", {
            params: { path: { id } },
            body,
          }),
        )
      : unwrap(await client.POST("/api/v1/notifications/channels", { body }));
    return res.channel;
  } finally {
    await invalidateChannels(instance);
  }
}

/** Switches a channel on or off; the config stays, the stored secrets stay (type and server do not change). */
export function useToggleChannel() {
  return useMutation({
    mutationFn: async ({
      channel,
      enabled,
      instance = null,
    }: {
      channel: NotifyChannel;
      enabled: boolean;
      instance?: InstanceRef;
    }) =>
      saveChannel(
        {
          name: channel.name,
          type: channel.type as NotifyChannelInput["type"],
          enabled,
          config: channel.config,
        },
        channel.id,
        instance,
      ),
  });
}

/** DELETE on instance; answers 409 in_use while a rule sends to the channel. */
export function useDeleteChannel(instance: InstanceRef = null) {
  return useMutation({
    mutationFn: async (id: string) =>
      unwrap(
        await clientFor(instance).DELETE("/api/v1/notifications/channels/{id}", {
          params: { path: { id } },
        }),
      ),
    onSettled: async () => {
      await Promise.all([invalidateChannels(instance), invalidateRules(instance)]);
    },
  });
}

/** Sends a test message on instance; a failed send is a normal answer (ok false, detail = the error without secrets). */
export function useTestChannel(instance: InstanceRef = null) {
  return useMutation({
    mutationFn: async (id: string) =>
      unwrap(
        await clientFor(instance).POST("/api/v1/notifications/channels/{id}/test", {
          params: { path: { id } },
        }),
      ),
    // The test is written to the history and sets last_success / last_error of the channel.
    onSettled: async () => {
      await Promise.all([
        invalidateChannels(instance),
        queryClient.invalidateQueries({ queryKey: qk.notifyEvents }),
      ]);
    },
  });
}

export const pickRules = (b: unknown) =>
  (b as { rules?: NotifyRule[] | null }).rules ?? [];

/** The rules of this instance: the local part of the merged rule list (the cached list-notification-rules). */
export const rulesQuery = queryOptions({
  queryKey: qk.notifyRules,
  queryFn: async (): Promise<NotifyRule[]> =>
    pickRules(unwrap(await api.GET("/api/v1/notifications/rules"))),
});

/** The rules of the current instance (InstanceProvider; this instance without one). */
export function useRules() {
  const inst = useInstance();
  return useQuery({
    queryKey: ikey(inst, qk.notifyRules),
    queryFn: async (): Promise<NotifyRule[]> =>
      pickRules(unwrap(await clientFor(inst).GET("/api/v1/notifications/rules"))),
  });
}

/** Creates (id undefined) or updates a rule on instance. */
export async function saveRule(
  body: NotifyRuleInput,
  id: string | undefined,
  instance: InstanceRef = null,
): Promise<NotifyRule> {
  const client = clientFor(instance);
  try {
    const res = id
      ? unwrap(
          await client.PUT("/api/v1/notifications/rules/{id}", {
            params: { path: { id } },
            body,
          }),
        )
      : unwrap(await client.POST("/api/v1/notifications/rules", { body }));
    return res.rule;
  } finally {
    await invalidateRules(instance);
  }
}

export function ruleToInput(
  r: NotifyRule,
  patch: Partial<NotifyRuleInput> = {},
): NotifyRuleInput {
  return {
    name: r.name,
    enabled: r.enabled,
    event_types: r.event_types ?? [],
    host_ids: r.host_ids ?? [],
    channel_ids: r.channel_ids ?? [],
    quiet_start: r.quiet_start,
    quiet_end: r.quiet_end,
    repeat_minutes: r.repeat_minutes,
    ...patch,
  };
}

/** Switches a rule on or off. The stored host IDs go back unchanged: the server accepts IDs of deleted hosts that the rule already has. */
export function useToggleRule() {
  return useMutation({
    mutationFn: async ({
      rule,
      enabled,
      instance = null,
    }: {
      rule: NotifyRule;
      enabled: boolean;
      instance?: InstanceRef;
    }) => saveRule(ruleToInput(rule, { enabled }), rule.id, instance),
  });
}

/** DELETE of a rule on instance. */
export function useDeleteRule(instance: InstanceRef = null) {
  return useMutation({
    mutationFn: async (id: string) =>
      unwrap(
        await clientFor(instance).DELETE("/api/v1/notifications/rules/{id}", {
          params: { path: { id } },
        }),
      ),
    onSettled: () => invalidateRules(instance),
  });
}

export const eventsPageSize = 50;

/** History, newest first, in pages of 50, of every selected instance merged by time; "Load more" continues with the next cursors. */
export function useNotifyEvents(type: string) {
  const query = { limit: String(eventsPageSize), ...(type ? { type } : {}) };
  return useLivePages<NotifyEvent>("list-notification-events", query, (b) => (b as { events?: NotifyEvent[] | null }).events ?? [], (e) => Date.parse(e.time), {
    key: [...qk.notifyEvents, type],
  });
}

/** The notification settings of the current instance (InstanceProvider; this instance without one). */
export function useNotifySettings() {
  const inst = useInstance();
  return useQuery({
    queryKey: ikey(inst, qk.notifySettings),
    queryFn: async () =>
      unwrap(await clientFor(inst).GET("/api/v1/settings/notifications")),
  });
}

export async function saveNotifySettings(
  body: NotifySettingsInput,
  instance: InstanceRef = null,
): Promise<void> {
  try {
    unwrap(await clientFor(instance).PUT("/api/v1/settings/notifications", { body }));
  } finally {
    await Promise.all([
      invalidateFor(instance, qk.notifySettings),
      queryClient.invalidateQueries({ queryKey: qk.updateStatus }),
    ]);
  }
}

export function useUpdateStatus() {
  return useQuery({
    queryKey: qk.updateStatus,
    queryFn: async (): Promise<UpdateStatus> =>
      unwrap(await api.GET("/api/v1/system/update")),
    staleTime: 5 * 60_000,
  });
}

export type PushSubscriptionRow = components["schemas"]["NotificationSubscriptionBody"];

/** available is true only on the admin domain; public_key is then the VAPID applicationServerKey. */
export function useWebPushInfo(enabled: boolean) {
  return useQuery({
    queryKey: qk.webPush,
    enabled,
    queryFn: async () => unwrap(await api.GET("/api/v1/notifications/web-push")),
  });
}

export async function addPushSubscription(
  channelId: string,
  sub: { endpoint: string; keys: { p256dh: string; auth: string } },
): Promise<void> {
  try {
    unwrap(
      await api.POST("/api/v1/notifications/channels/{id}/push-subscriptions", {
        params: { path: { id: channelId } },
        body: sub,
      }),
    );
  } finally {
    await invalidateChannels();
  }
}

/** Removes a subscribed browser of a channel on instance (another instance through the controller). */
export async function deletePushSubscription(
  channelId: string,
  subscriptionId: string,
  instance: InstanceRef = null,
): Promise<void> {
  try {
    unwrap(
      await clientFor(instance).DELETE(
        "/api/v1/notifications/channels/{id}/push-subscriptions/{subscription_id}",
        { params: { path: { id: channelId, subscription_id: subscriptionId } } },
      ),
    );
  } finally {
    await invalidateChannels(instance);
  }
}
