import { useMutation, useQuery } from "@tanstack/react-query";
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

const invalidateChannels = () =>
  queryClient.invalidateQueries({ queryKey: qk.notifyChannels });
const invalidateRules = () =>
  queryClient.invalidateQueries({ queryKey: qk.notifyRules });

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

export function useChannels() {
  return useQuery({
    queryKey: qk.notifyChannels,
    queryFn: async (): Promise<NotifyChannel[]> =>
      unwrap(await api.GET("/api/v1/notifications/channels")).channels ?? [],
  });
}

/** Creates (id undefined) or updates a channel. Secrets are never cached and never come back from the API. */
export async function saveChannel(
  body: NotifyChannelInput,
  id: string | undefined,
): Promise<NotifyChannel> {
  try {
    const res = id
      ? unwrap(
          await api.PUT("/api/v1/notifications/channels/{id}", {
            params: { path: { id } },
            body,
          }),
        )
      : unwrap(await api.POST("/api/v1/notifications/channels", { body }));
    return res.channel;
  } finally {
    await invalidateChannels();
  }
}

/** Switches a channel on or off; the config stays, the stored secrets stay (type and server do not change). */
export function useToggleChannel() {
  return useMutation({
    mutationFn: async ({
      channel,
      enabled,
    }: {
      channel: NotifyChannel;
      enabled: boolean;
    }) =>
      saveChannel(
        {
          name: channel.name,
          type: channel.type as NotifyChannelInput["type"],
          enabled,
          config: channel.config,
        },
        channel.id,
      ),
  });
}

/** DELETE; answers 409 in_use while a rule sends to the channel. */
export function useDeleteChannel() {
  return useMutation({
    mutationFn: async (id: string) =>
      unwrap(
        await api.DELETE("/api/v1/notifications/channels/{id}", {
          params: { path: { id } },
        }),
      ),
    onSettled: async () => {
      await Promise.all([invalidateChannels(), invalidateRules()]);
    },
  });
}

/** Sends a test message; a failed send is a normal answer (ok false, detail = the error without secrets). */
export function useTestChannel() {
  return useMutation({
    mutationFn: async (id: string) =>
      unwrap(
        await api.POST("/api/v1/notifications/channels/{id}/test", {
          params: { path: { id } },
        }),
      ),
    // The test is written to the history and sets last_success / last_error of the channel.
    onSettled: async () => {
      await Promise.all([
        invalidateChannels(),
        queryClient.invalidateQueries({ queryKey: qk.notifyEvents }),
      ]);
    },
  });
}

export function useRules() {
  return useQuery({
    queryKey: qk.notifyRules,
    queryFn: async (): Promise<NotifyRule[]> =>
      unwrap(await api.GET("/api/v1/notifications/rules")).rules ?? [],
  });
}

export async function saveRule(
  body: NotifyRuleInput,
  id: string | undefined,
): Promise<NotifyRule> {
  try {
    const res = id
      ? unwrap(
          await api.PUT("/api/v1/notifications/rules/{id}", {
            params: { path: { id } },
            body,
          }),
        )
      : unwrap(await api.POST("/api/v1/notifications/rules", { body }));
    return res.rule;
  } finally {
    await invalidateRules();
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
    }: {
      rule: NotifyRule;
      enabled: boolean;
    }) => saveRule(ruleToInput(rule, { enabled }), rule.id),
  });
}

export function useDeleteRule() {
  return useMutation({
    mutationFn: async (id: string) =>
      unwrap(
        await api.DELETE("/api/v1/notifications/rules/{id}", {
          params: { path: { id } },
        }),
      ),
    onSettled: invalidateRules,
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

export async function deletePushSubscription(
  channelId: string,
  subscriptionId: string,
): Promise<void> {
  try {
    unwrap(
      await api.DELETE(
        "/api/v1/notifications/channels/{id}/push-subscriptions/{subscription_id}",
        { params: { path: { id: channelId, subscription_id: subscriptionId } } },
      ),
    );
  } finally {
    await invalidateChannels();
  }
}
