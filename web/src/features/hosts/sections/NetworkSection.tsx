import { Plus } from "lucide-react";
import { useState } from "react";
import { Controller } from "react-hook-form";
import { Link } from "react-router";
import { useListPath } from "../../fleet/instance";
import { Button } from "../../../components/ui/button";
import { useCan } from "../../auth/useMe";
import { NetworkDialog } from "../../networks/NetworkDialog";
import { FormField } from "../../../components/FormField";
import { ListInput } from "../../../components/ListInput";
import { RadioCards } from "../../../components/ui/radio-cards";
import { Select } from "../../../components/ui/select";
import type { Network } from "../api";
import {
  CheckList,
  errorOf,
  invalidBlock,
  Section,
  type HostFormApi,
} from "./fields";

const modes = [
  {
    value: "everyone",
    title: "Everyone",
    description: "Anyone on the internet can reach it.",
  },
  {
    value: "local",
    title: "Local network only",
    description:
      "Only devices in your home or office network and this machine.",
  },
  {
    value: "vpn",
    title: "VPN only",
    description:
      "Only devices connected through Tailscale or another VPN in 100.64.0.0/10.",
  },
  {
    value: "custom",
    title: "Custom",
    description: "Only the networks and addresses you choose.",
  },
];

const denyOptions = [
  {
    value: "403",
    label: "403 Forbidden",
    description: "Says that access is not allowed.",
  },
  {
    value: "404",
    label: "404 Not found",
    description: "Pretends the site does not exist.",
  },
  {
    value: "close",
    label: "Close the connection",
    description: "Sends no answer at all.",
  },
];

export function NetworkSection({
  form,
  networks,
}: {
  form: HostFormApi;
  networks: Network[];
}) {
  const listPath = useListPath();
  const can = useCan();
  const [adding, setAdding] = useState(false);
  const kind = form.watch("kind");
  const mode = form.watch("network.mode");
  return (
    <Section
      title="Who may reach this host?"
      description="Checked on the visitor's real address, also behind Cloudflare or another trusted proxy."
    >
      <Controller
        control={form.control}
        name="network.mode"
        render={({ field }) => (
          <div {...invalidBlock(errorOf(form, "network.mode"))}>
            <RadioCards
              value={field.value}
              onValueChange={field.onChange}
              options={modes}
              aria-label="Who may reach this host"
            />
            {errorOf(form, "network.mode") && (
              <p className="mt-1.5 text-[13px] text-danger">
                {errorOf(form, "network.mode")}
              </p>
            )}
          </div>
        )}
      />
      {mode === "custom" && (
        <div className="space-y-4 rounded-lg border border-line bg-canvas/50 p-4">
          <Controller
            control={form.control}
            name="network.network_ids"
            render={({ field }) => (
              <div {...invalidBlock(errorOf(form, "network.network_ids"))}>
                <p className="mb-1.5 text-sm font-medium">Named networks</p>
                {networks.length > 0 ? (
                  <CheckList
                    invalid={errorOf(form, "network.network_ids") !== undefined}
                    label="Named networks"
                    value={field.value}
                    onChange={field.onChange}
                    options={networks.map((n) => ({
                      value: n.id,
                      label: n.name,
                      detail: (
                        <span className="font-mono">
                          {(n.cidrs ?? []).join(", ")}
                        </span>
                      ),
                    }))}
                  />
                ) : (
                  <p className="text-[13px] text-muted">
                    No named networks yet.
                  </p>
                )}
                {errorOf(form, "network.network_ids") && (
                  <p className="mt-1.5 text-[13px] text-danger">
                    {errorOf(form, "network.network_ids")}
                  </p>
                )}
                {can("hosts:write", "*") && (
                  <Button variant="ghost" size="sm" className="mt-1.5" onClick={() => setAdding(true)}>
                    <Plus aria-hidden />
                    New network
                  </Button>
                )}
                <NetworkDialog
                  open={adding}
                  onOpenChange={setAdding}
                  onCreated={(n) => field.onChange([...field.value.filter((x) => x !== n.id), n.id])}
                />
                <p className="mt-1.5 text-[13px] text-muted">
                  Saved address ranges like "Office" that several hosts can
                  share. Manage them on the{" "}
                  <Link
                    to={listPath("/networks")}
                    className="text-accent underline-offset-2 hover:underline"
                  >
                    Networks
                  </Link>{" "}
                  page.
                </p>
              </div>
            )}
          />
          <Controller
            control={form.control}
            name="network.cidrs"
            render={({ field }) => (
              <FormField
                label="Addresses"
                error={errorOf(form, "network.cidrs")}
                help="IP ranges in CIDR form, for example 192.0.2.0/24 for a network or 192.0.2.7/32 for one address."
              >
                <ListInput
                  value={field.value}
                  onChange={field.onChange}
                  placeholder="192.0.2.0/24"
                />
              </FormField>
            )}
          />
        </div>
      )}
      {kind === "stream"
        ? mode !== "everyone" && (
            <p className="text-[13px] text-muted">
              Streams close the connection for everyone else.
            </p>
          )
        : mode !== "everyone" && (
            <Controller
              control={form.control}
              name="network.deny"
              render={({ field }) => (
                <FormField
                  label="Answer for everyone else"
                  help="What visitors from other addresses get."
                  error={errorOf(form, "network.deny")}
                >
                  <Select
                    value={field.value || "403"}
                    onValueChange={field.onChange}
                    options={denyOptions}
                    className="sm:max-w-72"
                  />
                </FormField>
              )}
            />
          )}
    </Section>
  );
}
