import { Controller } from "react-hook-form";
import { Link } from "react-router";
import { useListPath } from "../../fleet/instance";
import { RadioCards } from "../../../components/ui/radio-cards";
import type { ProxyProfile } from "../api";
import {
  CheckList,
  errorOf,
  invalidBlock,
  Section,
  type HostFormApi,
} from "./fields";

const modes = [
  {
    value: "all",
    title: "All enabled profiles",
    description: "Recommended. New profiles apply automatically.",
  },
  {
    value: "none",
    title: "None",
    description:
      "Requests reach npme directly, without Cloudflare or another proxy.",
  },
  {
    value: "pick",
    title: "Choose",
    description: "Only the profiles you select.",
  },
];

/** Proxy profiles tell npme which proxies in front of it to trust for the visitor's real IP address. */
export function ProfilesSection({
  form,
  profiles,
}: {
  form: HostFormApi;
  profiles: ProxyProfile[];
}) {
  const listPath = useListPath();
  const mode = form.watch("profiles");
  return (
    <Section
      title="Proxy profiles"
      description={
        <>
          If requests come through Cloudflare or another proxy, a profile lets
          npme read the visitor's real address. Manage them on the{" "}
          <Link
            to={listPath("/proxy-profiles")}
            className="text-accent underline-offset-2 hover:underline"
          >
            Proxy profiles
          </Link>{" "}
          page.
        </>
      }
    >
      <Controller
        control={form.control}
        name="profiles"
        render={({ field }) => (
          <RadioCards
            value={field.value}
            onValueChange={field.onChange}
            options={modes}
            columns={3}
            aria-label="Proxy profiles"
          />
        )}
      />
      {mode === "pick" && (
        <Controller
          control={form.control}
          name="proxy_profile_ids"
          render={({ field }) => (
            <div {...invalidBlock(errorOf(form, "proxy_profile_ids"))}>
              {profiles.length > 0 ? (
                <CheckList
                  invalid={errorOf(form, "proxy_profile_ids") !== undefined}
                  label="Proxy profiles"
                  value={field.value}
                  onChange={field.onChange}
                  options={profiles.map((p) => ({
                    value: p.id,
                    label: p.name,
                    detail: `Reads ${p.header}${p.enabled ? "" : " · turned off, has no effect"}`,
                  }))}
                />
              ) : (
                <p className="text-[13px] text-muted">
                  There are no proxy profiles yet.
                </p>
              )}
              {errorOf(form, "proxy_profile_ids") && (
                <p className="mt-1.5 text-[13px] text-danger">
                  {errorOf(form, "proxy_profile_ids")}
                </p>
              )}
            </div>
          )}
        />
      )}
    </Section>
  );
}
