import { Controller } from "react-hook-form";
import { useCan } from "../../auth/useMe";
import { useBlockResponses } from "../../rules/api";
import { ResponseEditor } from "../../rules/ResponseEditor";
import { inUseText } from "../../rules/responses";
import { hasLimits, type Kind } from "../model";
import { errorOf, Section, type HostFormApi } from "./fields";

/**
 * "Responses" of a host: its own answer to blocked addresses and (proxy, site and app hosts) to requests its DoS
 * limits refuse, or the instance's (Rules → Responses), which the inherit choice names.
 */
export function ResponsesSection({ form, kind }: { form: HostFormApi; kind: Kind }) {
  const can = useCan();
  // The instance's answers need logs:read on all resources; without it the choice says only "Same as the instance".
  const inst = useBlockResponses(can("logs:read", "*"));
  const label = (limited: boolean) => (inst.data ? `Now: ${inUseText(inst.data, limited)}` : "The answer of Rules → Responses");
  return (
    <Section
      title="Responses"
      description="What this host answers a blocked address (scanner, CrowdSec, blocked ranges and user agents) and a visitor its DoS limits refuse. Requests stay counted as refused in the analytics."
    >
      <div className="space-y-2">
        <h3 className="text-sm font-medium">When an address is blocked</h3>
        <Controller
          control={form.control}
          name="block_response"
          render={({ field }) => (
            <ResponseEditor value={field.value} onChange={field.onChange} limited={false} inheritLabel={label(false)} siteError={errorOf(form, "block_response.site_id")} />
          )}
        />
      </div>
      {hasLimits(kind) && (
        <div className="space-y-2 border-t border-line pt-4">
          <h3 className="text-sm font-medium">When a visitor is rate-limited</h3>
          <Controller
            control={form.control}
            name="limit_response"
            render={({ field }) => (
              <ResponseEditor value={field.value} onChange={field.onChange} limited inheritLabel={label(true)} siteError={errorOf(form, "limit_response.site_id")} />
            )}
          />
        </div>
      )}
    </Section>
  );
}
