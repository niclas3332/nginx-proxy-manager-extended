import { Plus } from "lucide-react";
import { useState } from "react";
import { Controller } from "react-hook-form";
import { Link } from "react-router";
import { useInstance, useListPath } from "../../fleet/instance";
import { Button } from "../../../components/ui/button";
import { NewAccessListDialog } from "../../access-lists/AccessListEditPage";
import { useCan } from "../../auth/useMe";
import { SettingsDialog } from "../../settings/SettingsDialog";
import { FormField } from "../../../components/FormField";
import { Select, type SelectOption } from "../../../components/ui/select";
import { fleetIdOf, offerOption } from "../../fleet/fleetPick";
import { SharedOnSaveNote } from "../../fleet/FleetPickNotes";
import { useFleetOffers } from "../../fleet/useFleetPick";
import type { AccessList } from "../api";
import { hasSecurityHeaders } from "../model";
import { errorOf, Section, SwitchField, type HostFormApi } from "./fields";

const none = "none";

function describe(a: AccessList): string {
  const users = a.users?.length ?? 0;
  const rules = a.rules?.length ?? 0;
  return `${users} ${users === 1 ? "login" : "logins"}, ${rules} IP ${rules === 1 ? "rule" : "rules"}`;
}

export function AccessSection({
  form,
  accessLists,
}: {
  form: HostFormApi;
  accessLists: AccessList[];
}) {
  const listPath = useListPath();
  const can = useCan();
  const inst = useInstance();
  const [adding, setAdding] = useState(false);
  const [crowdsec, setCrowdsec] = useState(false);
  const current = form.watch("access_list_id");
  const kind = form.watch("kind");
  // On another fleet instance the controller's access lists are offered too (shared on save).
  const fleet = useFleetOffers<AccessList>("access_list", accessLists);
  const options: SelectOption[] = [
    {
      value: none,
      label: "No access list",
      description: "Anyone who passes the network rule below may visit.",
    },
    ...accessLists.map((a) => ({
      value: a.id,
      label: a.name,
      description: describe(a),
    })),
    ...fleet.offers.map((o) => offerOption(o, fleet.group, describe)),
  ];
  if (current && !options.some((o) => o.value === current))
    options.push({
      value: current,
      label: "Unknown access list",
      description: current,
    });
  return (
    <Section
      title="Access list"
      description="Ask visitors for a username and password, or allow only certain IP addresses."
    >
      <Controller
        control={form.control}
        name="access_list_id"
        render={({ field }) => (
          <FormField
            label="Access list"
            error={errorOf(form, "access_list_id")}
            help={
              <>
                Applies together with the network rule: a visitor must pass
                both. Manage lists on the{" "}
                <Link
                  to={listPath("/access-lists")}
                  className="text-accent underline-offset-2 hover:underline"
                >
                  Access lists
                </Link>{" "}
                page.
              </>
            }
          >
            <Select
              value={field.value || none}
              onValueChange={(v) => field.onChange(v === none ? "" : v)}
              options={options}
              className="sm:max-w-96"
            />
          </FormField>
        )}
      />
      {fleetIdOf(current) !== null && (
        <SharedOnSaveNote what="access list" controllerName={fleet.controllerName} instanceName={fleet.instanceName} />
      )}
      {can("hosts:write", "*") && (
        <div className="-mt-2">
          <Button variant="ghost" size="sm" onClick={() => setAdding(true)}>
            <Plus aria-hidden />
            New access list
          </Button>
          <NewAccessListDialog
            open={adding}
            onOpenChange={setAdding}
            onCreated={(a) => form.setValue("access_list_id", a.id, { shouldDirty: true })}
          />
        </div>
      )}
      <SettingsDialog kind="crowdsec" instance={inst} open={crowdsec} onOpenChange={setCrowdsec} />
      {hasSecurityHeaders(kind) && (
        <div className="border-t border-line pt-4">
          <SwitchField
            form={form}
            name="crowdsec_appsec"
            label="CrowdSec AppSec"
            help={
              <>
                Every request is checked by the CrowdSec AppSec component first
                (method, address and headers; never the body); requests it
                rejects get 403. If the check fails or takes longer than 500 ms,
                the request is allowed. The AppSec URL is part of the{" "}
                <button
                  type="button"
                  onClick={() => setCrowdsec(true)}
                  className="text-accent underline-offset-2 hover:underline"
                >
                  CrowdSec settings
                </button>
                . Not with an access list that lets a visitor in when any rule
                passes.
              </>
            }
          />
        </div>
      )}
    </Section>
  );
}
