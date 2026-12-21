// The action that fixes a problem, shown in its ProblemAlert (loaded lazily: it pulls in settings forms and the host
// form). Works on the instance of the surrounding InstanceProvider, where the request failed.
import { Link } from "react-router";
import { useCan } from "../features/auth/useMe";
import { NewHostButton } from "../features/hosts/HostDialog";
import { useInstance } from "../features/fleet/instance";
import { SettingsButton } from "../features/settings/SettingsDialog";
import { Button } from "./ui/button";


export default function ProblemFix({ code }: { code: string }) {
  const can = useCan();
  const inst = useInstance();
  switch (code) {
    case "crowdsec_disabled":
    case "crowdsec_unreachable":
    case "crowdsec_machine_required":
      return can("settings:write", "*") ? (
        <SettingsButton kind="crowdsec" instance={inst}>
          {code === "crowdsec_machine_required" ? "Enter the machine login" : "Open CrowdSec settings"}
        </SettingsButton>
      ) : null;
    case "security_scan_disabled":
      return can("settings:write", "*") ? (
        <SettingsButton kind="security" instance={inst}>
          Open security settings
        </SettingsButton>
      ) : null;
    case "instance_refused":
    case "fleet_wrong_role":
      // Pairing and roles live on the controller's Fleet page only.
      return (
        <Button asChild variant="secondary" size="sm">
          <Link to="/fleet">Open Fleet</Link>
        </Button>
      );
    case "admin_host_required":
      return can("settings:write", "host", "*") ? (
        <NewHostButton kind="admin" variant="secondary" size="sm">
          Create the admin host
        </NewHostButton>
      ) : null;
    default:
      return null;
  }
}
