import { ArrowRight } from "lucide-react";
import { Link } from "react-router";
import { Button } from "../../components/ui/button";
import { Card, CardContent, CardHeader } from "../../components/ui/card";
import { useListPath } from "../fleet/instance";

/** Settings → Scanner blocker: the settings are on the Rules page now (one place, no second form). */
export function ScannerSettingsCard() {
  const listPath = useListPath();
  return (
    <Card>
      <CardHeader
        title="Blocking rules moved to Rules"
        description="Thresholds, attack paths, blocked user agents, host sweep, DoS limits and “Never block private addresses” are on the Rules page. The allow list is on Blocked IPs."
      />
      <CardContent className="flex flex-wrap gap-2">
        <Button asChild variant="secondary">
          <Link to={listPath("/rules")}>
            Open Rules
            <ArrowRight aria-hidden />
          </Link>
        </Button>
        <Button asChild variant="ghost">
          <Link to={listPath("/blocked-ips?state=allow")}>Allow list</Link>
        </Button>
      </CardContent>
    </Card>
  );
}
