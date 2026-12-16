/**
 * Analytics privacy levels from loose to strict (spec §6.3.2), each said as what npme stores. The global analytics
 * settings and the host form use the same names and descriptions.
 */
export const privacyLevels = [
  {
    value: "full",
    title: "Full IP addresses",
    description: "Stores the complete IP address of each request for as long as the request is kept. Top IPs, countries and unique visitors all work.",
  },
  {
    value: "anonymize_after",
    title: "Shorten IP addresses after some days",
    description:
      "Stores the complete IP address, then shortens it after the number of days set in the analytics settings. Top IPs show single addresses for those days; countries and unique visitors always work.",
  },
  {
    value: "anonymous",
    title: "Shortened IP addresses only",
    description:
      "Stores only the network of each IP address (IPv4 /24, IPv6 /48, for example 203.0.113.0/24). Top IPs show these networks; countries and unique visitors still work.",
  },
  {
    value: "no_ip",
    title: "No IP addresses",
    description: "Stores each request without any IP address. There are no top IPs; countries and unique visitors still work.",
  },
  {
    value: "off",
    title: "Off",
    description: "Stores nothing per request: no request log, no countries, no visitors. Only the request counters keep counting.",
  },
];

/** Name of a level; the value itself when it is unknown. */
export function privacyLevelTitle(value: string): string {
  return privacyLevels.find((l) => l.value === value)?.title ?? value;
}
