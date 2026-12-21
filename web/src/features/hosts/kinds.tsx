import {
  Ban,
  Boxes,
  Bug,
  Cable,
  CornerUpRight,
  FileCodeCorner,
  Gauge,
  Globe,
  LayoutPanelLeft,
  type LucideIcon,
} from "lucide-react";
import type { Kind } from "./model";

/** Name, icon and one-line explanation of each host kind (list badges, kind picker, page titles). */
export const kindMeta: Record<
  Kind,
  { label: string; icon: LucideIcon; description: string }
> = {
  proxy: {
    label: "Proxy",
    icon: Globe,
    description:
      "Forwards requests for your domains to a service, for example a container or a server in your network.",
  },
  redirect: {
    label: "Redirect",
    icon: CornerUpRight,
    description:
      "Sends visitors on to another domain, for example from an old name to a new one.",
  },
  stream: {
    label: "Stream",
    icon: Cable,
    description:
      "Forwards raw TCP or UDP traffic on a port, for example for SSH, a database or a game server.",
  },
  dead: {
    label: "404",
    icon: Ban,
    description:
      "Answers every request with 404 Not Found, so a domain shows nothing.",
  },
  site: {
    label: "Static site",
    icon: FileCodeCorner,
    description:
      "Serves a static website (for example a React or Vite build) that you upload or deploy from GitHub.",
  },
  app: {
    label: "App",
    icon: Boxes,
    description: "Runs one of your apps (Node.js or PHP) on this domain.",
  },
  admin: {
    label: "Admin UI",
    icon: LayoutPanelLeft,
    description:
      "Serves this admin UI through nginx under your own domain, always with HTTPS.",
  },
  status: {
    label: "Status page",
    icon: Gauge,
    description:
      "Shows a public status page of your uptime monitors under your own domain.",
  },
  honeypot: {
    label: "Honeypot",
    icon: Bug,
    description:
      "A trap domain you never link anywhere: any request to it bans the address at once on all instances.",
  },
};
