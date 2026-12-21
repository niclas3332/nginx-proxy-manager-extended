import { describe, expect, it } from "vitest";
import { hostLinks, hostPageOfKey } from "./links";

describe("hostLinks", () => {
  it("narrows every page to the host on its instance", () => {
    const links = hostLinks({ id: "h1", kind: "proxy", certificate_id: "c1" }, "i2", true);
    const by = Object.fromEntries(links.map((l) => [l.key, l.to]));
    expect(by.analytics).toBe("/analytics?host=i2%3Ah1&instance=i2");
    expect(by.errors).toBe("/errors?host=i2%3Ah1&instance=i2");
    expect(by.uptime).toBe("/uptime?host=i2%3Ah1&instance=i2");
    expect(by.refused).toBe("/analytics/requests?host=i2%3Ah1&filter=blocked%3Anot%3Anone&instance=i2");
    expect(by.certificate).toBe("/i/i2/certificates/c1");
  });

  it("uses the plain ID on this instance and local only on a controller", () => {
    expect(hostLinks({ id: "h1", kind: "proxy" }, null, false)[0].to).toBe("/analytics?host=h1");
    expect(hostLinks({ id: "h1", kind: "proxy" }, null, true)[0].to).toBe("/analytics?host=h1&instance=local");
  });

  it("gives a stream host only its uptime checks", () => {
    expect(hostLinks({ id: "s", kind: "stream", certificate_id: "c" }, null, false).map((l) => l.key)).toEqual(["uptime"]);
  });
});

describe("hostPageOfKey", () => {
  it("opens the host on its instance", () => {
    expect(hostPageOfKey("h1")).toBe("/hosts/h1");
    expect(hostPageOfKey("i2:h1")).toBe("/i/i2/hosts/h1");
    expect(hostPageOfKey("local:h1")).toBe("/hosts/h1");
    expect(hostPageOfKey("_")).toBeNull();
    expect(hostPageOfKey(undefined)).toBeNull();
  });
});
