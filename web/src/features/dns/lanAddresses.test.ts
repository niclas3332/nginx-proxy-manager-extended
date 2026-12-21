import { describe, expect, it } from "vitest";
import { lanDetectedNote } from "./LANAddressesCard";

describe("lanDetectedNote", () => {
  it("names the detected addresses when the field is empty (automatic)", () => {
    expect(lanDetectedNote("", ["192.168.1.9", "fd00::9"])).toBe("Automatic, detected: 192.168.1.9, fd00::9.");
    expect(lanDetectedNote(" ", [])).toBe("Automatic: npme detects no LAN address on the network interfaces. Enter the address.");
  });

  it("says that set addresses replace the detection", () => {
    const note = lanDetectedNote("192.168.1.20", ["192.168.1.9"]);
    expect(note).toContain("Only these addresses count");
    expect(note).toContain("detected: 192.168.1.9");
    expect(note).toContain("Empty the field to use automatic detection");
  });
});
