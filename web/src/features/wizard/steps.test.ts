import { describe, expect, it } from "vitest";
import { currentStep, type StepInput } from "./steps";

const fresh: StepInput = {
  status: "in_progress",
  totpEnabled: false,
  totpSkipped: false,
  domain: "",
  domainConfirmed: false,
  certificate: null,
  adminHost: null,
  httpsOk: false,
  viaAdminHost: false,
};

describe("currentStep", () => {
  it("completed → done", () => {
    expect(currentStep({ ...fresh, status: "completed" })).toBe("done");
  });
  it("fresh claim → two-factor", () => {
    expect(currentStep(fresh)).toBe("two-factor");
  });
  it("TOTP on, no domain → domain", () => {
    expect(currentStep({ ...fresh, totpEnabled: true })).toBe("domain");
  });
  it("stored domain after reload, no certificate → certificate", () => {
    expect(currentStep({ ...fresh, totpEnabled: true, domain: "npme.example.test", domainConfirmed: true })).toBe("certificate");
  });
  const withDomain: StepInput = { ...fresh, totpSkipped: true, domain: "npme.example.test", domainConfirmed: true };
  it("pending certificate with admin host → admin-host", () => {
    expect(currentStep({ ...withDomain, certificate: { status: "pending" }, adminHost: { enabled: true } })).toBe("admin-host");
  });
  const ready: StepInput = { ...withDomain, certificate: { status: "valid" }, adminHost: { enabled: true } };
  it("valid certificate, admin host, not on the admin host → switch", () => {
    expect(currentStep(ready)).toBe("switch");
  });
  it("valid certificate, disabled admin host → admin-host", () => {
    expect(currentStep({ ...ready, adminHost: { enabled: false } })).toBe("admin-host");
  });
  it("valid certificate, admin host, on the admin host → admin-port", () => {
    expect(currentStep({ ...ready, viaAdminHost: true })).toBe("admin-port");
  });
});
