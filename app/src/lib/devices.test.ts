import { describe, expect, it } from "vitest";
import type { Certificate, MiddlewareStatus, TokenDevice } from "../ipc/api";
import { deviceStages, deviceSummary, type DeviceEntry } from "./devices";

const cert = (validNow: boolean): Certificate => ({
  id: validNow ? "A" : "B",
  fields: { commonName: "X", organization: "", unit: "", email: "", taxCode: "" },
  subject: "CN=X",
  issuer: "CN=CA2, O=NACENCOMM SCT, C=VN",
  issuerName: "CA2",
  validFrom: "2024-01-01 00:00:00",
  validTo: "2099-01-01 00:00:00",
  validNow,
  source: "token",
  needsPin: true,
});

const device = (patch: Partial<TokenDevice> = {}): TokenDevice => ({
  label: "T",
  manufacturer: "SecureMetric",
  model: "ST3Ace",
  serial: "1",
  slot: 0,
  pinLocked: false,
  pinFinalTry: false,
  pinCountLow: false,
  certificates: [cert(true)],
  ...patch,
});

const reader = { name: "SecureMetric ST3Ace 0", present: true };
const states = (e: DeviceEntry, scanning = false) => deviceStages(e, scanning).map((s) => s.state);

describe("device stages", () => {
  it("marks every stage done for a read token with a valid certificate", () => {
    const e = { key: "k", name: "n", reader, device: device() };
    expect(states(e)).toEqual(["done", "done", "done", "done", "done"]);
    expect(deviceSummary(deviceStages(e, false)).text).toBe("Sẵn sàng ký");
  });

  it("does not claim failure for a plugged token nothing has read yet", () => {
    const e = { key: "k", name: "n", reader };
    expect(states(e)).toEqual(["done", "unknown", "unknown", "unknown", "unknown"]);
    expect(states(e, true)).toEqual(["done", "active", "active", "unknown", "unknown"]);
  });

  it("reports a middleware failure only when the backend reports one", () => {
    const middleware = { connected: false, status: "failed", source: null } as unknown as MiddlewareStatus;
    expect(states({ key: "k", name: "n", reader, middleware })[1]).toBe("failed");
  });

  it("separates certificate enumeration from readiness", () => {
    expect(states({ key: "k", name: "n", reader, device: device({ certificates: [] }) }).slice(3)).toEqual(["warn", "warn"]);
    expect(states({ key: "k", name: "n", reader, device: device({ certificates: [cert(false)] }) }).slice(3)).toEqual(["done", "warn"]);
  });

  it("fails readiness on a locked PIN even with valid certificates", () => {
    const e = { key: "k", name: "n", reader, device: device({ pinLocked: true }) };
    expect(states(e)[4]).toBe("failed");
    expect(deviceSummary(deviceStages(e, false)).tone).toBe("fail");
  });
});
