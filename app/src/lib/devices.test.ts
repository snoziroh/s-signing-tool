import { describe, expect, it } from "vitest";
import type { Certificate, MiddlewareStatus, TokenDevice } from "../ipc/api";
import { deviceStages, deviceSummary, pairReaderless, tokenProgress, type DeviceEntry } from "./devices";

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
const progress = (e: DeviceEntry, scanning = false) => tokenProgress(e, scanning).map((s) => [s.label, s.state, s.detail]);

describe("device stages", () => {
  it("pairs a readerless USB volume with the device that reported its certificate", () => {
    const token = device({ certificates: [cert(true)] });
    const middleware = { readerless: true, certificates: [{ serial: "10" }] } as unknown as MiddlewareStatus;
    const result = pairReaderless([token], [middleware]);
    expect(result.paired.get(token)).toBe(middleware);
    expect(result.unmatched).toEqual([]);
  });

  it("pairs large decimal and hexadecimal serials without losing precision", () => {
    const token = device({ certificates: [{ ...cert(true), id: "54026D7210769F48EAC24A3FBC78E604" }] });
    const middleware = { readerless: true, certificates: [{ serial: BigInt(`0x${token.certificates[0].id}`).toString() }] } as unknown as MiddlewareStatus;
    expect(pairReaderless([token], [middleware]).paired.get(token)).toBe(middleware);
  });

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

  it("shows certificates read from a CD-only token without claiming signing is ready", () => {
    const middleware = {
      readerless: true,
      connected: true,
      certificates: [{ fingerprintSha256: "AA", subject: "CN=X", serial: "1", keyIdHex: "", hasPrivateKey: false }],
    } as unknown as MiddlewareStatus;
    const stages = deviceStages({ key: "m:k", name: "n", middleware }, false);
    expect(stages[4].state).toBe("unknown");
    expect(deviceSummary(stages).tone).toBe("warn");
  });

  it("shows middleware evidence for a token with a PC/SC reader", () => {
    const middleware = { readerless: false, connected: true, certificates: [{ serial: "1" }] } as unknown as MiddlewareStatus;
    expect(states({ key: "k", name: "n", reader, middleware })).toEqual(["done", "done", "done", "done", "unknown"]);
  });
});

describe("token progress", () => {
  it("walks a ready token through the four steps", () => {
    expect(progress({ key: "k", name: "n", reader, device: device() })).toEqual([
      ["Đã phát hiện USB Token", "done", undefined],
      ["Đã nhận diện USB Token", "done", undefined],
      ["Đã đọc danh sách CTS", "done", "1 chứng thư"],
      ["Đã đọc được và sẵn sàng để ký", "done", undefined],
    ]);
  });

  it("names the step in progress while a scan runs", () => {
    expect(progress({ key: "k", name: "n", reader }, true)).toEqual([
      ["Đã phát hiện USB Token", "done", undefined],
      ["Đang nhận diện USB Token", "active", undefined],
      ["Đọc danh sách CTS", "unknown", undefined],
      ["Sẵn sàng để ký", "unknown", undefined],
    ]);
  });

  it("gives the reason when no middleware can be found", () => {
    const middleware = { connected: false, status: "failed", source: null } as unknown as MiddlewareStatus;
    expect(tokenProgress({ key: "k", name: "n", reader, middleware }, false)[1]).toEqual({
      label: "Không nhận diện được USB Token",
      state: "failed",
      detail: "Không nạp được",
    });
  });

  it("gives a locked PIN as the reason the token is not ready", () => {
    expect(tokenProgress({ key: "k", name: "n", reader, device: device({ pinLocked: true }) }, false)[3]).toEqual({
      label: "Chưa sẵn sàng để ký",
      state: "failed",
      detail: "PIN đã khóa",
    });
  });

  it("does not claim a CD-only token is ready to sign from read-only evidence", () => {
    const middleware = {
      readerless: true,
      connected: true,
      certificates: [{ fingerprintSha256: "AA", subject: "CN=X", serial: "1", keyIdHex: "", hasPrivateKey: false }],
    } as unknown as MiddlewareStatus;
    expect(progress({ key: "m:k", name: "n", middleware })).toEqual([
      ["Đã phát hiện USB Token", "done", undefined],
      ["Đã nhận diện USB Token", "done", undefined],
      ["Đã đọc danh sách CTS", "done", "1 chứng thư"],
      ["Sẵn sàng để ký", "unknown", undefined],
    ]);
  });
});
