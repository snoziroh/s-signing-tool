import { describe, expect, it } from "vitest";
import type { Certificate, Services } from "../ipc/api";
import { assistantCertificate, websiteSigningStatus } from "./assistant";

const cert = (id: string, source: Certificate["source"], validNow = true): Certificate => ({
  id, source, validNow, needsPin: source === "token",
  subject: id, issuer: "CA", issuerName: "CA", validFrom: "2020-01-01", validTo: "2099-01-01",
  fields: { commonName: id, organization: "", unit: "", email: "", taxCode: "" },
});
const stopped = { available: true, running: false, error: null, unavailableReason: null, address: null };
const services = (patch: Partial<Services> = {}): Services => ({ esign: stopped, ctsign: stopped, apiSigning: true, ...patch });

describe("assistant certificate identity", () => {
  it("retains an explicit choice even when expired, so the warning is not hidden by another identity", () => {
    const selected = cert("selected", "file", false);
    expect(assistantCertificate([cert("token", "token"), selected], selected.id)).toBe(selected);
  });
  it("prefers a valid token certificate over an expired token or a file certificate", () => {
    const valid = cert("valid", "token-session");
    expect(assistantCertificate([cert("expired", "token", false), cert("file", "file"), valid], null)).toBe(valid);
  });
  it("falls back when the selected certificate disappeared, and handles an empty list", () => {
    const valid = cert("file", "file");
    expect(assistantCertificate([cert("old", "token", false), valid], "removed")).toBe(valid);
    expect(assistantCertificate([], "removed")).toBeUndefined();
  });
});

describe("website signing status", () => {
  it("never reports waiting when all listeners are stopped, unavailable, or reporting errors", () => {
    expect(websiteSigningStatus(services()).text).toBe("Chưa nhận yêu cầu");
    expect(websiteSigningStatus(services({ ctsign: { ...stopped, running: true, available: false } })).text).toBe("Chưa nhận yêu cầu");
    expect(websiteSigningStatus(services({ ctsign: { ...stopped, running: true, error: "Port in use" } })).text).toBe("Dịch vụ gặp lỗi");
  });
  it("reports a partial listener as waiting, without claiming both services work", () => {
    const status = websiteSigningStatus(services({ ctsign: { ...stopped, running: true } }));
    expect(status.text).toBe("Đang chờ yêu cầu");
    expect(status.tone).toBe("info");
    expect(status.detail).toContain("1 dịch vụ");
  });
  it("does not report signing enabled solely because a listener runs", () => {
    expect(websiteSigningStatus(services({ apiSigning: false, ctsign: { ...stopped, running: true } })).text).toBe("Chưa bật ký");
  });
  it("distinguishes failed reads from loading without inventing a running service", () => {
    expect(websiteSigningStatus(undefined).text).toBe("Đang kiểm tra…");
    expect(websiteSigningStatus(services(), true).text).toBe("Chưa kiểm tra được");
  });
});
