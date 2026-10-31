import { describe, expect, it } from "vitest";
import type { Authenticode } from "../ipc/api";
import { formatBytes, signatureText } from "./devices";

const signature = (status: Authenticode["status"], signerSubject: string | null = null): Authenticode => ({
  status,
  signerSubject,
  catalogSignature: false,
});

describe("setup package wording", () => {
  it("names the signer of a valid program without claiming it is trusted", () => {
    expect(signatureText(signature("valid", "Feitian Technologies Co., Ltd."))).toEqual({
      tone: "ok",
      text: "Ký bởi Feitian Technologies Co., Ltd.",
    });
    expect(signatureText(signature("valid"))).toEqual({ tone: "ok", text: "Chữ ký hợp lệ" });
  });

  it("reports unsigned, broken and unchecked signatures separately", () => {
    expect(signatureText(signature("unsigned")).tone).toBe("warn");
    expect(signatureText(signature({ invalid: -2146889721 })).tone).toBe("fail");
    expect(signatureText(signature({ unavailable: "not a signed program type" })).tone).toBe("neutral");
  });

  it("formats sizes with a decimal comma", () => {
    expect(formatBytes(512)).toBe("512 B");
    expect(formatBytes(974560)).toBe("951,7 KB");
    expect(formatBytes(1054720)).toBe("1,0 MB");
  });
});
