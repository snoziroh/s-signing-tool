// Golden user-visible contracts proposed by local gpt-oss:20b (L002),
// corrected and reviewed before use. No hardware or signing is mocked here.
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { CertFields, SignatureTemplate } from "../ipc/api";
import { stampLines } from "./stamp";

const template: SignatureTemplate = {
  name: "Synthetic preview",
  appearance: 2,
  organization: false,
  label: false,
  email: false,
  unit: false,
  position: "",
  signing_time: false,
  image_path: "",
};
const fields: CertFields = {
  commonName: "Test Signer",
  organization: "Fixture Organization",
  unit: "Fixture Unit",
  email: "test@example.invalid",
  taxCode: "",
};

beforeEach(() => vi.useFakeTimers({ now: new Date(2026, 9, 29, 9, 5) }));
afterEach(() => vi.useRealTimers());

describe("signature preview contracts", () => {
  it("note mode forces signer and local date despite disabled template flags", () => {
    expect(stampLines(template, fields, 1, "  Fixture note  ")).toEqual([
      "Người ký: Test Signer",
      "Ngày ký: 29/10/2026 09:05",
      "Fixture note",
    ]);
  });

  it("ordinary signature includes selected identity fields and omits note text", () => {
    expect(stampLines({ ...template, label: true, organization: true, unit: true, email: true }, fields, 0, "Never append this note")).toEqual([
      "Người ký: Test Signer",
      "Tổ chức: Fixture Organization",
      "Đơn vị: Fixture Unit",
      "Email: test@example.invalid",
    ]);
  });

  it("shows the signer placeholder before certificate selection", () => {
    expect(stampLines(template, undefined, 1, "")).toEqual([
      "Người ký: [Người ký]",
      "Ngày ký: 29/10/2026 09:05",
    ]);
  });
});
