import { describe, expect, it } from "vitest";
import { defaultPlacement, nudge, stampFraction } from "./placement";

// A4 portrait in PDF points.
const A4 = [595.28, 841.89] as const;

describe("stamp placement", () => {
  it("sizes the stamp as the same fraction the click handler uses", () => {
    const { w, h } = stampFraction(...A4);
    expect(w).toBeCloseTo(230 / 595.28);
    expect(h).toBeCloseTo(95 / 841.89);
  });

  it("puts the keyboard placement inside the page", () => {
    const p = defaultPlacement(3, ...A4);
    const { w, h } = stampFraction(...A4);
    expect(p.page).toBe(3);
    expect(p.x).toBeGreaterThanOrEqual(0);
    expect(p.y).toBeGreaterThanOrEqual(0);
    expect(p.x + w).toBeLessThanOrEqual(1);
    expect(p.y + h).toBeLessThanOrEqual(1);
  });

  it("never places a stamp at a negative offset on a page smaller than the stamp", () => {
    const p = defaultPlacement(1, 200, 80);
    expect(p.x).toBe(0);
    expect(p.y).toBe(0);
  });

  it("clamps nudges at every edge and keeps the page", () => {
    const w = 0.4;
    const h = 0.1;
    expect(nudge({ page: 2, x: 0.01, y: 0.5 }, -0.05, 0, w, h)).toEqual({ page: 2, x: 0, y: 0.5 });
    expect(nudge({ page: 2, x: 0.59, y: 0.5 }, 0.05, 0, w, h)).toEqual({ page: 2, x: 0.6, y: 0.5 });
    expect(nudge({ page: 2, x: 0.2, y: 0.88 }, 0, 0.05, w, h)).toEqual({ page: 2, x: 0.2, y: 0.9 });
    expect(nudge({ page: 2, x: 0.2, y: 0.02 }, 0, -0.05, w, h)).toEqual({ page: 2, x: 0.2, y: 0 });
  });
});
