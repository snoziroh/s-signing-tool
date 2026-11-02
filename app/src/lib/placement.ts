// Stamp placement as fractions of the page (top-left corner), the same model a click produces.
import type { Placement } from "../stores/app";

/** Stamp size in PDF points; must match src-tauri/src/stamp.rs. */
export const STAMP_W = 230;
export const STAMP_H = 95;

/** Stamp size as fractions of a page measured in PDF points. */
export function stampFraction(pageWidth: number, pageHeight: number) {
  return { w: STAMP_W / pageWidth, h: STAMP_H / pageHeight };
}

/** Keyboard placement: bottom-right of the page with a 6% margin, never outside it. */
export function defaultPlacement(page: number, pageWidth: number, pageHeight: number): Placement {
  const { w, h } = stampFraction(pageWidth, pageHeight);
  return { page, x: Math.max(0, 1 - w - 0.06), y: Math.max(0, 1 - h - 0.06) };
}

/** Move a placed stamp by a fraction of the page, clamped exactly like a drag. */
export function nudge(p: Placement, dx: number, dy: number, w: number, h: number): Placement {
  return {
    page: p.page,
    x: Math.min(Math.max(p.x + dx, 0), 1 - w),
    y: Math.min(Math.max(p.y + dy, 0), 1 - h),
  };
}
