import { open } from "@tauri-apps/plugin-dialog";
import { isTauri } from "../ipc/api";

export async function pickPdf(): Promise<string | null> {
  if (!isTauri()) return "C:\\Users\\DeanOS\\Downloads\\t.pdf";
  const path = await open({ multiple: false, filters: [{ name: "PDF", extensions: ["pdf"] }] });
  return typeof path === "string" ? path : null;
}
