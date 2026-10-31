// Setup packages found on a token's own volume. They are listed from the disk and never run.
import { Package } from "lucide-react";
import type { SetupInventory, SetupPackage } from "../../ipc/api";
import { formatBytes, installerFormatLabel, setupKindLabel, signatureText } from "../../lib/devices";
import { StatusChip } from "./StatusChip";

/** Only programs and installers are signed; drivers, scripts and archives get no signature line. */
const signed = (p: SetupPackage) => p.kind === "executable" || p.kind === "installer";

export function SetupPackageList({ setup, detailed = false }: { setup: SetupInventory; detailed?: boolean }) {
  return (
    <div className="flex flex-col">
      <ul aria-label="Gói cài đặt trên token" className="divide-y divide-separator">
        {setup.packages.map((p) => {
          const signature = signed(p) ? signatureText(p.signature) : null;
          // A plain Windows program already reads "Chương trình"; only a recognized installer engine adds a label.
          const engine = p.format && p.format !== "pe" ? installerFormatLabel[p.format] : null;
          const facts = [setupKindLabel[p.kind], engine, p.architecture, formatBytes(p.size)];
          return (
            <li key={p.name} className="flex items-start gap-3 px-4 py-2.5">
              <Package className="mt-0.5 size-4 shrink-0 text-muted" aria-hidden />
              <div className="min-w-0 flex-1">
                <div className="flex flex-wrap items-center gap-x-2 gap-y-1">
                  <span className="truncate font-mono text-sm">{p.name}</span>
                  {p.launchedByAutorun && <StatusChip tone="info">Được autorun mở</StatusChip>}
                </div>
                <div className="truncate text-xs text-muted">{facts.filter(Boolean).join(" · ")}</div>
                {signature && (
                  <div className="mt-1">
                    <StatusChip tone={signature.tone}>{signature.text}</StatusChip>
                  </div>
                )}
                {detailed && p.sha256 && <div className="break-all font-mono text-xs text-muted">SHA-256 {p.sha256}</div>}
              </div>
            </li>
          );
        })}
      </ul>
      <p className="bg-surface-secondary px-4 py-3 text-xs text-muted">
        {setup.autorun?.open && `autorun.inf mở ${setup.autorun.open}. `}
        DigiCore chỉ đọc danh sách này để nhận diện token. Không chạy, không cài đặt và không tin cậy gói nào từ đây.
        {setup.truncated && " Danh sách đã bị giới hạn."}
      </p>
    </div>
  );
}
