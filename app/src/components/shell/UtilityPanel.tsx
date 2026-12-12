import { Button, Modal } from "@heroui/react";
import { ArrowLeft, X } from "lucide-react";
import { useApp } from "../../stores/app";
import { useDeveloperMode } from "../../queries";
import { CertificatesView } from "../views/CertificatesView";
import { HistoryView } from "../views/HistoryView";
import { ServicesView } from "../views/ServicesView";
import { SettingsView } from "../views/SettingsView";

const tools = {
  certificates: { label: "Chứng thư & USB token", View: CertificatesView },
  history: { label: "Lịch sử hoạt động", View: HistoryView },
  settings: { label: "Cài đặt", View: SettingsView },
  services: { label: "Dịch vụ kết nối", View: ServicesView },
};

/** Tools sit above the current workspace, so closing them restores the same PDF and placement. */
export function UtilityPanel() {
  const route = useApp((s) => s.route);
  const workspace = useApp((s) => s.workspaceRoute);
  const setRoute = useApp((s) => s.setRoute);
  const developer = useDeveloperMode();
  const tool = route in tools ? tools[route as keyof typeof tools] : null;
  const close = () => setRoute(workspace);
  if (!tool) return null;
  const { View, label } = route === "services" && !developer ? tools.settings : tool;
  return (
    <Modal.Backdrop isOpen onOpenChange={(open) => !open && close()} isDismissable={false} className="bg-black/25">
      <Modal.Container size="full" placement="center" className="p-4 max-sm:p-2">
        <Modal.Dialog aria-label={label} className="utility-panel flex h-full max-h-[calc(100dvh-32px)] w-full max-w-[1160px] flex-col gap-0 overflow-hidden rounded-2xl border border-border bg-surface p-0 shadow-xl">
          <header className="flex h-12 shrink-0 items-center justify-between gap-3 border-b border-border bg-surface-secondary px-4">
            <Button variant="ghost" size="sm" onPress={close}><ArrowLeft className="size-4" />Quay lại</Button>
            <span className="text-xs text-muted">{label}</span>
            <Button variant="ghost" size="sm" isIconOnly aria-label={`Đóng ${label}`} onPress={close}><X className="size-4" /></Button>
          </header>
          <div className="min-h-0 flex-1"><View /></div>
        </Modal.Dialog>
      </Modal.Container>
    </Modal.Backdrop>
  );
}
