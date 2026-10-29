import { useAppInfo } from "../queries";
import { Panel } from "./ui/Section";

export function AboutPanel() {
  const info = useAppInfo();
  return (
    <div className="flex flex-col gap-6">
      <Panel>
        <div className="flex items-center gap-4 p-5">
          <img src="/logo.svg" alt="" width={84} height={42} draggable={false} />
          <div className="min-w-0 flex-1">
            <div className="text-base font-semibold">Digicore Signing Tool {info.data?.version}</div>
            <p className="text-[13px] text-muted">Công cụ hỗ trợ ký số sử dụng USB Token</p>
            <p className="selectable mt-1 truncate font-mono text-xs text-muted">{info.data?.configPath}</p>
          </div>
        </div>
      </Panel>
    </div>
  );
}


