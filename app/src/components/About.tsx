import { useRef } from "react";
import { useAppInfo } from "../queries";
import { toast } from "./Toasts";
import { Panel } from "./ui/Section";

/** Taps on the logo that unlock developer mode (like Android's build-number trick). */
const TAPS_TO_UNLOCK = 10;
/** A pause longer than this restarts the count. */
const TAP_WINDOW_MS = 2000;
/** From this many taps on, say how many are left. */
const HINT_FROM = 5;

export function AboutPanel({ unlocked, onUnlock }: { unlocked: boolean; onUnlock: () => void }) {
  const info = useAppInfo();
  const taps = useRef({ count: 0, last: 0 });
  const onLogoTap = () => {
    if (unlocked) return;
    const now = Date.now();
    const t = taps.current;
    t.count = now - t.last > TAP_WINDOW_MS ? 1 : t.count + 1;
    t.last = now;
    const left = TAPS_TO_UNLOCK - t.count;
    if (left <= 0) {
      t.count = 0;
      onUnlock();
    } else if (t.count >= HINT_FROM) {
      toast.info(`Còn ${left} bước nữa để trở thành nhà phát triển.`);
    }
  };
  return (
    <div className="flex flex-col gap-6">
      <Panel>
        <div className="flex items-center gap-4 p-5">
          <button type="button" aria-label="Logo Digicore" onClick={onLogoTap} className="cursor-default rounded-md outline-none focus-visible:ring-2 focus-visible:ring-focus">
            <img src="/logo.svg" alt="" width={84} height={42} draggable={false} />
          </button>
          <div className="min-w-0 flex-1">
            <div className="text-base font-semibold">Digicore Signing Tool {info.data?.version}</div>
            <p className="text-sm text-muted">Công cụ hỗ trợ ký số sử dụng USB Token</p>
            <p className="selectable mt-1 truncate font-mono text-xs text-muted">{info.data?.configPath}</p>
          </div>
        </div>
      </Panel>
    </div>
  );
}


