// Approval prompt for signing requests from web pages (ESIGN WebSocket, CTSIGN API), sent by
// src-tauri/src/bridge.rs. Nothing is signed until the user picks a certificate here and presses
// "Ký"; closing, Esc or "Từ chối" declines. The backend owns the timeout; the countdown here only
// mirrors it and disables approval once it runs out.
import { Alert, Button, cn, Spinner } from "@heroui/react";
import { BadgeCheck, Globe, Lock, PenLine, TriangleAlert } from "lucide-react";
import { useEffect, useRef, useState } from "react";
import { api, isTauri, type BrowserSignPrompt } from "../ipc/api";
import { caBrand } from "../lib/brands";
import { BrandMark } from "./BrandMark";
import { certName, formatDate, pinNote } from "./CertCard";
import { Dialog } from "./ui/Dialog";
import { SecretInput } from "./ui/Fields";

const commandLabels: Record<string, string> = {
  CER_001: "Ký xác thực chứng thư",
  ONLINE_XML_CER_001: "Ký tờ khai trực tuyến",
  ONLINE_SUBMIT_SIGNING_001: "Ký nộp hồ sơ trực tuyến",
  CTS_SIGNHASH: "Ký hash SHA-256 qua CTSigningHub",
  CTS_SIGNPDF: "Ký PDF qua CTSigningHub",
};

/** Splits an origin so the host reads first and an insecure scheme stands out. */
function Origin({ origin }: { origin: string }) {
  let scheme = "";
  let host = origin;
  try {
    const u = new URL(origin);
    scheme = u.protocol.replace(":", "");
    host = u.host;
  } catch {
    // Not a URL (e.g. a native client name): show it as sent.
  }
  const secure = scheme === "https";
  return (
    <div className="flex items-center gap-3 rounded-lg border border-border bg-surface-secondary px-3.5 py-3">
      <span className={cn("grid size-9 shrink-0 place-items-center rounded-lg", secure ? "bg-accent-soft text-accent-text" : "bg-warning-soft text-warning")}>
        {secure ? <Lock className="size-4" /> : <Globe className="size-4" />}
      </span>
      <div className="min-w-0">
        <div className="text-xs text-muted">Yêu cầu từ</div>
        <div className="selectable text-base leading-6 font-semibold break-all">{host}</div>
        {scheme && (
          <div className={cn("text-xs", secure ? "text-muted" : "font-medium text-warning")}>
            {secure ? "Kết nối HTTPS" : `Giao thức ${scheme.toUpperCase()}, không mã hóa`} · {origin}
          </div>
        )}
      </div>
    </div>
  );
}

function useCountdown(prompt: BrowserSignPrompt | null) {
  const [left, setLeft] = useState(0);
  useEffect(() => {
    if (!prompt) return;
    const end = Date.now() + prompt.timeoutSecs * 1000;
    const tick = () => setLeft(Math.max(0, Math.round((end - Date.now()) / 1000)));
    tick();
    const t = setInterval(tick, 1000);
    return () => clearInterval(t);
  }, [prompt]);
  return left;
}

export function BrowserSignDialog() {
  const [prompt, setPrompt] = useState<BrowserSignPrompt | null>(null);
  const [certId, setCertId] = useState("");
  const [pin, setPin] = useState("");
  const [busy, setBusy] = useState(false);
  // Guards against a second answer before React re-renders the disabled buttons.
  const answered = useRef<number | null>(null);
  const left = useCountdown(prompt);

  useEffect(() => {
    let disposed = false;
    const unlisten: (() => void)[] = [];
    const show = (p: BrowserSignPrompt | null) => {
      if (disposed || !p) return;
      answered.current = null;
      setPrompt(p);
      setCertId(p.certificates[0]?.id ?? "");
      setPin("");
      setBusy(false);
    };
    api.esignPending().then(show);
    if (!isTauri()) return;
    import("@tauri-apps/api/event").then(({ listen }) => {
      listen<BrowserSignPrompt>("esign-sign-request", (e) => show(e.payload)).then((fn) => (disposed ? fn() : unlisten.push(fn)));
      listen<number>("esign-sign-closed", (e) => setPrompt((p) => (p?.id === e.payload ? null : p))).then((fn) =>
        disposed ? fn() : unlisten.push(fn),
      );
    });
    return () => {
      disposed = true;
      unlisten.forEach((fn) => fn());
    };
  }, []);

  if (!prompt) return null;
  const cert = prompt.certificates.find((c) => c.id === certId);
  // A PIN sent by the page is never used, so the user always has to type it.
  const needsPin = !!cert?.needsPin;
  const expired = left <= 0;

  const answer = (sign: boolean) => {
    if (answered.current === prompt.id) return;
    answered.current = prompt.id;
    setBusy(true);
    const id = prompt.id;
    // The PIN goes straight to the signing request and is cleared here.
    api.esignAnswer(id, sign ? certId : null, sign && pin ? pin : null).finally(() => {
      setPin("");
      setPrompt((p) => (p?.id === id ? null : p));
    });
  };

  const label = commandLabels[prompt.code] ?? prompt.code;
  const mm = Math.floor(left / 60);
  const ss = String(left % 60).padStart(2, "0");
  const canSign = !busy && !expired && !!cert && (!needsPin || !!pin);

  return (
    <Dialog
      isOpen
      onClose={() => answer(false)}
      isDismissable={!busy}
      size="md"
      className="sm:max-w-[500px]"
      title={prompt.code.startsWith("CTS_") ? "Ứng dụng hoặc trang web yêu cầu ký số" : "Trang thuế điện tử yêu cầu ký số"}
      footer={
        <>
          <span role="timer" aria-live="off" className={cn("mr-auto text-xs tabular-nums", left < 30 ? "font-medium text-danger" : "text-muted")}>
            {expired ? "Yêu cầu đã hết hạn" : `Tự hủy sau ${mm}:${ss}`}
          </span>
          <Button variant="tertiary" isDisabled={busy} onPress={() => answer(false)}>
            Từ chối
          </Button>
          <Button isDisabled={!canSign} onPress={() => answer(true)}>
            {busy ? <Spinner size="sm" color="current" /> : <PenLine className="size-4" />}
            {busy ? "Đang gửi…" : "Ký"}
          </Button>
        </>
      }
    >
      <form
        className="flex flex-col gap-4"
        onSubmit={(e) => {
          e.preventDefault();
          if (canSign) answer(true);
        }}
      >
        <Origin origin={prompt.origin} />
        {prompt.pinProvided && (
          <Alert status="warning">
            <Alert.Indicator />
            <Alert.Content>
              <Alert.Title>Trang web đã gửi kèm mã PIN</Alert.Title>
              <Alert.Description>
                DigiCore không dùng mã PIN do trang gửi.{" "}
                {needsPin ? "Hãy tự nhập mã PIN ở ô bên dưới." : cert?.source === "store" ? "Windows sẽ tự hỏi PIN của token khi cần." : "Chứng thư này không cần nhập PIN ở đây."}
              </Alert.Description>
            </Alert.Content>
          </Alert>
        )}
        <dl className="grid grid-cols-[8.5rem_minmax(0,1fr)] gap-x-3 gap-y-1.5 text-sm">
          <dt className="text-muted">Thao tác</dt>
          <dd>
            {label} <span className="font-mono text-xs text-muted">{prompt.code}</span>
          </dd>
          {prompt.count > 1 && (
            <>
              <dt className="text-muted">Số mục ký</dt>
              <dd>{prompt.count}</dd>
            </>
          )}
          {prompt.tin && (
            <>
              <dt className="text-muted">Mã số thuế</dt>
              <dd className="font-mono text-xs leading-5">{prompt.tin}</dd>
            </>
          )}
          {prompt.fingerprint && (
            <>
              <dt className="text-muted">Mã nhận diện (SHA-256)</dt>
              <dd className="selectable font-mono text-xs leading-5 break-all">{prompt.fingerprint}</dd>
            </>
          )}
        </dl>

        <fieldset className="flex flex-col gap-1.5">
          <legend className="mb-1.5 text-sm font-medium">Ký bằng chứng thư</legend>
          {prompt.certificates.length ? (
            <div role="radiogroup" aria-label="Chứng thư" className="flex max-h-48 flex-col gap-1.5 overflow-y-auto p-0.5">
              {prompt.certificates.map((c) => {
                const on = c.id === certId;
                return (
                  <label
                    key={c.id}
                    className={cn(
                      "flex cursor-pointer items-center gap-2.5 rounded-lg border px-3 py-2 transition-colors has-[:focus-visible]:ring-2 has-[:focus-visible]:ring-focus",
                      on ? "border-accent bg-row-selected" : "border-border hover:bg-row-hover",
                      busy && "pointer-events-none opacity-60",
                    )}
                  >
                    <input type="radio" name="browser-cert" className="sr-only" checked={on} disabled={busy} onChange={() => setCertId(c.id)} />
                    <span aria-hidden="true" className={cn("grid size-4 shrink-0 place-items-center rounded-full border", on ? "border-accent bg-accent" : "border-field-border bg-surface")}>
                      {on && <span className="size-1.5 rounded-full bg-white" />}
                    </span>
                    <BrandMark brand={caBrand(c)} fallback={BadgeCheck} size="sm" />
                    <span className="min-w-0 flex-1">
                      <span className="block truncate text-sm font-medium">{certName(c)}</span>
                      <span className="block truncate text-xs text-muted">
                        {[c.fields.taxCode && `MST ${c.fields.taxCode}`, c.issuerName, `đến ${formatDate(c.validTo)}`].filter(Boolean).join(" · ")}
                      </span>
                    </span>
                  </label>
                );
              })}
            </div>
          ) : (
            <p className="flex items-center gap-2 text-sm text-danger">
              <TriangleAlert className="size-4" />
              Không có chứng thư còn hiệu lực khớp yêu cầu. Chỉ có thể từ chối.
            </p>
          )}
          {cert && !prompt.pinProvided && <p className="text-xs text-muted">{pinNote(cert)}</p>}
        </fieldset>

        {needsPin && (
          <SecretInput label="Mã PIN của USB token" value={pin} onChange={setPin} showLabel="Hiện mã PIN" hideLabel="Ẩn mã PIN" autoFocus />
        )}
        <p className="text-xs text-muted">
          Chỉ bấm Ký khi chính bạn vừa yêu cầu thao tác này trên trang ở trên. DigiCore không tự duyệt yêu cầu nào, kể cả từ trang quen.
          {prompt.sha1 && " Lệnh này dùng SHA-1 theo đúng plugin gốc của cổng thuế."}
        </p>
        <button type="submit" hidden />
      </form>
    </Dialog>
  );
}
