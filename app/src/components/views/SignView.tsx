import { Alert, Button, cn, Kbd, Spinner } from "@heroui/react";
import { open, save } from "@tauri-apps/plugin-dialog";
import {
  BadgeCheck,
  ChevronLeft,
  ChevronRight,
  CircleCheck,
  Circle,
  FileText,
  FolderOpen,
  Image as ImageIcon,
  MapPin,
  PenLine,
  RefreshCw,
  ShieldCheck,
  TriangleAlert,
  Upload,
  Usb,
  X,
  ZoomIn,
  ZoomOut,
} from "lucide-react";
import type { PDFDocumentProxy } from "pdfjs-dist";
import { useCallback, useEffect, useMemo, useState, type ReactNode } from "react";
import { api, isTauri, type Certificate, type Preferences } from "../../ipc/api";
import { caBrand } from "../../lib/brands";
import { openPdf } from "../../lib/pdf";
import { defaultPlacement } from "../../lib/placement";
import { stampLines } from "../../lib/stamp";
import { useDevices } from "../../lib/useDevices";
import { deviceStages, deviceSummary } from "../../lib/devices";
import { useCertificates, usePreferences } from "../../queries";
import { fileName, useApp } from "../../stores/app";
import { BrandMark } from "../BrandMark";
import { certName, expiresSoon, formatDate, pinNote, sourceLabel, validity } from "../CertCard";
import { PdfViewer } from "../PdfViewer";
import { toast } from "../Toasts";
import { Dialog } from "../ui/Dialog";
import { Dropzone } from "../ui/Dropzone";
import { SecretInput, SelectField, TextInput } from "../ui/Fields";
import { IconButton } from "../ui/IconButton";
import { Subhead } from "../ui/Section";
import { Segmented } from "../ui/Segmented";
import { StatusChip, StatusDot } from "../ui/StatusChip";
import { VerifyResults } from "./VerifyView";

export async function pickPdf(): Promise<string | null> {
  if (!isTauri()) return "C:\\Users\\DeanOS\\Downloads\\t.pdf";
  const path = await open({ multiple: false, filters: [{ name: "PDF", extensions: ["pdf"] }] });
  return typeof path === "string" ? path : null;
}

/** The template picked on this screen, or the default one from settings. */
function templateIndex(prefs: Preferences | undefined, picked: number | null) {
  if (!prefs) return 0;
  const i = picked ?? prefs.defaultTemplate;
  return i < prefs.templates.length ? i : prefs.defaultTemplate;
}

const folderOf = (path: string) => path.slice(0, Math.max(0, path.length - fileName(path).length)).replace(/[\\/]$/, "");

/* ---------------------------------------------------------------- start screen */

/** What the signer needs before opening a document: usable certificates and plugged tokens. */
function Readiness() {
  const certs = useCertificates();
  const { entries, scanning } = useDevices({ detail: false });
  const setRoute = useApp((s) => s.setRoute);
  const list = certs.data?.certificates ?? [];
  const usable = list.filter((c) => c.validNow);
  return (
    <section aria-labelledby="ready-title" className="rounded-xl border border-border bg-surface-secondary/60">
      <div className="flex items-center justify-between gap-3 px-4 pt-3.5 pb-2">
        <h2 id="ready-title" className="text-sm font-semibold">
          Sẵn sàng ký
        </h2>
        <Button size="sm" variant="ghost" onPress={() => setRoute("certificates")}>
          Chứng thư số
          <ChevronRight className="size-4" />
        </Button>
      </div>
      <ul className="flex flex-col gap-2.5 px-4 pb-4 text-sm">
        <li className="flex items-start gap-2.5">
          <BadgeCheck className={cn("mt-0.5 size-4 shrink-0", usable.length ? "text-success" : "text-muted")} />
          <span className="min-w-0">
            {certs.isLoading
              ? "Đang đọc chứng thư…"
              : usable.length
                ? `${usable.length} chứng thư còn hiệu lực có thể dùng để ký`
                : list.length
                  ? "Không có chứng thư còn hiệu lực"
                  : "Chưa có chứng thư. Cắm USB token hoặc nhập tệp P12/PFX."}
          </span>
        </li>
        {entries.length === 0 ? (
          <li className="flex items-start gap-2.5 text-muted">
            <Usb className="mt-0.5 size-4 shrink-0" />
            Chưa cắm USB token
          </li>
        ) : (
          entries.map((e) => {
            const s = deviceSummary(deviceStages(e, scanning));
            return (
              <li key={e.key} className="flex items-start gap-2.5">
                <Usb className="mt-0.5 size-4 shrink-0 text-muted" />
                <span className="min-w-0 flex-1">
                  <span className="block truncate">{e.name}</span>
                  <span className="flex items-center gap-1.5 text-xs text-muted">
                    <StatusDot tone={s.tone} />
                    {s.text}
                  </span>
                </span>
              </li>
            );
          })
        )}
      </ul>
    </section>
  );
}

function StartScreen() {
  const { openFile, recent } = useApp();
  const choose = async () => {
    const path = await pickPdf();
    if (path) openFile(path);
  };
  return (
    <div className="h-full overflow-y-auto">
      <div className="mx-auto flex max-w-5xl flex-col gap-6 px-8 pt-8 pb-10 max-[1100px]:px-6">
        <header>
          <h1 className="text-xl font-semibold tracking-[-0.01em]">Ký tài liệu</h1>
          <p className="mt-0.5 text-sm text-muted">Mở tệp PDF, đặt chữ ký trên trang, chọn chứng thư rồi ký.</p>
        </header>
        <div className="grid grid-cols-[minmax(0,1.5fr)_minmax(0,1fr)] gap-6 max-[1100px]:grid-cols-1">
          <Dropzone
            icon={Upload}
            title="Kéo thả tệp PDF vào cửa sổ"
            hint={
              <>
                hoặc chọn tệp trên máy tính · <Kbd className="align-middle"><Kbd.Content>Ctrl+O</Kbd.Content></Kbd>
              </>
            }
            onActivate={choose}
            className="min-h-64"
            action={
              <Button onPress={choose}>
                <FolderOpen className="size-4" />
                Chọn tệp PDF
              </Button>
            }
          />
          <Readiness />
        </div>
        <section aria-labelledby="recent-title" className="flex flex-col gap-2">
          <h2 id="recent-title" className="text-sm font-semibold">
            Tài liệu gần đây
          </h2>
          {recent.length ? (
            <ul className="divide-y divide-separator overflow-hidden rounded-xl border border-border">
              {recent.map((path) => (
                <li key={path}>
                  <button
                    type="button"
                    onClick={() => openFile(path)}
                    className="flex w-full cursor-pointer items-center gap-3 px-4 py-2.5 text-left outline-none transition-colors hover:bg-row-hover focus-visible:bg-row-hover focus-visible:ring-2 focus-visible:ring-focus focus-visible:ring-inset"
                  >
                    <FileText className="size-4 shrink-0 text-danger" />
                    <span className="min-w-0 flex-1">
                      <span className="block truncate text-sm font-medium">{fileName(path)}</span>
                      <span className="block truncate text-xs text-muted">{folderOf(path)}</span>
                    </span>
                    <ChevronRight className="size-4 shrink-0 text-muted" />
                  </button>
                </li>
              ))}
            </ul>
          ) : (
            <p className="text-sm text-muted">Các tệp bạn mở để ký sẽ hiện ở đây.</p>
          )}
        </section>
      </div>
    </div>
  );
}

/* ---------------------------------------------------------------- inspector */

/** Stamp preview in the PDF's "Signed by" bracket style. */
export function StampPreview({ lines }: { lines: string[] }) {
  return (
    <div className="signed-by">
      {lines.map((l, i) => {
        const [k, ...v] = l.split(": ");
        return v.length ? (
          <div key={i}>
            <span className="text-[#555]">{k}:</span> {v.join(": ")}
          </div>
        ) : (
          <div key={i}>{l}</div>
        );
      })}
    </div>
  );
}

function InspectorSection({ title, aside, children, id }: { title: string; aside?: ReactNode; children: ReactNode; id: string }) {
  return (
    <section aria-labelledby={id} className="flex flex-col gap-2.5 px-4 py-4">
      <Subhead id={id} aside={aside}>
        {title}
      </Subhead>
      {children}
    </section>
  );
}

/** Certificates as a radio list; native radios keep arrow-key selection, the row shows the focus ring. */
function CertificatePicker({ list, selected, onSelect }: { list: Certificate[]; selected?: Certificate; onSelect: (id: string) => void }) {
  return (
    <div role="radiogroup" aria-label="Chứng thư ký" className="flex max-h-[15.5rem] flex-col gap-1.5 overflow-y-auto p-0.5">
      {list.map((c) => {
        const st = validity(c);
        const on = c.id === selected?.id;
        return (
          <label
            key={c.id}
            className={cn(
              "flex cursor-pointer gap-2.5 rounded-lg border px-3 py-2.5 transition-colors has-[:focus-visible]:ring-2 has-[:focus-visible]:ring-focus",
              on ? "border-accent bg-row-selected" : "border-border hover:bg-row-hover",
            )}
          >
            <input type="radio" name="sign-cert" className="sr-only" checked={on} onChange={() => onSelect(c.id)} />
            <span
              aria-hidden="true"
              className={cn("mt-0.5 grid size-4 shrink-0 place-items-center rounded-full border", on ? "border-accent bg-accent" : "border-field-border bg-surface")}
            >
              {on && <span className="size-1.5 rounded-full bg-white" />}
            </span>
            <span className="min-w-0 flex-1">
              <span className="block truncate text-sm font-medium" title={certName(c)}>
                {certName(c)}
              </span>
              <span className="mt-0.5 flex min-w-0 items-center gap-1.5 text-xs text-muted">
                <BrandMark brand={caBrand(c)} fallback={BadgeCheck} size="xs" />
                <span className="truncate">{[c.issuerName, c.fields.taxCode && `MST ${c.fields.taxCode}`, sourceLabel[c.source]].filter(Boolean).join(" · ")}</span>
              </span>
              <span className="mt-1.5 flex flex-wrap items-center gap-x-2 gap-y-1">
                <StatusChip tone={st.tone}>{st.text}</StatusChip>
                <span className="text-xs text-muted tabular-nums">đến {formatDate(c.validTo)}</span>
              </span>
            </span>
          </label>
        );
      })}
    </div>
  );
}

interface Requirement {
  ok: boolean;
  text: string;
}

function SignPanel({
  doc,
  lines,
  page,
  onSigned,
}: {
  doc: PDFDocumentProxy;
  lines: string[];
  page: number;
  onSigned: (output: string) => void;
}) {
  const app = useApp();
  const certs = useCertificates();
  const prefs = usePreferences();
  const [pin, setPin] = useState("");
  const [busy, setBusy] = useState(false);
  const [confirming, setConfirming] = useState(false);
  const [signError, setSignError] = useState<string | null>(null);
  const [editPath, setEditPath] = useState(false);
  const list = certs.data?.certificates ?? [];
  const cert = list.find((c) => c.id === app.certId) ?? list[0];
  const tplIndex = templateIndex(prefs.data, app.templateIndex);
  const template = prefs.data?.templates[tplIndex];

  useEffect(() => {
    if (list[0] && !list.some((c) => c.id === app.certId)) app.setCert(list[0].id);
  }, [list.length]); // eslint-disable-line react-hooks/exhaustive-deps

  const placed = app.mode === 2 || !!app.placement;
  const requirements: Requirement[] = [
    { ok: !!cert, text: "Chọn chứng thư ký" },
    { ok: placed, text: "Bấm vào trang để đặt chữ ký" },
    { ok: !!template, text: "Chọn mẫu chữ ký" },
    { ok: !!app.output.trim(), text: "Chọn nơi lưu tệp đã ký" },
  ];
  const missing = requirements.filter((r) => !r.ok);
  const ready = missing.length === 0;

  const openConfirm = () => {
    setSignError(null);
    setPin("");
    setConfirming(true);
  };

  const sign = async () => {
    if (busy || !cert || !template || !app.file) return;
    if (cert.needsPin && !pin) return;
    setBusy(true);
    setSignError(null);
    try {
      const result = await api.signPdf({
        input: app.file,
        output: app.output,
        certId: cert.id,
        pin: pin || undefined,
        page: app.placement?.page ?? 1,
        x: app.placement?.x ?? 0,
        y: app.placement?.y ?? 0,
        mode: app.mode,
        template,
        note: app.note,
        reason: prefs.data?.reason,
        location: prefs.data?.location,
      });
      setConfirming(false);
      toast.ok("Đã ký số", `${fileName(result.output)} · ${result.signatures} chữ ký`);
      onSigned(result.output);
    } catch (e) {
      setSignError(String(e));
      toast.error("Không ký được tài liệu", e);
    } finally {
      setPin("");
      setBusy(false);
    }
  };

  const chooseOutput = async () => {
    if (!isTauri()) {
      setEditPath(true);
      return;
    }
    const path = await save({ defaultPath: app.output, filters: [{ name: "PDF", extensions: ["pdf"] }] });
    if (path) app.setOutput(path);
  };

  /** Keyboard alternative to clicking the page: bottom-right of the current page, same fractions as a click. */
  const placeOnPage = async () => {
    const v = (await doc.getPage(page)).getViewport({ scale: 1 });
    app.setPlacement(defaultPlacement(page, v.width, v.height));
  };

  const modeText = app.mode === 2 ? "Vô hình — không hiện trên trang" : app.mode === 1 ? `Ghi chú trên trang ${app.placement?.page ?? "?"}` : `Chữ ký trên trang ${app.placement?.page ?? "?"}`;
  const st = cert ? validity(cert) : null;

  return (
    <aside aria-label="Thiết lập ký" className="flex w-[340px] shrink-0 flex-col border-l border-border bg-surface max-[1100px]:w-[300px]">
      <div className="min-h-0 flex-1 divide-y divide-separator overflow-y-auto">
        <InspectorSection
          id="insp-cert"
          title="Chứng thư ký"
          aside={
            <IconButton label="Tìm lại chứng thư" placement="left" onPress={() => certs.rescan.mutate()} isDisabled={certs.rescan.isPending}>
              <RefreshCw className={cn("size-4", certs.rescan.isPending && "animate-spin")} />
            </IconButton>
          }
        >
          {certs.isLoading ? (
            <div className="flex items-center gap-2 text-sm text-muted">
              <Spinner size="sm" /> Đang đọc chứng thư…
            </div>
          ) : list.length ? (
            <>
              <CertificatePicker list={list} selected={cert} onSelect={app.setCert} />
              {cert && <p className="text-xs text-muted">{pinNote(cert)}</p>}
              {cert && !cert.validNow && (
                <p className="flex items-start gap-1.5 text-xs text-danger">
                  <TriangleAlert className="mt-0.5 size-3.5 shrink-0" />
                  Chứng thư đã hết hoặc chưa đến hiệu lực; chữ ký có thể không được chấp nhận.
                </p>
              )}
            </>
          ) : (
            <div className="flex flex-col items-start gap-2 text-sm text-muted">
              <p>Chưa có chứng thư. Cắm USB token rồi bấm Tìm lại, hoặc nhập tệp P12/PFX.</p>
              <Button size="sm" variant="secondary" onPress={() => app.setRoute("certificates")}>
                Mở Chứng thư số
              </Button>
            </div>
          )}
        </InspectorSection>

        <InspectorSection id="insp-place" title="Hiển thị và vị trí">
          <Segmented
            label="Kiểu chữ ký"
            fullWidth
            value={String(app.mode)}
            onChange={(v) => app.setMode(Number(v))}
            items={[
              { id: "0", label: "Chữ ký" },
              { id: "1", label: "Ghi chú" },
              { id: "2", label: "Vô hình" },
            ]}
          />
          {app.mode === 1 && <TextInput label="Nội dung ghi chú" hideLabel placeholder="Nội dung ghi chú" value={app.note} onChange={app.setNote} />}
          {app.mode === 2 ? (
            <p className="text-xs text-muted">Chữ ký số được nhúng vào tệp nhưng không hiện trên trang nào.</p>
          ) : app.placement ? (
            <div className="flex items-center gap-2 text-xs">
              <MapPin className="size-3.5 shrink-0 text-accent-text" />
              <span className="min-w-0 flex-1">
                <span className="font-medium">Trang {app.placement.page}</span>
                <span className="text-muted"> · kéo, dùng phím mũi tên hoặc bấm chỗ khác</span>
              </span>
              <Button size="sm" variant="ghost" className="h-7 px-2 text-xs" onPress={() => app.setPlacement(null)}>
                Bỏ
              </Button>
            </div>
          ) : (
            <div className="flex flex-wrap items-center gap-2 text-xs">
              <span className="flex min-w-0 flex-1 items-center gap-1.5 font-medium text-accent-text">
                <span className="size-1.5 shrink-0 animate-pulse rounded-full bg-accent" />
                Bấm vào trang để đặt chữ ký
              </span>
              <Button size="sm" variant="secondary" className="h-7 px-2 text-xs" onPress={placeOnPage}>
                Đặt ở trang {page}
              </Button>
            </div>
          )}
        </InspectorSection>

        {app.mode === 0 && prefs.data && (
          <InspectorSection
            id="insp-tpl"
            title="Mẫu chữ ký"
            aside={
              <Button size="sm" variant="ghost" className="h-7 px-2 text-xs text-accent-text" onPress={() => app.setRoute("settings")}>
                Quản lý mẫu
              </Button>
            }
          >
            <SelectField
              label="Mẫu chữ ký"
              hideLabel
              value={String(tplIndex)}
              onChange={(v) => app.setTemplateIndex(Number(v))}
              options={prefs.data.templates.map((t, i) => ({ value: String(i), label: t.name + (i === prefs.data!.defaultTemplate ? " (mặc định)" : "") }))}
            />
            {template && template.appearance !== 1 && lines.length > 0 && <StampPreview lines={lines} />}
            {template && template.appearance !== 2 && !template.image_path && (
              <p className="text-xs text-warning">Mẫu dùng ảnh nhưng chưa chọn ảnh chữ ký.</p>
            )}
          </InspectorSection>
        )}

        <InspectorSection id="insp-out" title="Lưu tệp đã ký">
          <div className="flex items-center gap-2.5">
            <FileText className="size-4 shrink-0 text-danger" />
            <span className="min-w-0 flex-1">
              <span className="block truncate text-sm font-medium" title={app.output}>
                {app.output ? fileName(app.output) : "Chưa chọn"}
              </span>
              <span className="block truncate text-xs text-muted" title={folderOf(app.output)}>
                {folderOf(app.output)}
              </span>
            </span>
            <Button size="sm" variant="secondary" onPress={chooseOutput}>
              <FolderOpen className="size-4" />
              Đổi…
            </Button>
          </div>
          {editPath ? (
            <TextInput label="Đường dẫn tệp đã ký" hideLabel mono value={app.output} onChange={app.setOutput} autoFocus />
          ) : (
            <button type="button" className="self-start text-xs text-accent-text hover:underline focus-visible:underline" onClick={() => setEditPath(true)}>
              Sửa đường dẫn
            </button>
          )}
        </InspectorSection>
      </div>

      <div className="shrink-0 border-t border-border bg-surface-secondary/50 p-4">
        {missing.length ? (
          <ul aria-label="Cần hoàn tất trước khi ký" className="mb-3 flex flex-col gap-1">
            {requirements.map((r) => (
              <li key={r.text} className={cn("flex items-center gap-2 text-xs", r.ok ? "text-muted" : "text-foreground")}>
                {r.ok ? <CircleCheck className="size-3.5 shrink-0 text-success" /> : <Circle className="size-3.5 shrink-0 text-muted" />}
                {r.text}
              </li>
            ))}
          </ul>
        ) : (
          cert && (
            <p className="mb-3 truncate text-xs text-muted" title={certName(cert)}>
              {modeText} · {certName(cert)}
            </p>
          )
        )}
        <Button fullWidth size="lg" isDisabled={!ready || busy} onPress={openConfirm}>
          <PenLine className="size-4" />
          Ký số…
        </Button>
      </div>

      <Dialog
        isOpen={confirming}
        onClose={() => setConfirming(false)}
        isDismissable={!busy}
        title="Xác nhận ký số"
        description="Kiểm tra lại trước khi ký. Thao tác ký không hoàn tác được trên tệp đã lưu."
        className="sm:max-w-[520px]"
        footer={
          <>
            <Button variant="tertiary" isDisabled={busy} onPress={() => setConfirming(false)}>
              Hủy
            </Button>
            <Button isDisabled={busy || (!!cert?.needsPin && !pin)} onPress={sign}>
              {busy ? <Spinner size="sm" color="current" /> : <PenLine className="size-4" />}
              {busy ? "Đang ký…" : "Ký số"}
            </Button>
          </>
        }
      >
        {cert && (
          <form
            className="flex flex-col gap-4"
            onSubmit={(e) => {
              e.preventDefault();
              sign();
            }}
          >
            <dl className="grid grid-cols-[6.5rem_minmax(0,1fr)] gap-x-3 gap-y-2 text-sm">
              <dt className="text-muted">Tài liệu</dt>
              <dd className="min-w-0">
                <span className="block truncate font-medium">{fileName(app.file ?? "")}</span>
                <span className="text-xs text-muted">{doc.numPages} trang</span>
              </dd>
              <dt className="text-muted">Chứng thư</dt>
              <dd className="min-w-0">
                <span className="block truncate font-medium">{certName(cert)}</span>
                <span className="block truncate text-xs text-muted">
                  {[cert.issuerName, cert.fields.taxCode && `MST ${cert.fields.taxCode}`, `hiệu lực đến ${formatDate(cert.validTo)}`].filter(Boolean).join(" · ")}
                </span>
              </dd>
              <dt className="text-muted">Hiển thị</dt>
              <dd>{modeText}</dd>
              <dt className="text-muted">Lưu thành</dt>
              <dd className="selectable min-w-0 font-mono text-xs leading-5 break-all">{app.output}</dd>
              {(prefs.data?.reason || prefs.data?.location) && (
                <>
                  <dt className="text-muted">Lý do · nơi ký</dt>
                  <dd>{[prefs.data?.reason, prefs.data?.location].filter(Boolean).join(" · ")}</dd>
                </>
              )}
            </dl>
            {app.mode !== 2 && lines.length > 0 && <StampPreview lines={lines} />}
            {st && st.tone !== "ok" && (
              <Alert status={st.tone === "fail" ? "danger" : "warning"}>
                <Alert.Indicator />
                <Alert.Content>
                  <Alert.Title>{!cert.validNow ? "Chứng thư không còn hiệu lực" : "Chứng thư sắp hết hạn"}</Alert.Title>
                  <Alert.Description>
                    {!cert.validNow ? "Chữ ký có thể không được bên nhận chấp nhận." : expiresSoon(cert.validTo) && `Hết hạn ngày ${formatDate(cert.validTo)}.`}
                  </Alert.Description>
                </Alert.Content>
              </Alert>
            )}
            {cert.needsPin && (
              <SecretInput label="Mã PIN của USB token" value={pin} onChange={setPin} showLabel="Hiện mã PIN" hideLabel="Ẩn mã PIN" autoFocus />
            )}
            {signError && (
              <Alert status="danger">
                <Alert.Indicator />
                <Alert.Content>
                  <Alert.Title>Không ký được tài liệu</Alert.Title>
                  <Alert.Description className="selectable break-words">{signError}</Alert.Description>
                </Alert.Content>
              </Alert>
            )}
            <p className="text-xs text-muted">
              {busy
                ? "Đang ký. Không rút USB token cho đến khi hoàn tất."
                : `Chữ ký gắn với chứng thư đã chọn và được nhúng vào tệp mới; tệp gốc không bị sửa. ${cert.source === "store" ? "Windows sẽ hỏi PIN của token nếu cần." : ""}`}
            </p>
            <button type="submit" hidden />
          </form>
        )}
      </Dialog>
    </aside>
  );
}

/* ---------------------------------------------------------------- workspace */

function PageInput({ page, pages, onJump }: { page: number; pages: number; onJump: (p: number) => void }) {
  const [draft, setDraft] = useState(String(page));
  useEffect(() => setDraft(String(page)), [page]);
  const commit = () => {
    const n = Number(draft);
    if (Number.isInteger(n) && n >= 1 && n <= pages) onJump(n);
    else setDraft(String(page));
  };
  return (
    <span className="flex items-center gap-1 text-xs text-muted tabular-nums">
      <input
        aria-label={`Trang hiện tại, trên ${pages}`}
        inputMode="numeric"
        value={draft}
        onChange={(e) => setDraft(e.target.value.replace(/\D/g, ""))}
        onBlur={commit}
        onKeyDown={(e) => e.key === "Enter" && (e.currentTarget.blur(), commit())}
        className="h-7 w-9 rounded-md border border-field-border bg-field-background text-center text-xs text-foreground outline-none focus-visible:ring-2 focus-visible:ring-focus"
      />
      / {pages}
    </span>
  );
}

export function SignView() {
  const app = useApp();
  const certs = useCertificates();
  const prefs = usePreferences();
  const [doc, setDoc] = useState<PDFDocumentProxy | null>(null);
  const [loading, setLoading] = useState(false);
  const [page, setPage] = useState(1);
  const [jump, setJump] = useState<{ page: number } | null>(null);
  const [verifyOpen, setVerifyOpen] = useState(false);
  const [signedPath, setSignedPath] = useState<string | null>(null);

  useEffect(() => {
    if (!app.file) {
      setDoc(null);
      return;
    }
    let alive = true;
    setLoading(true);
    api
      .readFile(app.file)
      .then(openPdf)
      .then((d) => alive && (setDoc(d), setPage(1)))
      .catch((e) => {
        toast.error("Không mở được PDF", e);
        app.openFile(null);
      })
      .finally(() => alive && setLoading(false));
    api.defaultOutput(app.file).then(app.setOutput);
    return () => {
      alive = false;
    };
  }, [app.file]); // eslint-disable-line react-hooks/exhaustive-deps

  const cert = certs.data?.certificates.find((c) => c.id === app.certId) ?? certs.data?.certificates[0];
  const template = prefs.data?.templates[templateIndex(prefs.data, app.templateIndex)];
  const lines = useMemo(() => (template ? stampLines(template, cert?.fields, app.mode, app.note) : []), [template, cert, app.mode, app.note]);

  const stamp = useCallback(
    (scale: number) => (
      <div style={{ display: "flex", alignItems: "center", gap: 6 * scale, height: "100%", fontSize: 7.4 * scale, lineHeight: 1.25 }}>
        {app.mode === 0 && template && template.appearance !== 2 && template.image_path && (
          <div className="stamp-image">
            <ImageIcon size={Math.round(14 * scale)} />
          </div>
        )}
        <div className="stamp-text">
          {lines.map((l, i) => (
            <div key={i} style={{ whiteSpace: "nowrap", overflow: "hidden", textOverflow: "ellipsis" }}>
              {l}
            </div>
          ))}
        </div>
      </div>
    ),
    [lines, app.mode, template],
  );
  const onPageChange = useCallback((p: number) => setPage(p), []);
  const go = (p: number) => setJump({ page: p });

  if (!app.file) return <StartScreen />;

  return (
    <div className="flex h-full min-h-0">
      <div className="flex min-w-0 flex-1 flex-col">
        <div role="toolbar" aria-label="Tài liệu" className="flex h-12 shrink-0 items-center gap-1 border-b border-border px-2">
          <IconButton label="Đóng tài liệu" onPress={() => app.openFile(null)}>
            <X className="size-4" />
          </IconButton>
          <FileText className="mr-0.5 ml-1 size-4 shrink-0 text-danger" />
          <span className="min-w-0 truncate text-sm font-medium" title={app.file}>
            {fileName(app.file)}
          </span>
          <div className="mx-auto flex shrink-0 items-center gap-0.5 px-2">
            <IconButton label="Trang trước" isDisabled={page <= 1} onPress={() => go(Math.max(1, page - 1))}>
              <ChevronLeft className="size-4" />
            </IconButton>
            {doc ? <PageInput page={page} pages={doc.numPages} onJump={go} /> : <span className="w-16 text-center text-xs text-muted">–</span>}
            <IconButton label="Trang sau" isDisabled={!doc || page >= doc.numPages} onPress={() => go(Math.min(doc?.numPages ?? 1, page + 1))}>
              <ChevronRight className="size-4" />
            </IconButton>
            <span aria-hidden="true" className="mx-1.5 h-5 w-px bg-border" />
            <IconButton label="Thu nhỏ" isDisabled={app.zoom <= 0.4} onPress={() => app.setZoom(app.zoom - 0.1)}>
              <ZoomOut className="size-4" />
            </IconButton>
            <Button
              variant="ghost"
              size="sm"
              className="min-w-14 px-1.5 text-xs tabular-nums"
              onPress={() => app.setZoom(1)}
              aria-label={`Thu phóng ${Math.round(app.zoom * 100)}%. Bấm để vừa chiều rộng`}
            >
              {Math.round(app.zoom * 100)}%
            </Button>
            <IconButton label="Phóng to" isDisabled={app.zoom >= 3} onPress={() => app.setZoom(app.zoom + 0.1)}>
              <ZoomIn className="size-4" />
            </IconButton>
          </div>
          <Button variant="ghost" size="sm" className="shrink-0 max-[1200px]:hidden" onPress={() => (setSignedPath(null), setVerifyOpen(true))}>
            <ShieldCheck className="size-4" />
            Kiểm tra chữ ký
          </Button>
          <span className="min-[1201px]:hidden">
            <IconButton label="Kiểm tra chữ ký" onPress={() => (setSignedPath(null), setVerifyOpen(true))}>
              <ShieldCheck className="size-4" />
            </IconButton>
          </span>
        </div>
        {loading || !doc ? (
          <div className="pdf-canvas grid flex-1 place-items-center">
            <div role="status" className="flex items-center gap-2 text-sm text-muted">
              <Spinner size="sm" /> Đang mở tài liệu…
            </div>
          </div>
        ) : (
          <PdfViewer doc={doc} stamp={stamp} onPageChange={onPageChange} scrollTo={jump} />
        )}
      </div>
      {doc && (
        <SignPanel
          doc={doc}
          lines={lines}
          page={page}
          onSigned={(output) => {
            app.openFile(output);
            setSignedPath(output);
            setVerifyOpen(true);
          }}
        />
      )}
      <Dialog
        isOpen={verifyOpen}
        onClose={() => setVerifyOpen(false)}
        title={signedPath ? "Đã ký tài liệu" : "Kiểm tra chữ ký"}
        description={signedPath ? <span className="selectable break-all">{signedPath}</span> : fileName(app.file)}
        className="sm:max-w-[640px]"
        footer={
          <Button variant="secondary" onPress={() => setVerifyOpen(false)}>
            Đóng
          </Button>
        }
      >
        {verifyOpen && <VerifyResults path={app.file} />}
      </Dialog>
    </div>
  );
}
