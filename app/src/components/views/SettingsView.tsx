import { Alert, Button, Checkbox, cn, Label, Radio, RadioGroup } from "@heroui/react";
import { open } from "@tauri-apps/plugin-dialog";
import { Clock, Image as ImageIcon, Info, MapPin, Monitor, Moon, NotebookPen, Palette, PenLine, Plus, Power, Star, Sun, Trash2, Wrench, type LucideIcon } from "lucide-react";
import { useEffect, useState } from "react";
import { isTauri, type CertFields, type Preferences, type SignatureTemplate } from "../../ipc/api";
import { stampLines } from "../../lib/stamp";
import { useCertificates, usePreferences, useSavePreferences } from "../../queries";
import { useApp, type Theme } from "../../stores/app";
import { AboutPanel } from "../About";
import { toast } from "../Toasts";
import { Dialog } from "../ui/Dialog";
import { TextInput } from "../ui/Fields";
import { IconButton } from "../ui/IconButton";
import { Panel, Section, SettingRow } from "../ui/Section";
import { ErrorState, LoadingState } from "../ui/States";
import { StatusChip } from "../ui/StatusChip";
import { Toggle } from "../ui/Toggle";

const emptyTemplate = (): SignatureTemplate => ({
  name: "Mẫu mới",
  appearance: 2,
  organization: false,
  label: true,
  email: false,
  unit: false,
  position: "",
  signing_time: true,
  image_path: "",
});

// Stand-ins when no certificate is available, so every ticked field shows in the preview.
const sampleFields: CertFields = {
  commonName: "Nguyễn Văn A",
  organization: "Công ty TNHH ABC",
  unit: "Phòng Kế toán",
  email: "nguyenvana@abc.vn",
  taxCode: "",
};

// With a certificate, show its real values and flag the fields it lacks (those are not printed).
function previewFields(cert: CertFields | undefined): CertFields {
  if (!cert) return sampleFields;
  const missing = "(chứng thư không có)";
  return {
    commonName: cert.commonName || missing,
    organization: cert.organization || missing,
    unit: cert.unit || missing,
    email: cert.email || missing,
    taxCode: cert.taxCode,
  };
}

const themes: { value: Theme; label: string; icon: typeof Sun }[] = [
  { value: "system", label: "Theo hệ thống", icon: Monitor },
  { value: "light", label: "Sáng", icon: Sun },
  { value: "dark", label: "Tối", icon: Moon },
];

const appearances = [
  { value: "0", label: "Ảnh và chữ" },
  { value: "1", label: "Chỉ ảnh" },
  { value: "2", label: "Chỉ chữ" },
];

function Check({ label, isSelected, onChange }: { label: string; isSelected: boolean; onChange: (v: boolean) => void }) {
  return (
    <Checkbox isSelected={isSelected} onChange={onChange}>
      <Checkbox.Content>
        <Checkbox.Control>
          <Checkbox.Indicator />
        </Checkbox.Control>
        <span className="text-sm">{label}</span>
      </Checkbox.Content>
    </Checkbox>
  );
}

const same = (a: SignatureTemplate, b?: SignatureTemplate) => !!b && JSON.stringify(a) === JSON.stringify(b);

function TemplateEditor({ prefs, onSave }: { prefs: Preferences; onSave: (p: Preferences) => void }) {
  const [index, setIndex] = useState(prefs.defaultTemplate);
  const [draft, setDraft] = useState<SignatureTemplate>(prefs.templates[prefs.defaultTemplate]);
  const [pendingIndex, setPendingIndex] = useState<number | null>(null);
  const [deleting, setDeleting] = useState(false);
  useEffect(() => setDraft(prefs.templates[index] ?? emptyTemplate()), [index, prefs.templates]);
  const set = (patch: Partial<SignatureTemplate>) => setDraft((d) => ({ ...d, ...patch }));
  const setSignTemplate = useApp((s) => s.setTemplateIndex);
  const dirty = !same(draft, prefs.templates[index]);
  const persist = (templates: SignatureTemplate[], defaultTemplate = prefs.defaultTemplate) => {
    // Indices may shift; let the sign screen follow the (new) default again.
    setSignTemplate(null);
    onSave({ ...prefs, templates, defaultTemplate: Math.min(defaultTemplate, templates.length - 1) });
  };
  const pickImage = async () => {
    if (!isTauri()) return;
    const p = await open({ multiple: false, filters: [{ name: "Ảnh", extensions: ["png", "jpg", "jpeg"] }] });
    if (typeof p === "string") set({ image_path: p, appearance: draft.appearance === 2 ? 0 : draft.appearance });
  };
  // Switching away from unsaved edits asks first instead of dropping them.
  const select = (i: number) => (i === index ? undefined : dirty ? setPendingIndex(i) : setIndex(i));
  const certs = useCertificates();
  const certId = useApp((s) => s.certId);
  const cert = certs.data?.certificates.find((c) => c.id === certId) ?? certs.data?.certificates[0];
  const lines = stampLines(draft, previewFields(cert?.fields), 0, "");
  const save = () => persist(prefs.templates.map((t, i) => (i === index ? draft : t)));

  return (
    <div className="grid grid-cols-[13rem_minmax(0,1fr)] gap-5 max-[1100px]:grid-cols-[11rem_minmax(0,1fr)] max-[700px]:grid-cols-1">
      <div className="flex flex-col gap-1 max-[700px]:gap-2">
        <ul aria-label="Mẫu chữ ký" className="flex flex-col gap-0.5 max-[700px]:flex-row max-[700px]:flex-wrap">
          {prefs.templates.map((t, i) => (
            <li key={i}>
              <button
                type="button"
                aria-current={i === index ? "true" : undefined}
                onClick={() => select(i)}
                className={cn(
                  "flex h-9 w-full cursor-pointer items-center gap-2 rounded-lg px-3 text-left text-sm outline-none transition-colors focus-visible:ring-2 focus-visible:ring-focus",
                  i === index ? "bg-row-selected font-medium text-foreground" : "text-foreground/80 hover:bg-row-hover",
                )}
              >
                <NotebookPen className={cn("size-4 shrink-0", i === index ? "text-accent-text" : "text-muted")} />
                <span className="flex-1 truncate">{(i === index ? draft.name : t.name) || "(Chưa đặt tên)"}</span>
                {i === prefs.defaultTemplate && <Star className="size-3.5 shrink-0 fill-current text-muted" aria-label="Mặc định" />}
              </button>
            </li>
          ))}
        </ul>
        <Button
          variant="ghost"
          size="sm"
          className="justify-start max-[700px]:self-start"
          onPress={() => {
            persist([...prefs.templates, emptyTemplate()]);
            setIndex(prefs.templates.length);
          }}
        >
          <Plus className="size-4" />
          Thêm mẫu
        </Button>
      </div>

      <Panel>
        <div className="grid grid-cols-[minmax(0,1fr)_18.5rem] gap-6 p-5 max-[1240px]:grid-cols-1">
          <div className="flex flex-col gap-5">
            <TextInput label="Tên mẫu" value={draft.name} onChange={(v) => set({ name: v })} />
            <RadioGroup value={String(draft.appearance)} onChange={(v) => set({ appearance: Number(v) })} orientation="horizontal">
              <Label>Kiểu hiển thị</Label>
              <div className="flex flex-wrap gap-x-6 gap-y-2">
                {appearances.map((a) => (
                  <Radio key={a.value} value={a.value}>
                    <Radio.Content>
                      <Radio.Control>
                        <Radio.Indicator />
                      </Radio.Control>
                      <span className="text-sm">{a.label}</span>
                    </Radio.Content>
                  </Radio>
                ))}
              </div>
            </RadioGroup>
            <fieldset className="flex flex-col gap-2">
              <legend className="mb-2 text-sm font-medium">Thông tin in trên chữ ký</legend>
              <div className="flex flex-wrap gap-x-6 gap-y-2">
                <Check label="Người ký" isSelected={draft.label} onChange={(v) => set({ label: v })} />
                <Check label="Tổ chức" isSelected={draft.organization} onChange={(v) => set({ organization: v })} />
                <Check label="Đơn vị" isSelected={draft.unit} onChange={(v) => set({ unit: v })} />
                <Check label="Email" isSelected={draft.email} onChange={(v) => set({ email: v })} />
                <Check label="Thời gian ký" isSelected={draft.signing_time} onChange={(v) => set({ signing_time: v })} />
              </div>
              <p className="text-xs text-muted">
                {cert
                  ? `Lấy tự động từ chứng thư đang chọn (${cert.fields.commonName || cert.subject}); không cần nhập.`
                  : "Lấy tự động từ chứng thư khi ký; xem trước đang dùng dữ liệu mẫu."}
              </p>
            </fieldset>
            <TextInput label="Chức vụ" placeholder="Giám đốc" value={draft.position} onChange={(v) => set({ position: v })} />
            <div className="flex items-end gap-2">
              <TextInput
                className="min-w-0 flex-1"
                label="Ảnh chữ ký / con dấu"
                placeholder="Tệp PNG hoặc JPG"
                value={draft.image_path}
                onChange={(v) => set({ image_path: v })}
                mono
              />
              <IconButton label="Chọn ảnh" variant="secondary" size="md" onPress={pickImage}>
                <ImageIcon className="size-4" />
              </IconButton>
            </div>
          </div>
          <div className="flex flex-col gap-1.5">
            <div className="text-sm font-medium">Xem trước</div>
            <div className="pdf-canvas grid place-items-center overflow-hidden rounded-lg border border-border px-2 py-8">
              <div className="rounded-sm bg-white p-1.5 shadow-[0_1px_3px_rgb(16_24_40/0.12)]">
                <div className="stamp-preview">
                  {draft.appearance !== 2 &&
                    (draft.image_path ? (
                      <div className="stamp-image">
                        <ImageIcon size={18} />
                      </div>
                    ) : (
                      <div className="stamp-image text-[8px] text-[#666]">Chưa có ảnh</div>
                    ))}
                  {draft.appearance !== 1 && (
                    <div className="min-w-0">
                      {lines.map((l, i) => (
                        <div key={i} className="truncate">
                          {l}
                        </div>
                      ))}
                    </div>
                  )}
                </div>
              </div>
            </div>
            <p className="text-xs text-muted">Kích thước thật trên PDF: 230 × 95 pt.</p>
          </div>
        </div>
        <div className="flex flex-wrap items-center justify-between gap-2 bg-surface-secondary px-5 py-3">
          <Button variant="danger-soft" size="sm" isDisabled={prefs.templates.length <= 1} onPress={() => setDeleting(true)}>
            <Trash2 className="size-4" />
            Xóa mẫu…
          </Button>
          <div className="flex items-center gap-2">
            {dirty && (
              <span role="status" className="text-xs text-warning">
                Có thay đổi chưa lưu
              </span>
            )}
            <Button variant="secondary" size="sm" isDisabled={index === prefs.defaultTemplate} onPress={() => persist(prefs.templates, index)}>
              <Star className="size-4" />
              Đặt mặc định
            </Button>
            <Button size="sm" isDisabled={!dirty} onPress={save}>
              Lưu mẫu
            </Button>
          </div>
        </div>
      </Panel>

      <Dialog
        isOpen={deleting}
        onClose={() => setDeleting(false)}
        title={`Xóa mẫu “${prefs.templates[index]?.name ?? ""}”?`}
        footer={
          <>
            <Button variant="tertiary" onPress={() => setDeleting(false)}>
              Hủy
            </Button>
            <Button
              variant="danger"
              onPress={() => {
                setDeleting(false);
                persist(
                  prefs.templates.filter((_, i) => i !== index),
                  index < prefs.defaultTemplate ? prefs.defaultTemplate - 1 : prefs.defaultTemplate,
                );
                setIndex(0);
              }}
            >
              Xóa mẫu
            </Button>
          </>
        }
      >
        Mẫu sẽ bị xóa khỏi máy này. Các tệp PDF đã ký trước đó không bị ảnh hưởng.
      </Dialog>
      <Dialog
        isOpen={pendingIndex !== null}
        onClose={() => setPendingIndex(null)}
        title="Lưu thay đổi của mẫu này?"
        footer={
          <>
            <Button
              variant="tertiary"
              onPress={() => {
                const i = pendingIndex!;
                setPendingIndex(null);
                setIndex(i);
              }}
            >
              Bỏ thay đổi
            </Button>
            <Button
              onPress={() => {
                const i = pendingIndex!;
                setPendingIndex(null);
                save();
                setIndex(i);
              }}
            >
              Lưu
            </Button>
          </>
        }
      >
        Mẫu “{draft.name}” có thay đổi chưa lưu.
      </Dialog>
    </div>
  );
}

type SectionId = "templates" | "signing" | "startup" | "appearance" | "developer" | "about";
const sections: { id: SectionId; label: string; icon: LucideIcon; developerOnly?: boolean }[] = [
  { id: "templates", label: "Mẫu chữ ký", icon: PenLine },
  { id: "signing", label: "Thông tin ký", icon: NotebookPen },
  { id: "startup", label: "Khởi động", icon: Power },
  { id: "appearance", label: "Giao diện", icon: Palette },
  { id: "developer", label: "Nhà phát triển", icon: Wrench, developerOnly: true },
  { id: "about", label: "Giới thiệu", icon: Info },
];

export function SettingsView() {
  const app = useApp();
  const prefs = usePreferences();
  const save = useSavePreferences();
  const [section, setSection] = useState<SectionId>("templates");
  const persist = (p: Preferences) => save.mutate(p, { onSuccess: () => toast.ok("Đã lưu"), onError: (e) => toast.error("Không lưu được", e) });
  const p = prefs.data;
  // The developer section exists only after the logo has been tapped ten times in About.
  const visibleSections = sections.filter((s) => !s.developerOnly || p?.developerUnlocked);
  const unlockDeveloper = () => {
    if (!p) return;
    save.mutate(
      { ...p, developerUnlocked: true },
      {
        onSuccess: () => toast.ok("Bạn đã là nhà phát triển", "Mục Nhà phát triển đã được thêm vào Cài đặt."),
        onError: (e) => toast.error("Không lưu được", e),
      },
    );
  };

  return (
    <div className="flex h-full min-h-0 max-[900px]:flex-col">
      <nav aria-label="Mục cài đặt" className="flex w-56 shrink-0 flex-col gap-0.5 border-r border-border px-3 py-6 max-[1100px]:w-48 max-[900px]:w-full max-[900px]:flex-row max-[900px]:flex-wrap max-[900px]:gap-1 max-[900px]:border-r-0 max-[900px]:border-b max-[900px]:px-4 max-[900px]:py-3">
        <h1 className="mb-3 px-3 text-xl font-semibold tracking-[-0.01em] max-[900px]:mb-1 max-[900px]:w-full">Cài đặt</h1>
        {visibleSections.map((s) => (
          <button
            key={s.id}
            type="button"
            aria-current={section === s.id ? "page" : undefined}
            onClick={() => setSection(s.id)}
            className={cn(
              "flex h-9 cursor-pointer items-center gap-2.5 rounded-lg px-3 text-left text-sm outline-none transition-colors focus-visible:ring-2 focus-visible:ring-focus",
              section === s.id ? "bg-row-selected font-medium text-foreground" : "text-foreground/80 hover:bg-row-hover",
            )}
          >
            <s.icon className={cn("size-4 shrink-0", section === s.id ? "text-accent-text" : "text-muted")} />
            <span className="truncate">{s.label}</span>
          </button>
        ))}
      </nav>
      <div className="min-h-0 min-w-0 flex-1 overflow-y-auto">
        <div className="flex max-w-4xl flex-col gap-6 px-8 pt-6 pb-10 max-[1100px]:px-6">
          {prefs.isLoading && <LoadingState>Đang đọc cài đặt…</LoadingState>}
          {prefs.isError && <ErrorState title="Không đọc được cài đặt" detail={prefs.error} onRetry={() => prefs.refetch()} />}

          {section === "templates" && p && (
            <Section title="Mẫu chữ ký" description="Cách chữ ký hiện trên trang PDF. Chọn mẫu khi ký; mẫu có dấu sao là mặc định.">
              <TemplateEditor prefs={p} onSave={persist} />
            </Section>
          )}

          {section === "signing" && p && (
            <Section title="Thông tin ký mặc định" description="Ghi vào chữ ký số của mọi tài liệu ký trong ứng dụng.">
              <Panel>
                <SettingRow icon={NotebookPen} title="Lý do ký">
                  <TextInput className="w-72" label="Lý do ký" hideLabel placeholder="Phê duyệt tài liệu" defaultValue={p.reason} onBlur={(v) => v !== p.reason && persist({ ...p, reason: v })} />
                </SettingRow>
                <SettingRow icon={MapPin} title="Nơi ký">
                  <TextInput className="w-72" label="Nơi ký" hideLabel placeholder="TP. Hồ Chí Minh" defaultValue={p.location} onBlur={(v) => v !== p.location && persist({ ...p, location: v })} />
                </SettingRow>
              </Panel>
              <Panel>
                <SettingRow
                  icon={Clock}
                  title={
                    <span className="flex flex-wrap items-center gap-2">
                      Máy chủ dấu thời gian (TSA)
                      <StatusChip tone="warn">Chưa hoạt động</StatusChip>
                    </span>
                  }
                  description="Chỉ lưu địa chỉ máy chủ. Hiện ứng dụng chưa gửi yêu cầu dấu thời gian RFC 3161 khi ký, nên chữ ký không có dấu thời gian tin cậy."
                >
                  <Toggle label="Lưu cấu hình máy chủ TSA" isSelected={p.timestampEnabled} onChange={(v) => persist({ ...p, timestampEnabled: v })} />
                </SettingRow>
                {p.timestampEnabled && (
                  <div className="px-4 py-3.5">
                    <TextInput
                      label="Địa chỉ máy chủ TSA"
                      description="Được lưu để dùng khi tính năng dấu thời gian được hỗ trợ."
                      placeholder="https://tsa.example.vn"
                      defaultValue={p.timestampUrl}
                      mono
                      onBlur={(v) => v !== p.timestampUrl && persist({ ...p, timestampUrl: v })}
                    />
                  </div>
                )}
              </Panel>
            </Section>
          )}

          {section === "startup" && p && (
            <Section title="Khởi động" description="Ứng dụng có thể chạy ngầm để giữ kết nối với Digicore.">
              <Panel>
                <SettingRow
                  icon={Power}
                  title="Khởi động cùng Windows"
                  description="Mở ứng dụng ẩn khi đăng nhập Windows; biểu tượng nằm trong khay hệ thống (mục biểu tượng ẩn trên thanh tác vụ). Đóng cửa sổ chỉ thu nhỏ xuống khay; chọn Thoát trong menu khay để tắt hẳn."
                >
                  <Toggle
                    label="Khởi động cùng Windows"
                    isSelected={p.launchAtStartup}
                    onChange={(v) => persist({ ...p, launchAtStartup: v })}
                  />
                </SettingRow>
              </Panel>
            </Section>
          )}

          {section === "developer" && p?.developerUnlocked && (
            <Section title="Nhà phát triển" description="Dành cho kỹ thuật viên và kiểm thử. Không cần dùng trong sử dụng thông thường.">
              <Panel>
                <SettingRow
                  icon={Wrench}
                  title="Chế độ Nhà phát triển"
                  description="Hiện mục Dịch vụ kết nối (cổng cục bộ cho trang web Digicore) trong menu và thanh bên."
                >
                  <Toggle
                    label="Chế độ Nhà phát triển"
                    isSelected={p.developerMode}
                    onChange={(v) => persist({ ...p, developerMode: v })}
                  />
                </SettingRow>
              </Panel>
            </Section>
          )}

          {section === "appearance" && (
            <Section title="Giao diện" description="Chọn sáng, tối hoặc theo cài đặt của Windows. Cũng đổi được ở nút trên thanh tiêu đề.">
              <RadioGroup aria-label="Giao diện" value={app.theme} onChange={(v) => app.setTheme(v as Theme)} orientation="horizontal">
                <div className="grid grid-cols-3 gap-3">
                  {themes.map((t) => {
                    const Icon = t.icon;
                    const on = app.theme === t.value;
                    return (
                      <Radio
                        key={t.value}
                        value={t.value}
                        className={cn("cursor-pointer rounded-xl border bg-surface p-4 transition-colors", on ? "border-accent ring-1 ring-accent" : "border-border hover:border-field-border")}
                      >
                        <Radio.Content className="flex w-full items-center gap-3">
                          <span className={cn("grid size-9 place-items-center rounded-lg", on ? "bg-accent-soft text-accent-text" : "bg-surface-secondary text-muted")}>
                            <Icon className="size-4" />
                          </span>
                          <span className="flex-1 text-sm font-medium">{t.label}</span>
                          <Radio.Control>
                            <Radio.Indicator />
                          </Radio.Control>
                        </Radio.Content>
                      </Radio>
                    );
                  })}
                </div>
              </RadioGroup>
            </Section>
          )}

          {section === "about" && (
            <Section title="Giới thiệu">
              <AboutPanel unlocked={!!p?.developerUnlocked} onUnlock={unlockDeveloper} />
              <Alert>
                <Alert.Indicator />
                <Alert.Content>
                  <Alert.Title>Giới hạn hiện tại</Alert.Title>
                  <Alert.Description>
                    Kiểm tra chữ ký chưa xác minh chuỗi CA tin cậy, thu hồi (OCSP/CRL) và dấu thời gian. Máy chủ TSA chỉ được lưu, chưa được gọi. Một số
                    nhà cung cấp và đầu đọc chưa được thử trên USB token thật.
                  </Alert.Description>
                </Alert.Content>
              </Alert>
            </Section>
          )}
        </div>
      </div>
    </div>
  );
}
