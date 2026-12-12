// Typed wrappers around the Tauri commands in src-tauri/src/commands.rs.
// Outside Tauri (plain `pnpm dev` in a browser) a small mock answers instead,
// so the UI can be developed and previewed without the native shell.
import { invoke as tauriInvoke } from "@tauri-apps/api/core";
import { mock } from "./mock";

export const isTauri = () =>
  typeof window !== "undefined" && "__TAURI_INTERNALS__" in window;

export async function invoke<T>(cmd: string, args?: Record<string, unknown>): Promise<T> {
  if (!isTauri()) return mock<T>(cmd, args);
  return tauriInvoke<T>(cmd, args);
}

export interface CertFields {
  commonName: string;
  organization: string;
  unit: string;
  email: string;
  taxCode: string;
}

/** "token" is on a plugged USB token; "saved" was read from a token that is not plugged in now. */
export type CertSource = "file" | "token-session" | "token" | "saved";

/** The USB token a certificate sits on (or was last read from). */
export interface TokenRef {
  label: string;
  manufacturer: string;
  model: string;
  serial: string;
}

export interface Certificate {
  id: string;
  fields: CertFields;
  subject: string;
  issuer: string;
  issuerName: string;
  validFrom: string;
  validTo: string;
  validNow: boolean;
  source: CertSource;
  needsPin: boolean;
  token?: TokenRef | null;
}

/** A certificate read from a USB token earlier, listed while that token is out. */
export interface SavedCertificate {
  /** Names the entry when it is removed from the list. */
  key: string;
  certificate: Certificate;
  token: TokenRef;
  firstRead: string;
  lastSeen: string;
}

export interface CertList {
  /** Usable now: on a plugged USB token, or loaded from a file this session. */
  certificates: Certificate[];
  /** Read before; their token is not plugged in. */
  saved: SavedCertificate[];
  /** False until the first token scan of this run has finished. */
  scanned: boolean;
  readerStatus: string;
}

/** A USB token found by the last scan, with the certificates it holds. */
export interface TokenDevice {
  label: string;
  manufacturer: string;
  model: string;
  serial: string;
  slot: number;
  pinLocked: boolean;
  pinFinalTry: boolean;
  pinCountLow: boolean;
  certificates: Certificate[];
}

export type CapabilityState =
  | "DEVICE_DETECTED"
  | "PROTOCOL_CANDIDATE"
  | "NATIVE_PROTOCOL_CONFIRMED"
  | "NATIVE_CERTIFICATE_AVAILABLE"
  | "NATIVE_SIGNING_AVAILABLE"
  | "VENDOR_MIDDLEWARE_AVAILABLE"
  | "MIDDLEWARE_REQUIRED"
  | "UNSUPPORTED_DEVICE";

export type ProviderKind = "vendor_pkcs11" | "native_pcsc";

export interface ProviderCapabilities {
  discovery: boolean;
  certificateEnumeration: boolean;
  keyAssociation: boolean;
  authentication: "none" | "app_pin" | "os_prompt";
  signing: "none" | "raw_rsa_digest";
  sessionLifecycle: boolean;
  removalDetection: boolean;
}

export interface ProviderAvailability {
  provider: ProviderKind;
  available: boolean;
  detail: string;
  capabilities: ProviderCapabilities;
}

/** One connected card as the capability registry classifies it. */
export interface DeviceAssessment {
  reader: string;
  atrHex: string | null;
  /** Known family, only when this build has evidence for the ATR. */
  family: string | null;
  states: CapabilityState[];
  nativeBlocker: string | null;
  nativeDetail: string;
  /** Providers that may serve this device under the current policy. */
  usable: ProviderKind[];
  selected: ProviderKind | null;
  /** True when the vendor middleware is used because native access is missing. */
  fallbackUsed: boolean;
  policyRefusal: string | null;
}

export interface UnifiedStatus {
  nativeOnly: boolean;
  providers: ProviderAvailability[];
  readers: DeviceAssessment[];
  errors: string[];
}

export type MiddlewareSource = "usb_embedded" | "digi_core_bundled" | "system_installed";

export type ProgressionStep =
  | "usb_token_detected"
  | "virtual_cd_rom_identified"
  | "embedded_installer_found"
  | "middleware_verified"
  | "pkcs11_initialized"
  | "certificates_discovered"
  | "certificate_selection_available"
  | "fallback_bundled"
  | "fallback_installed"
  | "unsupported";

export type StepState = "pending" | "done" | "failed" | "skipped";

export interface ProgressStep {
  step: ProgressionStep;
  state: StepState;
  detail: string;
}

export interface MiddlewareCertificate {
  fingerprintSha256: string;
  subject: string;
  serial: string;
  keyIdHex: string;
  hasPrivateKey: boolean;
}

export interface MiddlewareAttempt {
  source: MiddlewareSource;
  ok: boolean;
  detail: string;
}

/** One reader after the USB-embedded → bundled → installed fallback walk. */
export interface MiddlewareStatus {
  reader: string;
  /** Token that shows only a virtual CD-ROM or disk: found from the drive, not from a PC/SC reader. */
  readerless: boolean;
  source: MiddlewareSource | null;
  sourceLabel: string | null;
  status: string;
  connected: boolean;
  progression: ProgressStep[];
  certificates: MiddlewareCertificate[];
  installer: { path: string; sha256: string; trusted: boolean; signature: { status: string; signerSubject: string | null } } | null;
  selectedModule: { path: string; sha256: string; architecture: string; archivePath: string } | null;
  attempts: MiddlewareAttempt[];
  errors: string[];
  legacyInProcessPath: boolean;
  /** Setup packages on the token's own volume: identified from the disk, never run. */
  setup: SetupInventory | null;
}

export type SetupPackageKind = "installer" | "executable" | "driver_info" | "script" | "archive";

export type InstallerFormat = "windows_installer" | "app_package" | "nsis" | "inno_setup" | "install_shield" | "pe" | "unknown";

/** Serialized as "valid", "unsigned", `{ invalid: code }` or `{ unavailable: reason }`. */
export type SignatureStatus = "valid" | "unsigned" | { invalid: number } | { unavailable: string };

export interface Authenticode {
  status: SignatureStatus;
  signerSubject: string | null;
  catalogSignature: boolean;
}

export interface SetupPackage {
  /** Path relative to the volume root, for example `Setup\setup.exe`. */
  name: string;
  path: string;
  kind: SetupPackageKind;
  launchedByAutorun: boolean;
  size: number;
  sha256: string | null;
  format: InstallerFormat | null;
  architecture: string | null;
  signature: Authenticode;
}

/** Read-only listing of a token's own volume. Nothing on it is run, extracted or trusted from here. */
export interface SetupInventory {
  drive: string;
  capacityBytes: number | null;
  skipped: string | null;
  autorun: { open: string | null; label: string | null } | null;
  packages: SetupPackage[];
  truncated: boolean;
}

export interface SignatureTemplate {
  name: string;
  /** 0 image and text, 1 image only, 2 text only */
  appearance: number;
  organization: boolean;
  label: boolean;
  email: boolean;
  unit: boolean;
  position: string;
  signing_time: boolean;
  image_path: string;
}

export interface Preferences {
  templates: SignatureTemplate[];
  defaultTemplate: number;
  timestampEnabled: boolean;
  timestampUrl: string;
  reason: string;
  location: string;
  /** Start with Windows, minimised to the tray. */
  launchAtStartup: boolean;
  /** Set after ten taps on the logo in About. */
  developerUnlocked: boolean;
  /** Shows developer-only pages (connection services). */
  developerMode: boolean;
}

export interface SignatureReport {
  signer: string;
  issuer: string;
  serial: string;
  signingTime: string;
  coversWholeFile: boolean;
  digestOk: boolean;
  signatureOk: boolean;
  certificateValidNow: boolean;
  valid: boolean;
  error: string | null;
}

export interface ServiceState {
  available: boolean;
  unavailableReason: string | null;
  running: boolean;
  address: string | null;
  error: string | null;
}

export interface Services {
  esign: ServiceState;
  ctsign: ServiceState;
  apiSigning: boolean;
}

export interface Settings {
  esign: { enabled: boolean; port: number; fallback_port: number | null; origins: string[] };
  ctsign: { enabled: boolean; port: number; web_pin_origins: string[] };
}

export type ServiceName = "esign" | "ctsign";

export interface Check {
  module: string;
  name: string;
  outcome: "pass" | "fail" | "skip";
  detail: string;
}

/** One line of the activity history (src/activity.rs). */
export interface ActivityEntry {
  id: number;
  time: string;
  channel: "app" | "esign" | "ctsign";
  action: string;
  client: string;
  target: string;
  certificate: string;
  signer: string;
  signing: boolean;
  ok: boolean;
  status: string;
  message: string;
  durationMs: number;
}

/** A signing request from the e-tax portal waiting for approval (src-tauri/src/bridge.rs). */
export interface BrowserSignPrompt {
  id: number;
  code: string;
  origin: string;
  count: number;
  fingerprint?: string | null;
  sha1: boolean;
  serials: string[];
  tin: string | null;
  /** The page sent a PIN; the PIN field may stay empty. */
  pinProvided: boolean;
  /** Certificates matching the request, valid now. */
  certificates: Certificate[];
  timeoutSecs: number;
}

export interface SignRequest {
  input: string;
  output: string;
  certId: string;
  pin?: string;
  page: number;
  x: number;
  y: number;
  mode: number;
  template: SignatureTemplate;
  note: string;
  reason?: string;
  location?: string;
}

export const api = {
  appInfo: () => invoke<{ version: string; platform: string; configPath: string; fixtureMode: boolean }>("app_info"),
  takeInitialFile: () => invoke<string | null>("take_initial_file"),
  listCertificates: (rescan: boolean) => invoke<CertList>("list_certificates", { rescan }),
  /** Removes one entry from the "CTS đã đọc" list. */
  forgetCertificate: (key: string) => invoke<CertList>("forget_certificate", { key }),
  readFile: (path: string) => invoke<ArrayBuffer>("read_file", { path }),
  defaultOutput: (path: string) => invoke<string>("default_output", { path }),
  signPdf: (request: SignRequest) =>
    invoke<{ output: string; signatures: number }>("sign_pdf", { request }),
  verifyPdf: (path: string) => invoke<SignatureReport[]>("verify_pdf", { path }),
  getSettings: () => invoke<Settings>("get_settings"),
  saveSettings: (settings: Settings) => invoke<void>("save_settings", { settings }),
  services: () => invoke<Services>("services_status"),
  setService: (name: ServiceName, running: boolean) =>
    invoke<Services>("set_service", { name, running }),
  getPreferences: () => invoke<Preferences>("get_preferences"),
  savePreferences: (preferences: Preferences) => invoke<void>("save_preferences", { preferences }),
  runSelftest: (module: "all" | ServiceName) => invoke<Check[]>("run_selftest", { module }),
  sampleSign: (module: "esign" | "ctsign", text: string, certId?: string, pin?: string) =>
    invoke<string>("sample_sign", { module, text, certId, pin }),
  offlineStatus: (path: string) => invoke<string>("offline_status", { path }),
  tokenDevices: () => invoke<TokenDevice[]>("token_devices"),
  providerStatus: () => invoke<UnifiedStatus>("provider_status"),
  middlewareStatus: () => invoke<MiddlewareStatus[]>("middleware_status"),
  rescanMiddleware: () => invoke<MiddlewareStatus[]>("rescan_middleware"),
  readerlessTokens: () => invoke<string[]>("readerless_tokens"),
  activity: () => invoke<ActivityEntry[]>("activity_list"),
  clearActivity: () => invoke<void>("activity_clear"),
  esignPending: () => invoke<BrowserSignPrompt | null>("esign_pending"),
  /** `certId` null declines the request. */
  esignAnswer: (id: number, certId: string | null, pin: string | null) =>
    invoke<void>("esign_answer", { id, certId, pin }),
};
