// Browser-only stand-in for the Tauri commands (UI development and previews).
// Never used inside the desktop app.
import type { ActivityEntry, CertList, Check, Preferences, Services, Settings, SignatureReport, ServiceName } from "./api";

const tokenA = { label: "CA2 NEXTWAVES", manufacturer: "SecureMetric", model: "ST3Ace", serial: "3B6A0C1F22D4" };
const tokenB = { label: "VNPT-CA", manufacturer: "Feitian", model: "ePass2003", serial: "7C41D0A9E512" };

let certs: CertList = {
  readerStatus: "Đã nhận USB token: SecureMetric ST3Ace",
  scanned: true,
  saved: [
    {
      key: "b17c0e5a92d4f801",
      token: tokenB,
      firstRead: "2026-11-02T09:14:00+07:00",
      lastSeen: "2026-11-16T17:40:00+07:00",
      certificate: {
        id: "3A1F00B2C4D5E6F7",
        fields: { commonName: "CÔNG TY CỔ PHẦN ABC", organization: "CÔNG TY CỔ PHẦN ABC", unit: "", email: "ketoan@abc.vn", taxCode: "0101234567" },
        subject: "CN=CÔNG TY CỔ PHẦN ABC",
        issuer: "CN=VNPT-CA, O=VNPT, C=VN",
        issuerName: "VNPT-CA",
        validFrom: "2025-03-01 08:00:00",
        validTo: "2027-03-01 08:00:00",
        validNow: true,
        source: "saved",
        needsPin: false,
        token: tokenB,
      },
    },
  ],
  certificates: [
    {
      id: "5402BC5CACCE669C202400020009A540",
      fields: {
        commonName: "CÔNG TY TNHH NEXTWAVES INDUSTRIES",
        organization: "CÔNG TY TNHH NEXTWAVES INDUSTRIES",
        unit: "",
        email: "duy.tran@nextwaves.industries",
        taxCode: "0318119134",
      },
      subject: "CN=CÔNG TY TNHH NEXTWAVES INDUSTRIES, O=CÔNG TY TNHH NEXTWAVES INDUSTRIES",
      issuer: "CN=CA2, O=NACENCOMM SCT, C=VN",
      issuerName: "CA2",
      validFrom: "2026-10-20 11:03:15",
      validTo: "2029-08-30 10:15:46",
      validNow: true,
      source: "token",
      needsPin: true,
      token: tokenA,
    },
    {
      id: "5402BC5CACCE669C2024000200083C56",
      fields: {
        commonName: "CÔNG TY TNHH NEXTWAVES INDUSTRIES",
        organization: "CÔNG TY TNHH NEXTWAVES INDUSTRIES",
        unit: "",
        email: "khanh.nguyen@nextwaves.industries",
        taxCode: "0318119134",
      },
      subject: "CN=CÔNG TY TNHH NEXTWAVES INDUSTRIES",
      issuer: "CN=CA2, O=NACENCOMM SCT, C=VN",
      issuerName: "CA2",
      validFrom: "2024-11-12 09:28:12",
      validTo: "2026-11-17 09:28:12",
      validNow: true,
      source: "token",
      needsPin: true,
      token: tokenA,
    },
  ],
};

let services: Services = {
  esign: { available: true, unavailableReason: null, running: false, address: null, error: null },
  ctsign: { available: true, unavailableReason: null, running: true, address: "127.0.0.1:32101", error: null },
  apiSigning: true,
};

let settings: Settings = {
  esign: { enabled: false, port: 8768, fallback_port: 8769, origins: ["https://thuedientu.gdt.gov.vn"] },
  ctsign: { enabled: true, port: 32101, web_pin_origins: [] },
};

let preferences: Preferences = {
  templates: [
    {
      name: "Mẫu mặc định",
      appearance: 2,
      organization: false,
      label: true,
      email: false,
      unit: false,
      position: "",
      signing_time: true,
      image_path: "",
    },
  ],
  defaultTemplate: 0,
  timestampEnabled: false,
  timestampUrl: "",
  reason: "",
  location: "",
  launchAtStartup: true,
  developerUnlocked: false,
  developerMode: false,
};

const reports: SignatureReport[] = [
  {
    signer: "CÔNG TY TNHH NEXTWAVES INDUSTRIES",
    issuer: "CA2",
    serial: "5402BC5CACCE669C202400020009A540",
    signingTime: "20/10/2026 18:20:11",
    coversWholeFile: true,
    digestOk: true,
    signatureOk: true,
    certificateValidNow: true,
    valid: true,
    error: null,
  },
];

const checks: Check[] = [
  { module: "ESIGN", name: "Danh mục lệnh giao thức", outcome: "pass", detail: "24 lệnh, 9 lệnh con" },
  { module: "ESIGN", name: "Vector chữ ký Java", outcome: "pass", detail: "2/2 chữ ký trùng byte-for-byte" },
  { module: "ESIGN", name: "WebSocket: chặn origin lạ", outcome: "pass", detail: "HTTP 403" },
  { module: "CTSIGN", name: "Vector chữ ký .NET", outcome: "pass", detail: "Trùng byte-for-byte" },
  { module: "CTSIGN", name: "API GetCert", outcome: "pass", detail: '{"status":200}' },
  { module: "CHUNG", name: "Driver USB token", outcome: "skip", detail: "Chế độ xem trước" },
];

const base = { client: "", target: "", certificate: "", signer: "", message: "" };
let activity: ActivityEntry[] = [
  { ...base, id: 6, time: "2026-10-20T19:02:11+07:00", channel: "ctsign", action: "POST HubClient/signHash", client: "https://hoadon.example.vn", target: "3 hash req-8812", certificate: "5402BC5CACCE669C202400020009A540", signing: true, ok: true, status: "200", message: "SUCCESS", durationMs: 412 },
  { ...base, id: 5, time: "2026-10-20T19:01:58+07:00", channel: "ctsign", action: "GET HubClient/getCert", client: "https://hoadon.example.vn", signing: false, ok: true, status: "200", message: "SUCCESS", durationMs: 38 },
  { ...base, id: 4, time: "2026-10-20T18:55:40+07:00", channel: "esign", action: "ONLINE_XML_CER_001", client: "https://thuedientu.gdt.gov.vn", certificate: "5402BC5CACCE669C202400020009A540", signer: "CN=CÔNG TY TNHH NEXTWAVES INDUSTRIES", signing: true, ok: true, status: "TRUE", message: "", durationMs: 6240 },
  { ...base, id: 3, time: "2026-10-20T18:55:12+07:00", channel: "esign", action: "Kết nối", client: "https://attacker.example", signing: false, ok: false, status: "403", message: "Từ chối kết nối (origin, host hoặc đường dẫn không hợp lệ)", durationMs: 1 },
  { ...base, id: 2, time: "2026-10-20T18:41:03+07:00", channel: "app", action: "Ký PDF", target: "C:\\Users\\DeanOS\\Downloads\\hop-dong.pdf", certificate: "5402BC5CACCE669C2024000200083C56", signer: "CÔNG TY TNHH NEXTWAVES INDUSTRIES", signing: true, ok: false, status: "Lỗi", message: "PIN không đúng", durationMs: 3120 },
  { ...base, id: 1, time: "2026-10-20T18:20:11+07:00", channel: "app", action: "Ký PDF", target: "C:\\Users\\DeanOS\\Downloads\\t.pdf", certificate: "5402BC5CACCE669C202400020009A540", signer: "CÔNG TY TNHH NEXTWAVES INDUSTRIES", signing: true, ok: true, status: "OK", message: "Đã lưu C:\\Users\\DeanOS\\Downloads\\t-signed.pdf", durationMs: 1840 },
];

const delay = (ms: number) => new Promise((r) => setTimeout(r, ms));

export async function mock<T>(cmd: string, args?: Record<string, unknown>): Promise<T> {
  await delay(cmd === "list_certificates" && args?.rescan ? 900 : 120);
  const answer = ((): unknown => {
    switch (cmd) {
      case "app_info":
        return { version: "0.2.0", platform: "preview", configPath: "%APPDATA%\\Digicore Signing Tool\\settings.json" };
      case "take_initial_file":
        return null;
      case "list_certificates":
        return certs;
      case "forget_certificate":
        certs = { ...certs, saved: certs.saved.filter((s) => s.key !== args?.key) };
        return certs;
      case "read_file":
        return fetch("/dev/sample.pdf").then((r) => r.arrayBuffer());
      case "default_output":
        return String(args?.path).replace(/\.pdf$/i, "-signed.pdf");
      case "sign_pdf":
        return { output: (args?.request as { output: string }).output, signatures: 1 };
      case "verify_pdf":
        return reports;
      case "get_settings":
        return settings;
      case "save_settings":
        settings = args?.settings as Settings;
        return null;
      case "services_status":
        return services;
      case "set_service": {
        const name = args?.name as ServiceName;
        const running = Boolean(args?.running);
        services = {
          ...services,
          [name]: {
            available: true,
            unavailableReason: null,
            running,
            address: running ? `127.0.0.1:${settings[name].port}` : null,
            error: null,
          },
        };
        return services;
      }
      case "get_preferences":
        return preferences;
      case "save_preferences":
        preferences = args?.preferences as Preferences;
        return null;
      case "run_selftest":
        return checks;
      case "sample_sign":
        return JSON.stringify({ CODE: "ONLINE_XML_CER_001", SUCCESS: "TRUE", SIGNED_CONTENT: "MIIB…" }, null, 2);
      case "token_devices":
        return [
          {
            label: "CA2 NEXTWAVES",
            manufacturer: "SecureMetric",
            model: "ST3Ace",
            serial: "3B6A0C1F22D4",
            slot: 0,
            pinLocked: false,
            pinFinalTry: false,
            pinCountLow: false,
            certificates: certs.certificates.slice(0, 2),
          },
        ];
      case "provider_status":
        return {
          nativeOnly: false,
          providers: [
            {
              provider: "native_pcsc",
              available: true,
              detail: "PC/SC: 2 card(s) present",
              capabilities: {
                discovery: true,
                certificateEnumeration: false,
                keyAssociation: false,
                authentication: "none",
                signing: "none",
                sessionLifecycle: false,
                removalDetection: true,
              },
            },
            {
              provider: "vendor_pkcs11",
              available: true,
              detail: "3 PKCS#11 module(s) discovered",
              capabilities: {
                discovery: true,
                certificateEnumeration: true,
                keyAssociation: true,
                authentication: "app_pin",
                signing: "raw_rsa_digest",
                sessionLifecycle: true,
                removalDetection: true,
              },
            },
          ],
          readers: [
            {
              reader: "SecureMetric ST3Ace 0",
              atrHex: "3B9F958131FE9F006646530510523971DF00001500006D",
              family: null,
              states: ["DEVICE_DETECTED", "VENDOR_MIDDLEWARE_AVAILABLE", "MIDDLEWARE_REQUIRED"],
              nativeBlocker: "atr_not_matched",
              nativeDetail: "ATR does not match a confirmed native device profile",
              usable: ["vendor_pkcs11"],
              selected: "vendor_pkcs11",
              fallbackUsed: true,
              policyRefusal: null,
            },
            {
              reader: "FT ePass2003Auto 0",
            readerless: false,
              atrHex: "3B9F958131FE9F006646530510523971DF00001500006D",
              family: "Feitian ePass2003 / FTCOS (FPT-CA)",
              states: [
                "DEVICE_DETECTED",
                "PROTOCOL_CANDIDATE",
                "VENDOR_MIDDLEWARE_AVAILABLE",
                "MIDDLEWARE_REQUIRED",
              ],
              nativeBlocker: "application_unconfirmed",
              nativeDetail: "ATR matches the verified family, but the application profile and SCP01 credentials are unavailable",
              usable: ["vendor_pkcs11"],
              selected: "vendor_pkcs11",
              fallbackUsed: true,
              policyRefusal: null,
            },
          ],
          errors: [],
        };
      case "readerless_tokens":
        return ["USB Token 2000Auto (E:)"];
      case "middleware_status":
      case "rescan_middleware":
        return [
          {
            reader: "FT ePass2003Auto 0",
            source: "usb_embedded",
            sourceLabel: "USB Embedded",
            status: "resolved",
            connected: true,
            progression: [
              { step: "usb_token_detected", state: "done", detail: "FT ePass2003Auto 0" },
              { step: "virtual_cd_rom_identified", state: "done", detail: "E:" },
              { step: "embedded_installer_found", state: "done", detail: "fptca_v4_installer.exe" },
              { step: "middleware_verified", state: "done", detail: "fptca_v4.dll" },
              { step: "pkcs11_initialized", state: "done", detail: "isolated worker" },
              { step: "certificates_discovered", state: "done", detail: "2 certificates" },
              { step: "certificate_selection_available", state: "done", detail: "2 fingerprints" },
            ],
            certificates: certs.certificates.map((c) => ({
              fingerprintSha256: "5d7418b7a512bd36b8da784a616518b49bac5eaf6650e28dd97f95a4c31484dd",
              subject: c.subject,
              serial: c.id,
              keyIdHex: "",
              hasPrivateKey: false,
            })),
            installer: { path: "E:\\fptca_v4_installer.exe", sha256: "9BA07368BFE8E0AB5990A4E262CEF3028989F68C66C4A316717DFB8B79A2ED55", trusted: true, signature: { status: "valid", signerSubject: "MOBILE-ID TECHNOLOGIES AND SERVICES JOINT STOCK COMPANY" } },
            selectedModule: { path: "C:\\…\\modules\\fptca_v4.dll", sha256: "D5FBF36D2A586FBCD2DF69C10183F9E15C82801CC5CED5D8F35E017F7579188E", architecture: "x64", archivePath: "$_2_\\fptca_v4.dll" },
            attempts: [{ source: "usb_embedded", ok: true, detail: "2 certificate(s)" }],
            errors: [],
            legacyInProcessPath: false,
            setup: {
              drive: "E:\\",
              capacityBytes: null,
              skipped: null,
              autorun: null,
              packages: [
                {
                  name: "fptca_v4_installer.exe",
                  path: "E:\\fptca_v4_installer.exe",
                  kind: "executable",
                  launchedByAutorun: false,
                  size: 1934664,
                  sha256: "9BA07368BFE8E0AB5990A4E262CEF3028989F68C66C4A316717DFB8B79A2ED55",
                  format: "nsis",
                  architecture: null,
                  signature: { status: "valid", signerSubject: "MOBILE-ID TECHNOLOGIES AND SERVICES JOINT STOCK COMPANY", catalogSignature: false },
                },
              ],
              truncated: false,
            },
          },
          // Visual QA: the reference sample seen on the desktop, a CD-only token with no verified middleware.
          {
            reader: "USB Token 2000Auto (E:)",
            readerless: true,
            source: null,
            sourceLabel: null,
            status: "unsupported",
            connected: false,
            progression: [
              { step: "usb_token_detected", state: "done", detail: "USB Token 2000Auto (E:)" },
              { step: "virtual_cd_rom_identified", state: "done", detail: "E:\\" },
              { step: "embedded_installer_found", state: "failed", detail: "no installer matched the reference hash, size, signature and signer" },
              { step: "fallback_bundled", state: "skipped", detail: "no DigiCore-bundled middleware is packaged" },
              { step: "unsupported", state: "failed", detail: "no device-compatible middleware source" },
            ],
            certificates: [],
            installer: null,
            selectedModule: null,
            attempts: [
              {
                source: "usb_embedded",
                ok: false,
                detail: "E:\\SAFE-CA.exe: installer SHA-256 is not a recorded reference; installer size 974560 does not match the recorded 1934664; Authenticode signer is not the recorded publisher",
              },
              { source: "system_installed", ok: false, detail: "no token certificate through this source" },
            ],
            errors: [],
            legacyInProcessPath: false,
            setup: {
              drive: "E:\\",
              capacityBytes: 1054720,
              skipped: null,
              autorun: { open: "loader.exe", label: null },
              packages: [
                {
                  name: "loader.exe",
                  path: "E:\\loader.exe",
                  kind: "executable",
                  launchedByAutorun: true,
                  size: 21392,
                  sha256: "2A470EBAB5187483B3473B1C18E8A82BBA8017B2F134BBB0FB7534CEFEF1F497",
                  format: "pe",
                  architecture: "x86",
                  signature: { status: "valid", signerSubject: "Feitian Technologies Co., Ltd.", catalogSignature: false },
                },
                {
                  name: "SAFE-CA.exe",
                  path: "E:\\SAFE-CA.exe",
                  kind: "executable",
                  launchedByAutorun: false,
                  size: 974560,
                  sha256: "58E50EA64D12225C58572D8EAFEF07D97056A2281F8A99CCAE14222056A286CE",
                  format: "nsis",
                  architecture: "x86",
                  signature: { status: "valid", signerSubject: "Feitian Technologies Co., Ltd.", catalogSignature: false },
                },
              ],
              truncated: false,
            },
          },
        ];
      case "offline_status":
        return "Đã chọn XML. Ký XMLDSig tờ khai chưa được triển khai.";
      case "activity_list":
        return activity;
      case "activity_clear":
        activity = [];
        return null;
      case "esign_pending":
        // Visual QA only: http://localhost:1420/?preview=browser-sign shows an approval prompt.
        return new URLSearchParams(location.search).get("preview") === "browser-sign"
          ? {
              id: 1,
              code: "ONLINE_XML_CER_001",
              origin: "https://thuedientu.gdt.gov.vn",
              count: 1,
              fingerprint: "9f2c6a1d0b7e4c3a8f5d2e1b6c9a0f4e7d3b2a1c8e5f6d9b0a3c7e4f1d2b5a6c",
              sha1: true,
              serials: [certs.certificates[1].id],
              tin: "0318119134",
              pinProvided: true,
              certificates: certs.certificates,
              timeoutSecs: 300,
            }
          : null;
      case "esign_answer":
        return null;
      default:
        throw new Error(`mock: lệnh chưa hỗ trợ ${cmd}`);
    }
  })();
  return (await answer) as T;
}

