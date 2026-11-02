import { useMiddlewareStatus, useTokenDevices } from "../queries";
import { pairReaderless, pairReaders, type DeviceEntry } from "./devices";
import { useScan } from "./scan";
import { shortName, useUsb } from "./usb";

/**
 * Plugged tokens with everything known about each: read device, reader, capability assessment, middleware walk.
 * `detail: false` skips provider discovery and the middleware walk (the first walk extracts the token's installer),
 * so summary places such as the start screen never trigger them; cached results are still used.
 */
export function useDevices({ detail = true }: { detail?: boolean } = {}) {
  const usb = useUsb();
  const devices = useTokenDevices();
  const middleware = useMiddlewareStatus(detail);
  const scanning = useScan((s) => s.scanning) || devices.isFetching || (detail && middleware.isFetching);
  const present = usb.readers.filter((r) => r.present);
  const { paired, unread } = pairReaders(devices.data ?? [], present);
  const readerless = pairReaderless(paired.filter((p) => !p.reader).map((p) => p.device), middleware.data ?? []);
  const mw = new Map((middleware.data ?? []).map((m) => [m.reader, m]));
  const entries: DeviceEntry[] = [
    ...paired.map(({ device, reader }) => ({
      key: `t:${device.serial}:${device.slot}`,
      name: reader ? shortName(reader.name) : readerless.paired.get(device)?.reader || device.model || device.label || "USB token",
      reader,
      device,
      middleware: reader ? mw.get(reader.name) : readerless.paired.get(device),
    })),
    ...unread.map((reader) => ({
      key: `r:${reader.name}`,
      name: shortName(reader.name),
      reader,
      middleware: mw.get(reader.name),
    })),
    // Tokens with no PC/SC reader: found from their virtual CD-ROM, read through the installer on it.
    ...readerless.unmatched
      .map((m) => ({ key: `m:${m.reader}`, name: shortName(m.reader), middleware: m })),
  ];
  return { entries, scanning, usbReady: usb.ready, middleware, devices };
}
