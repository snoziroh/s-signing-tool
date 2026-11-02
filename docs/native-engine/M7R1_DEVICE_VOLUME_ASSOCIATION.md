# M7-R1 — verified reader-to-volume association

Status: **implemented and tested on the reference hardware**. Not tested with
multiple readers or multiple virtual drives on real hardware.

## Implementation

`src/token/embedded/topology.rs` builds the association from Windows
Configuration Manager and SetupAPI, not from a drive letter or a product name.

Steps:

1. Enumerate present PC/SC readers (`pcsc::Context::list_readers`).
2. Enumerate present devnodes (`CM_Get_Device_ID_ListW`) and each node's
   `DEVPKEY_Device_ContainerId` (`CM_Get_DevNode_PropertyW`).
3. Map a PC/SC reader name to its SCFILTER child
   (`SCFILTER\…FT_ePass2003Auto_0…`) and take that child's parent smart-card
   reader devnode. The reader name is only a lookup key; the association still
   requires the container.
4. Find `USBSTOR` storage devnodes in the same container.
5. Enumerate `GUID_DEVINTERFACE_VOLUME` interfaces, read each interface's
   instance ID and `IOCTL_STORAGE_GET_DEVICE_NUMBER`.
6. Enumerate logical drives, read `\\.\X:` storage numbers, and attach a drive
   letter only when exactly one interface has the same
   `(DeviceType, DeviceNumber, PartitionNumber)`.

Failure semantics:

* no container → `Uncertain`;
* multiple volumes with the reader container → `Uncertain`;
* no storage in the container → `NotFound` (token without embedded storage;
  fall back to bundled/installed middleware);
* a storage devnode in the container but no mounted volume matched by storage
  number → `Uncertain`, and extraction is refused.

## Live evidence

Command: `cargo run --example embedded_probe -- "FT ePass2003Auto 0"`.

```json
{
  "reader": "FT ePass2003Auto 0",
  "readerDevnode": "USB\\VID_096E&PID_080A&MI_01\\7&E64BD34&0&0001",
  "containerId": "{33ccd155-8fd8-11f1-b6a1-ea6538acad07}",
  "storageDevnode": "USBSTOR\\CdRom&Ven_FT&Prod_ePass2003Auto&Rev_1.00\\8&3aa27e60&0",
  "drive": "E:\\",
  "volumePath": "\\\\?\\usbstor#cdrom&ven_ft&prod_epass2003auto&rev_1.00#8&3aa27e60&0#{53f5630d-b6bf-11d0-94f2-00a0c91efb8b}",
  "status": "verified"
}
```

The same container appears on the smart-card reader devnode and the USBSTOR
CD-ROM devnode; the storage number of the volume interface equals the storage
number of `E:` (type 2, device 1, partition 0xffffffff). The drive letter is a
result, not an input. A later insertion can assign a different letter and the
resolver still finds the volume.

## Tests

* `only_an_exact_single_container_match_is_verified` — wrong container returns
  `NotFound`; two volumes in the reader container return `Uncertain`; missing
  container returns `Uncertain`.
* `reader_keys_are_stable_for_scfilter_instance_names` — case/space
  normalization used only for the SCFILTER lookup.
* `multiple_readers_keep_their_own_volume` — two readers/containers keep
  distinct drives; an unknown reader has no volume.
* Live topology output above.

## Untested

* Two readers with two virtual drives at the same time. The code refuses an
  ambiguous match rather than guessing; this needs hardware confirmation.
* Reader removal/reconnect during extraction. The resolver is invoked per
  scan; a removed reader disappears from the next topology and its cache entry
  is removed.
* Non-USB readers (virtual/network readers) have no meaningful USB container;
  they currently produce `Uncertain` and are not used for embedded extraction.
