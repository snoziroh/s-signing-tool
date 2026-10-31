//! Verified Windows reader-to-volume association.
//!
//! The association is built from PnP container IDs and device relations, never
//! from a drive letter or from matching product names. A drive letter is only
//! attached after the volume interface's storage device number matches the
//! letter's `IOCTL_STORAGE_GET_DEVICE_NUMBER`.
use serde::Serialize;

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum AssociationStatus {
    /// Reader and storage devnode share a container and the volume was matched
    /// to a mounted drive by storage device number.
    Verified,
    /// The reader was found but the storage/volume relationship is ambiguous.
    Uncertain(String),
    /// The reader has no embedded storage in this container.
    NotFound,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AttachedVolume {
    pub reader: String,
    pub reader_devnode: String,
    pub container_id: String,
    pub storage_devnode: String,
    pub drive: String,
    pub volume_path: Option<String>,
    pub status: AssociationStatus,
    /// True for a token that exposes only its virtual CD-ROM or disk: there is no
    /// PC/SC reader, so `reader` is a display name built from the storage device.
    pub readerless: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TopologyReport {
    pub volumes: Vec<AttachedVolume>,
    pub readers: Vec<String>,
    pub problems: Vec<String>,
}

impl TopologyReport {
    pub fn empty(reason: impl Into<String>) -> Self {
        Self {
            volumes: Vec::new(),
            readers: Vec::new(),
            problems: vec![reason.into()],
        }
    }

    pub fn verified_for(&self, reader: &str) -> Option<&AttachedVolume> {
        self.volumes.iter().find(|volume| {
            volume.reader.eq_ignore_ascii_case(reader)
                && volume.status == AssociationStatus::Verified
        })
    }
}

/// Normalizes a PC/SC reader name so it can be compared with the SCFILTER
/// devnode instance ID (`FT_ePass2003Auto_0_SCFILTER_...`). This is only a
/// lookup key; the association itself still requires a shared container ID.
pub fn reader_key(reader: &str) -> String {
    let mut key = String::with_capacity(reader.len());
    let mut last_separator = false;
    for character in reader.chars() {
        if character.is_ascii_alphanumeric() {
            key.push(character.to_ascii_lowercase());
            last_separator = false;
        } else if !last_separator {
            key.push('_');
            last_separator = true;
        }
    }
    key.trim_matches('_').to_string()
}

/// Pure association step used by both the Windows implementation and tests.
/// `volumes` are `(storage_devnode, container_id, drive)` tuples; the reader's
/// container must match exactly, and multiple candidates are rejected.
pub fn select_volume<'a>(
    reader_container: &str,
    volumes: &'a [(String, String, String)],
) -> Result<&'a (String, String, String), AssociationStatus> {
    if reader_container.trim().is_empty() {
        return Err(AssociationStatus::Uncertain(
            "reader container ID is unavailable".into(),
        ));
    }
    let matching: Vec<_> = volumes
        .iter()
        .filter(|(_, container, _)| container.eq_ignore_ascii_case(reader_container))
        .collect();
    match matching.as_slice() {
        [] => Err(AssociationStatus::NotFound),
        [volume] => Ok(*volume),
        _ => Err(AssociationStatus::Uncertain(format!(
            "{} virtual volumes share the reader container",
            matching.len()
        ))),
    }
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;

    #[test]
    fn readerless_name_uses_the_usbstor_product_and_drive() {
        assert_eq!(
            readerless_name(
                r"USBSTOR\CDROM&VEN_USB&PROD_TOKEN_2000AUTO&REV_1.00\7&28C08BC7&0",
                "E:\\"
            ),
            "USB Token 2000AUTO (E:)"
        );
    }

    #[test]
    fn any_usb_bus_parent_is_a_candidate_whatever_the_vendor() {
        assert!(is_usb_bus_device(r"USB\VID_096E&PID_0305\6&28C77EF4&0&2"));
        assert!(is_usb_bus_device(r"usb\vid_1234&pid_5678\1"));
        assert!(!is_usb_bus_device(
            r"USB4\ROOT_DEVICE_ROUTER&VID_1022&PID_1669\5&1BD1E696&0&0"
        ));
        assert!(!is_usb_bus_device(
            r"SCSI\DISK&VEN_NVME\5&2DDEE7E4&0&000000"
        ));
        assert!(!is_usb_bus_device("US"));
    }

    #[test]
    fn reader_keys_are_stable_for_scfilter_instance_names() {
        assert_eq!(reader_key("FT ePass2003Auto 0"), "ft_epass2003auto_0");
        assert_eq!(reader_key("  FT  ePass2003Auto  0 "), "ft_epass2003auto_0");
        assert!(reader_key("FT ePass2003Auto 0").len() <= 64);
    }

    #[test]
    fn multiple_readers_keep_their_own_volume() {
        let report = TopologyReport {
            readers: vec!["reader-a".into(), "reader-b".into()],
            volumes: vec![
                AttachedVolume {
                    reader: "reader-a".into(),
                    reader_devnode: "A".into(),
                    container_id: "{a}".into(),
                    storage_devnode: "USBSTOR\\A".into(),
                    drive: "E:\\".into(),
                    volume_path: None,
                    readerless: false,
                    status: AssociationStatus::Verified,
                },
                AttachedVolume {
                    reader: "reader-b".into(),
                    reader_devnode: "B".into(),
                    container_id: "{b}".into(),
                    storage_devnode: "USBSTOR\\B".into(),
                    drive: "F:\\".into(),
                    volume_path: None,
                    readerless: false,
                    status: AssociationStatus::Verified,
                },
            ],
            problems: vec![],
        };
        assert_eq!(report.verified_for("reader-a").unwrap().drive, "E:\\");
        assert_eq!(report.verified_for("reader-b").unwrap().drive, "F:\\");
        assert!(report.verified_for("reader-c").is_none());
    }

    #[test]
    fn only_an_exact_single_container_match_is_verified() {
        let volumes = vec![
            ("USBSTOR\\CDROM&VEN_FT".into(), "{aaa}".into(), "E:".into()),
            (
                "USBSTOR\\CDROM&VEN_OTHER".into(),
                "{bbb}".into(),
                "F:".into(),
            ),
        ];
        assert_eq!(
            select_volume("{AAA}", &volumes).unwrap().2,
            "E:".to_string()
        );
        assert_eq!(
            select_volume("{ccc}", &volumes).unwrap_err(),
            AssociationStatus::NotFound
        );
        assert_eq!(
            select_volume("", &volumes).unwrap_err(),
            AssociationStatus::Uncertain("reader container ID is unavailable".into())
        );
        let duplicated = vec![
            ("A".into(), "{aaa}".into(), "E:".into()),
            ("B".into(), "{aaa}".into(), "F:".into()),
        ];
        assert!(matches!(
            select_volume("{aaa}", &duplicated),
            Err(AssociationStatus::Uncertain(_))
        ));
    }
}

/// Display name for a token that has no PC/SC reader, built from the USBSTOR
/// product (`PROD_TOKEN_2000AUTO` -> `USB Token 2000AUTO`) and its drive letter.
pub fn readerless_name(storage_instance: &str, drive: &str) -> String {
    let product = storage_instance
        .split('&')
        .find_map(|part| {
            part.get(..5)
                .filter(|head| head.eq_ignore_ascii_case("PROD_"))
                .map(|_| &part[5..])
        })
        .map(|product| {
            let product = product
                .get(..6)
                .filter(|head| head.eq_ignore_ascii_case("TOKEN_"))
                .map_or(product, |_| &product[6..]);
            product.replace('_', " ")
        })
        .filter(|product| !product.is_empty())
        .unwrap_or_else(|| "storage".into());
    format!("USB Token {} ({})", product, drive.trim_end_matches('\\'))
}

/// True for a device on the USB bus (`USB\VID_xxxx&PID_xxxx\...`). The vendor
/// and product are deliberately not tested: a token's CA, brand or firmware
/// never decides whether it is a candidate.
pub fn is_usb_bus_device(instance_id: &str) -> bool {
    instance_id
        .get(..4)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case(r"USB\"))
}

#[cfg(not(windows))]
pub fn discover() -> TopologyReport {
    TopologyReport::empty("PnP reader-to-volume association requires Windows")
}

#[cfg(windows)]
pub fn discover() -> TopologyReport {
    windows::discover()
}

#[cfg(windows)]
mod windows {
    use super::*;
    use std::collections::{BTreeMap, HashMap, HashSet};
    use std::ffi::OsString;
    use std::os::windows::ffi::OsStringExt;

    use windows_sys::Win32::Devices::DeviceAndDriverInstallation::{
        CM_Get_DevNode_PropertyW, CM_Get_Device_ID_List_SizeW, CM_Get_Device_ID_ListW,
        CM_Get_Device_IDW, CM_Get_Parent, CM_Locate_DevNodeW, DIGCF_DEVICEINTERFACE, DIGCF_PRESENT,
        SP_DEVICE_INTERFACE_DATA, SP_DEVICE_INTERFACE_DETAIL_DATA_W, SP_DEVINFO_DATA,
        SetupDiDestroyDeviceInfoList, SetupDiEnumDeviceInterfaces, SetupDiGetClassDevsW,
        SetupDiGetDeviceInstanceIdW, SetupDiGetDeviceInterfaceDetailW,
    };
    use windows_sys::Win32::Devices::Properties::DEVPKEY_Device_ContainerId;
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, FILE_SHARE_READ, FILE_SHARE_WRITE, GetDriveTypeW, GetLogicalDriveStringsW,
        OPEN_EXISTING,
    };
    use windows_sys::Win32::System::IO::DeviceIoControl;
    use windows_sys::Win32::System::Ioctl::{
        GUID_DEVINTERFACE_VOLUME, IOCTL_STORAGE_GET_DEVICE_NUMBER, STORAGE_DEVICE_NUMBER,
    };

    #[derive(Clone, Debug)]
    struct Node {
        instance_id: String,
        container_id: String,
        parent: Option<String>,
    }

    fn wide(input: &str) -> Vec<u16> {
        input.encode_utf16().chain(Some(0)).collect()
    }

    fn from_wide(input: &[u16]) -> String {
        let length = input
            .iter()
            .position(|value| *value == 0)
            .unwrap_or(input.len());
        OsString::from_wide(&input[..length])
            .to_string_lossy()
            .into_owned()
    }

    fn instance_id(devinst: u32) -> Option<String> {
        let mut buffer = [0u16; 1024];
        let result =
            unsafe { CM_Get_Device_IDW(devinst, buffer.as_mut_ptr(), buffer.len() as u32, 0) };
        (result == 0).then(|| from_wide(&buffer))
    }

    fn container_id(devinst: u32) -> Option<String> {
        let mut kind = 0u32;
        let mut buffer = [0u8; 64];
        let mut size = buffer.len() as u32;
        let result = unsafe {
            CM_Get_DevNode_PropertyW(
                devinst,
                &DEVPKEY_Device_ContainerId,
                &mut kind,
                buffer.as_mut_ptr(),
                &mut size,
                0,
            )
        };
        if result != 0 || kind != 0x0d || size < 16 {
            return None;
        }
        let bytes: [u8; 16] = buffer[..16].try_into().ok()?;
        Some(format!(
            "{{{:08x}-{:04x}-{:04x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}}}",
            u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]),
            u16::from_le_bytes([bytes[4], bytes[5]]),
            u16::from_le_bytes([bytes[6], bytes[7]]),
            bytes[8],
            bytes[9],
            bytes[10],
            bytes[11],
            bytes[12],
            bytes[13],
            bytes[14],
            bytes[15]
        ))
    }

    fn enumerate_nodes() -> (BTreeMap<String, Node>, Vec<String>) {
        let mut problems = Vec::new();
        let mut length = 0u32;
        let result = unsafe { CM_Get_Device_ID_List_SizeW(&mut length, std::ptr::null(), 0) };
        if result != 0 {
            problems.push(format!("CM_Get_Device_ID_List_SizeW failed: {result}"));
            return (BTreeMap::new(), problems);
        }
        let mut buffer = vec![0u16; length as usize];
        let result =
            unsafe { CM_Get_Device_ID_ListW(std::ptr::null(), buffer.as_mut_ptr(), length, 0) };
        if result != 0 {
            problems.push(format!("CM_Get_Device_ID_ListW failed: {result}"));
            return (BTreeMap::new(), problems);
        }
        let mut nodes = BTreeMap::new();
        let mut offset = 0usize;
        while offset < buffer.len() {
            let rest = &buffer[offset..];
            let end = rest
                .iter()
                .position(|value| *value == 0)
                .unwrap_or(rest.len());
            if end == 0 {
                break;
            }
            let instance = from_wide(&rest[..end]);
            offset += end + 1;
            let id = wide(&instance);
            let mut devinst = 0u32;
            if unsafe { CM_Locate_DevNodeW(&mut devinst, id.as_ptr(), 0) } != 0 {
                continue;
            }
            let Some(container) = container_id(devinst) else {
                continue;
            };
            let mut parent_inst = 0u32;
            let parent = (unsafe { CM_Get_Parent(&mut parent_inst, devinst, 0) } == 0)
                .then(|| instance_id(parent_inst))
                .flatten();
            nodes.insert(
                instance.clone(),
                Node {
                    instance_id: instance,
                    container_id: container,
                    parent,
                },
            );
        }
        (nodes, problems)
    }

    fn reader_names() -> Vec<String> {
        match pcsc::Context::establish(pcsc::Scope::User) {
            Ok(context) => context
                .list_readers_owned()
                .map(|names| {
                    names
                        .iter()
                        .map(|name| name.to_string_lossy().into_owned())
                        .collect()
                })
                .unwrap_or_default(),
            Err(_) => Vec::new(),
        }
    }

    fn decode_volume_path(
        detail: *const SP_DEVICE_INTERFACE_DETAIL_DATA_W,
        length: usize,
    ) -> String {
        // DevicePath is a variable-length UTF-16 string at offset 4 (cbSize).
        let slice = unsafe {
            std::slice::from_raw_parts(
                (detail as *const u8).add(4) as *const u16,
                length.saturating_sub(4) / 2,
            )
        };
        from_wide(slice)
    }

    fn storage_number(path: &str) -> Option<(u32, u32, u32)> {
        let path = wide(path);
        let handle: HANDLE = unsafe {
            CreateFileW(
                path.as_ptr(),
                0,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                std::ptr::null(),
                OPEN_EXISTING,
                0,
                std::ptr::null_mut(),
            )
        };
        if handle as isize == -1 {
            return None;
        }
        let mut number: STORAGE_DEVICE_NUMBER = unsafe { std::mem::zeroed() };
        let mut returned = 0u32;
        let ok = unsafe {
            DeviceIoControl(
                handle,
                IOCTL_STORAGE_GET_DEVICE_NUMBER,
                std::ptr::null(),
                0,
                &mut number as *mut _ as *mut _,
                std::mem::size_of::<STORAGE_DEVICE_NUMBER>() as u32,
                &mut returned,
                std::ptr::null_mut(),
            )
        };
        unsafe { CloseHandle(handle) };
        (ok != 0).then_some((
            number.DeviceType,
            number.DeviceNumber,
            number.PartitionNumber,
        ))
    }

    fn drive_letters() -> Vec<(String, (u32, u32, u32))> {
        let mut buffer = [0u16; 512];
        let length = unsafe { GetLogicalDriveStringsW(buffer.len() as u32, buffer.as_mut_ptr()) };
        let mut result = Vec::new();
        let mut offset = 0usize;
        while offset < length as usize {
            let rest = &buffer[offset..];
            let end = rest
                .iter()
                .position(|value| *value == 0)
                .unwrap_or(rest.len());
            if end == 0 {
                break;
            }
            let root = from_wide(&rest[..end]);
            offset += end + 1;
            let drive_type = unsafe { GetDriveTypeW(rest.as_ptr()) };
            if drive_type != 2 && drive_type != 3 && drive_type != 5 {
                continue;
            }
            let path = format!(r"\\.\{}", root.trim_end_matches('\\'));
            if let Some(number) = storage_number(&path) {
                result.push((root, number));
            }
        }
        result
    }

    /// `(storage_devnode, container, volume_device_path, storage_number)`.
    type VolumeInterface = (String, String, String, (u32, u32, u32));

    fn volume_interfaces() -> Vec<VolumeInterface> {
        let mut result = Vec::new();
        let set = unsafe {
            SetupDiGetClassDevsW(
                &GUID_DEVINTERFACE_VOLUME,
                std::ptr::null(),
                std::ptr::null_mut(),
                DIGCF_PRESENT | DIGCF_DEVICEINTERFACE,
            )
        };
        if set as isize == -1 {
            return result;
        }
        let mut index = 0u32;
        loop {
            let mut interface = SP_DEVICE_INTERFACE_DATA {
                cbSize: std::mem::size_of::<SP_DEVICE_INTERFACE_DATA>() as u32,
                ..Default::default()
            };
            if unsafe {
                SetupDiEnumDeviceInterfaces(
                    set,
                    std::ptr::null(),
                    &GUID_DEVINTERFACE_VOLUME,
                    index,
                    &mut interface,
                )
            } == 0
            {
                break;
            }
            index += 1;
            let mut required = 0u32;
            unsafe {
                SetupDiGetDeviceInterfaceDetailW(
                    set,
                    &interface,
                    std::ptr::null_mut(),
                    0,
                    &mut required,
                    std::ptr::null_mut(),
                );
            }
            if required == 0 || required > 64 * 1024 {
                continue;
            }
            let mut detail = vec![0u8; required as usize];
            let detail_ptr = detail.as_mut_ptr() as *mut SP_DEVICE_INTERFACE_DETAIL_DATA_W;
            unsafe {
                (*detail_ptr).cbSize =
                    std::mem::size_of::<SP_DEVICE_INTERFACE_DETAIL_DATA_W>() as u32;
            }
            let mut info = SP_DEVINFO_DATA {
                cbSize: std::mem::size_of::<SP_DEVINFO_DATA>() as u32,
                ..Default::default()
            };
            if unsafe {
                SetupDiGetDeviceInterfaceDetailW(
                    set,
                    &interface,
                    detail_ptr,
                    detail.len() as u32,
                    &mut required,
                    &mut info,
                )
            } == 0
            {
                continue;
            }
            let path = decode_volume_path(detail_ptr, detail.len());
            let mut id = [0u16; 1024];
            if unsafe {
                SetupDiGetDeviceInstanceIdW(
                    set,
                    &info,
                    id.as_mut_ptr(),
                    id.len() as u32,
                    std::ptr::null_mut(),
                )
            } == 0
            {
                continue;
            }
            let instance = from_wide(&id);
            let Some(container) = container_id(info.DevInst) else {
                continue;
            };
            let Some(number) = storage_number(&path) else {
                continue;
            };
            result.push((instance, container, path, number));
        }
        unsafe { SetupDiDestroyDeviceInfoList(set) };
        result
    }

    pub(super) fn discover() -> TopologyReport {
        let readers = reader_names();
        let (nodes, mut problems) = enumerate_nodes();
        if nodes.is_empty() && problems.is_empty() {
            problems.push("no present PnP devnodes were returned".into());
        }
        let drives = drive_letters();
        let interfaces = volume_interfaces();
        let mut drive_by_number: HashMap<(u32, u32, u32), String> = HashMap::new();
        for (root, number) in &drives {
            if drive_by_number.insert(*number, root.clone()).is_some() {
                problems.push(format!("two drive letters share storage number {number:?}"));
            }
        }

        // SCFILTER children carry the PC/SC reader name in their instance ID.
        let mut reader_devnode: HashMap<String, String> = HashMap::new();
        for node in nodes.values() {
            if !node.instance_id.starts_with("SCFILTER\\") {
                continue;
            }
            let instance = node.instance_id.to_ascii_lowercase();
            for reader in &readers {
                let key = reader_key(reader);
                if !key.is_empty()
                    && instance.contains(&key)
                    && let Some(parent) = &node.parent
                {
                    reader_devnode.insert(reader.clone(), parent.clone());
                }
            }
        }

        let storage_nodes: Vec<&Node> = nodes
            .values()
            .filter(|node| {
                node.instance_id.starts_with("USBSTOR\\")
                    && (node.instance_id.to_ascii_uppercase().contains("CDROM")
                        || node.instance_id.to_ascii_uppercase().contains("DISK"))
            })
            .collect();

        let mut volumes = Vec::new();
        for reader in &readers {
            let Some(devnode) = reader_devnode.get(reader) else {
                volumes.push(AttachedVolume {
                    reader: reader.clone(),
                    reader_devnode: String::new(),
                    container_id: String::new(),
                    storage_devnode: String::new(),
                    drive: String::new(),
                    volume_path: None,
                    readerless: false,
                    status: AssociationStatus::Uncertain(
                        "PC/SC reader name was not found in a present SCFILTER devnode".into(),
                    ),
                });
                continue;
            };
            let Some(reader_node) = nodes
                .iter()
                .find(|(key, _)| key.eq_ignore_ascii_case(devnode))
                .map(|(_, node)| node)
            else {
                volumes.push(AttachedVolume {
                    reader: reader.clone(),
                    reader_devnode: devnode.clone(),
                    container_id: String::new(),
                    storage_devnode: String::new(),
                    drive: String::new(),
                    volume_path: None,
                    readerless: false,
                    status: AssociationStatus::Uncertain(
                        "reader devnode disappeared during association".into(),
                    ),
                });
                continue;
            };
            let mut candidates = Vec::new();
            for storage in &storage_nodes {
                if !storage
                    .container_id
                    .eq_ignore_ascii_case(&reader_node.container_id)
                {
                    continue;
                }
                let interface = interfaces.iter().find(|(instance, _, _, _)| {
                    instance.eq_ignore_ascii_case(&storage.instance_id)
                });
                let Some((_, _, path, number)) = interface else {
                    continue;
                };
                let Some(drive) = drive_by_number.get(number) else {
                    continue;
                };
                candidates.push((storage.instance_id.clone(), drive.clone(), path.clone()));
            }
            match candidates.as_slice() {
                [(storage, drive, path)] => volumes.push(AttachedVolume {
                    reader: reader.clone(),
                    reader_devnode: devnode.clone(),
                    container_id: reader_node.container_id.clone(),
                    storage_devnode: storage.clone(),
                    drive: drive.clone(),
                    volume_path: Some(path.clone()),
                    readerless: false,
                    status: AssociationStatus::Verified,
                }),
                [] => {
                    // The container matched no USBSTOR devnode: a token without
                    // embedded storage is a normal product case.
                    let same_container = storage_nodes.iter().any(|storage| {
                        storage
                            .container_id
                            .eq_ignore_ascii_case(&reader_node.container_id)
                    });
                    volumes.push(AttachedVolume {
                        reader: reader.clone(),
                        reader_devnode: devnode.clone(),
                        container_id: reader_node.container_id.clone(),
                        storage_devnode: String::new(),
                        drive: String::new(),
                        volume_path: None,
                        readerless: false,
                        status: if same_container {
                            AssociationStatus::Uncertain(
                                "a storage devnode shares the container but no mounted volume matched its storage number".into(),
                            )
                        } else {
                            AssociationStatus::NotFound
                        },
                    });
                }
                _ => volumes.push(AttachedVolume {
                    reader: reader.clone(),
                    reader_devnode: devnode.clone(),
                    container_id: reader_node.container_id.clone(),
                    storage_devnode: String::new(),
                    drive: String::new(),
                    volume_path: None,
                    readerless: false,
                    status: AssociationStatus::Uncertain(format!(
                        "{} mounted volumes share the reader container",
                        candidates.len()
                    )),
                }),
            }
        }

        // Tokens that show only their virtual CD-ROM or disk have no PC/SC reader
        // to anchor on. Any mounted USB mass-storage function is a candidate,
        // whatever its vendor: the desktop layer decides whether it is a token
        // from the setup package on its volume. The volume must still be
        // verified by storage number, so a drive letter is never guessed.
        let claimed: HashSet<String> = volumes
            .iter()
            .filter(|volume| !volume.container_id.is_empty())
            .map(|volume| volume.container_id.to_ascii_lowercase())
            .collect();
        for storage in &storage_nodes {
            if claimed.contains(&storage.container_id.to_ascii_lowercase()) {
                continue;
            }
            let Some(parent) = &storage.parent else {
                continue;
            };
            if !is_usb_bus_device(parent) {
                continue;
            }
            let Some((_, _, path, number)) = interfaces
                .iter()
                .find(|(instance, _, _, _)| instance.eq_ignore_ascii_case(&storage.instance_id))
            else {
                continue;
            };
            let Some(drive) = drive_by_number.get(number) else {
                continue;
            };
            volumes.push(AttachedVolume {
                reader: readerless_name(&storage.instance_id, drive),
                reader_devnode: parent.clone(),
                container_id: storage.container_id.clone(),
                storage_devnode: storage.instance_id.clone(),
                drive: drive.clone(),
                volume_path: Some(path.clone()),
                status: AssociationStatus::Verified,
                readerless: true,
            });
        }

        TopologyReport {
            volumes,
            readers,
            problems,
        }
    }
}
