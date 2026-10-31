//! Read-only diagnostic: prints the PnP topology used by the USB-embedded
//! middleware resolver. Run with `cargo run --example pnp_dump`.
#[cfg(windows)]
fn main() {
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
    use windows_sys::Win32::Foundation::ERROR_NO_MORE_ITEMS;
    use windows_sys::Win32::Storage::FileSystem::{
        GetDriveTypeW, GetLogicalDriveStringsW, QueryDosDeviceW,
    };

    fn wide(input: &str) -> Vec<u16> {
        input.encode_utf16().chain(Some(0)).collect()
    }
    fn from_wide(input: &[u16]) -> String {
        let len = input.iter().position(|v| *v == 0).unwrap_or(input.len());
        OsString::from_wide(&input[..len])
            .to_string_lossy()
            .into_owned()
    }
    fn instance_id(devinst: u32) -> String {
        let mut buffer = [0u16; 1024];
        let result =
            unsafe { CM_Get_Device_IDW(devinst, buffer.as_mut_ptr(), buffer.len() as u32, 0) };
        if result != 0 {
            return format!("<CM_Get_Device_IDW {result}>");
        }
        from_wide(&buffer)
    }
    fn container(devinst: u32) -> String {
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
        if result != 0 {
            return format!("<property {result}>");
        }
        // DEVPROP_TYPE_GUID = 0x0000000D, payload is the 16-byte GUID.
        if kind != 0x0d || size < 16 {
            return format!("<kind {kind} size {size}>");
        }
        let bytes: [u8; 16] = buffer[..16].try_into().unwrap();
        uuid_text(&bytes)
    }
    fn uuid_text(bytes: &[u8; 16]) -> String {
        format!(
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
        )
    }

    println!("== devnodes ==");
    for filter in ["USB", "USBSTOR", "SCFILTER"] {
        let filter_wide = wide(filter);
        let mut length = 0u32;
        let result = unsafe {
            CM_Get_Device_ID_List_SizeW(
                &mut length,
                filter_wide.as_ptr(),
                windows_sys::Win32::Devices::DeviceAndDriverInstallation::CM_GETIDLIST_FILTER_PRESENT,
            )
        };
        if result != 0 {
            println!("{filter}: size error {result}");
            continue;
        }
        let mut buffer = vec![0u16; length as usize];
        let result = unsafe {
            CM_Get_Device_ID_ListW(
                filter_wide.as_ptr(),
                buffer.as_mut_ptr(),
                length,
                windows_sys::Win32::Devices::DeviceAndDriverInstallation::CM_GETIDLIST_FILTER_PRESENT,
            )
        };
        if result != 0 {
            println!("{filter}: list error {result}");
            continue;
        }
        let mut offset = 0usize;
        while offset < buffer.len() {
            let rest = &buffer[offset..];
            let end = rest.iter().position(|v| *v == 0).unwrap_or(rest.len());
            if end == 0 {
                break;
            }
            let id = from_wide(&rest[..end]);
            let mut devinst = 0u32;
            let id_wide = wide(&id);
            let result = unsafe { CM_Locate_DevNodeW(&mut devinst, id_wide.as_ptr(), 0) };
            if result != 0 {
                println!("  {id} <locate {result}>");
            } else {
                let mut parent = 0u32;
                let parent_result = unsafe { CM_Get_Parent(&mut parent, devinst, 0) };
                println!(
                    "  {id}\n    container={} parent={}",
                    container(devinst),
                    if parent_result == 0 {
                        instance_id(parent)
                    } else {
                        "<root>".into()
                    }
                );
            }
            offset += end + 1;
        }
    }

    println!("== volume interfaces ==");
    use windows_sys::Win32::System::Ioctl::GUID_DEVINTERFACE_VOLUME;
    let set = unsafe {
        SetupDiGetClassDevsW(
            &GUID_DEVINTERFACE_VOLUME,
            std::ptr::null(),
            std::ptr::null_mut(),
            DIGCF_PRESENT | DIGCF_DEVICEINTERFACE,
        )
    };
    if set as isize == -1 {
        println!("SetupDiGetClassDevs failed");
    } else {
        let mut index = 0;
        loop {
            let mut interface = SP_DEVICE_INTERFACE_DATA {
                cbSize: std::mem::size_of::<SP_DEVICE_INTERFACE_DATA>() as u32,
                ..Default::default()
            };
            let ok = unsafe {
                SetupDiEnumDeviceInterfaces(
                    set,
                    std::ptr::null(),
                    &GUID_DEVINTERFACE_VOLUME,
                    index,
                    &mut interface,
                )
            };
            if ok == 0 {
                if unsafe { windows_sys::Win32::Foundation::GetLastError() } == ERROR_NO_MORE_ITEMS
                {
                    break;
                }
                println!("enum error");
                break;
            }
            let mut required = 0u32;
            unsafe {
                SetupDiGetDeviceInterfaceDetailW(
                    set,
                    &interface,
                    std::ptr::null_mut(),
                    0,
                    &mut required,
                    std::ptr::null_mut(),
                )
            };
            let mut detail = vec![0u8; required.max(1024) as usize];
            let detail_ptr = detail.as_mut_ptr() as *mut SP_DEVICE_INTERFACE_DETAIL_DATA_W;
            unsafe {
                (*detail_ptr).cbSize =
                    std::mem::size_of::<SP_DEVICE_INTERFACE_DETAIL_DATA_W>() as u32;
            }
            let mut info = SP_DEVINFO_DATA {
                cbSize: std::mem::size_of::<SP_DEVINFO_DATA>() as u32,
                ..Default::default()
            };
            let ok = unsafe {
                SetupDiGetDeviceInterfaceDetailW(
                    set,
                    &interface,
                    detail_ptr,
                    detail.len() as u32,
                    &mut required,
                    &mut info,
                )
            };
            if ok != 0 {
                let raw_path = unsafe {
                    std::slice::from_raw_parts(
                        (detail_ptr as *const u8).add(4) as *const u16,
                        (detail.len().saturating_sub(4)) / 2,
                    )
                };
                let path = from_wide(raw_path);
                let mut id = [0u16; 1024];
                let mut needed = 0u32;
                unsafe {
                    SetupDiGetDeviceInstanceIdW(
                        set,
                        &info,
                        id.as_mut_ptr(),
                        id.len() as u32,
                        &mut needed,
                    )
                };
                println!(
                    "  {}\n    id={} container={} devinst_parent={}",
                    path,
                    from_wide(&id),
                    container(info.DevInst),
                    instance_id(unsafe {
                        let mut p = 0u32;
                        if CM_Get_Parent(&mut p, info.DevInst, 0) == 0 {
                            p
                        } else {
                            0
                        }
                    })
                );
            }
            index += 1;
        }
        unsafe { SetupDiDestroyDeviceInfoList(set) };
    }

    println!("== storage numbers ==");
    use windows_sys::Win32::Foundation::{CloseHandle, GENERIC_READ, HANDLE};
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
    };
    use windows_sys::Win32::System::IO::DeviceIoControl;
    use windows_sys::Win32::System::Ioctl::{
        IOCTL_STORAGE_GET_DEVICE_NUMBER, STORAGE_DEVICE_NUMBER,
    };
    fn storage_number(path: &str) -> String {
        let path = wide(path);
        let handle: HANDLE = unsafe {
            CreateFileW(
                path.as_ptr(),
                GENERIC_READ,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                std::ptr::null(),
                OPEN_EXISTING,
                0,
                std::ptr::null_mut(),
            )
        };
        if handle as isize == -1 {
            return "<open failed>".into();
        }
        let mut number = STORAGE_DEVICE_NUMBER::default();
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
        if ok == 0 {
            format!("<ioctl failed {}>", unsafe {
                windows_sys::Win32::Foundation::GetLastError()
            })
        } else {
            format!(
                "type={} number={} partition={}",
                number.DeviceType, number.DeviceNumber, number.PartitionNumber
            )
        }
    }
    // Re-enumerate interfaces to print storage numbers.
    let set = unsafe {
        SetupDiGetClassDevsW(
            &GUID_DEVINTERFACE_VOLUME,
            std::ptr::null(),
            std::ptr::null_mut(),
            DIGCF_PRESENT | DIGCF_DEVICEINTERFACE,
        )
    };
    if set as isize != -1 {
        let mut index = 0;
        loop {
            let mut interface = SP_DEVICE_INTERFACE_DATA {
                cbSize: std::mem::size_of::<SP_DEVICE_INTERFACE_DATA>() as u32,
                ..Default::default()
            };
            let ok = unsafe {
                SetupDiEnumDeviceInterfaces(
                    set,
                    std::ptr::null(),
                    &GUID_DEVINTERFACE_VOLUME,
                    index,
                    &mut interface,
                )
            };
            if ok == 0 {
                break;
            }
            let mut required = 0u32;
            unsafe {
                SetupDiGetDeviceInterfaceDetailW(
                    set,
                    &interface,
                    std::ptr::null_mut(),
                    0,
                    &mut required,
                    std::ptr::null_mut(),
                )
            };
            let mut detail = vec![0u8; required.max(1024) as usize];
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
            } != 0
            {
                let raw_path = unsafe {
                    std::slice::from_raw_parts(
                        (detail_ptr as *const u8).add(4) as *const u16,
                        (detail.len().saturating_sub(4)) / 2,
                    )
                };
                let path = from_wide(raw_path);
                let mut id = [0u16; 1024];
                unsafe {
                    SetupDiGetDeviceInstanceIdW(
                        set,
                        &info,
                        id.as_mut_ptr(),
                        id.len() as u32,
                        std::ptr::null_mut(),
                    )
                };
                println!(
                    "  {} -> {} [{}]",
                    from_wide(&id),
                    storage_number(&path),
                    path
                );
            }
            index += 1;
        }
        unsafe { SetupDiDestroyDeviceInfoList(set) };
    }
    for drive in ["C:", "D:", "E:"] {
        println!("  {drive} -> {}", storage_number(&format!(r"\\.\{drive}")));
    }

    println!("== drives ==");
    let mut drives = [0u16; 512];
    let length = unsafe { GetLogicalDriveStringsW(drives.len() as u32, drives.as_mut_ptr()) };
    let mut offset = 0usize;
    while offset < length as usize {
        let rest = &drives[offset..];
        let end = rest.iter().position(|v| *v == 0).unwrap_or(rest.len());
        if end == 0 {
            break;
        }
        let drive = from_wide(&rest[..end]);
        let drive_type = unsafe { GetDriveTypeW(rest.as_ptr()) };
        let mut target = [0u16; 1024];
        let result = unsafe {
            QueryDosDeviceW(
                wide(drive.trim_end_matches('\\')).as_ptr(),
                target.as_mut_ptr(),
                target.len() as u32,
            )
        };
        println!(
            "  {drive} type={drive_type} target={}",
            if result != 0 {
                from_wide(&target)
            } else {
                "<none>".into()
            }
        );
        offset += end + 1;
    }
}

#[cfg(not(windows))]
fn main() {}
