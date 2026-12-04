// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Samara contributors
//! Which mounted volumes are removable drives: USB sticks and disks, SD
//! cards, FireWire.
//!
//! - Windows: drives Windows calls removable, and any drive on a USB, SD,
//!   MMC or FireWire bus (USB disks often present as fixed).
//! - macOS: volumes under `/Volumes` that `diskutil` reports as external,
//!   except disk images, and never the boot volume.
//!
//! Network shares and disk images are other channels, not this one.

use std::collections::HashMap;
use std::path::PathBuf;

/// What's known about the volumes seen so far, so each is looked up once.
#[derive(Debug, Default)]
pub struct Cache {
    #[allow(dead_code)] // used on macOS
    known: HashMap<(PathBuf, u64), bool>,
}

/// The removable volumes mounted now, by mount point.
pub async fn removable(cache: &mut Cache) -> Vec<PathBuf> {
    #[cfg(target_os = "macos")]
    return macos::removable(cache).await;
    #[cfg(windows)]
    {
        let _ = cache;
        return tokio::task::spawn_blocking(windows::removable)
            .await
            .unwrap_or_default();
    }
    #[allow(unreachable_code)]
    {
        let _ = cache;
        vec![]
    }
}

/// From `diskutil info -plist`: whether the volume is a removable drive.
/// The plist is the system tool's, but the volume name in it is the
/// user's; it is parsed without a DTD.
pub fn diskutil_says_removable(plist: &str) -> bool {
    let Some(start) = plist.find("<plist") else {
        return false;
    };
    let opts = roxmltree::ParsingOptions {
        allow_dtd: false,
        ..Default::default()
    };
    let Ok(doc) = roxmltree::Document::parse_with_options(&plist[start..], opts) else {
        return false;
    };
    let Some(dict) = doc
        .root_element()
        .children()
        .find(|n| n.has_tag_name("dict"))
    else {
        return false;
    };
    let mut values: HashMap<&str, roxmltree::Node> = HashMap::new();
    let mut key = None;
    for n in dict.children().filter(|n| n.is_element()) {
        if n.has_tag_name("key") {
            key = n.text();
        } else if let Some(k) = key.take() {
            values.insert(k, n);
        }
    }
    let flag = |k: &str| values.get(k).is_some_and(|n| n.has_tag_name("true"));
    let text = |k: &str| values.get(k).and_then(|n| n.text()).unwrap_or("");
    // An error answer has none of these, so it is never removable.
    if text("MountPoint") == "/" || text("BusProtocol") == "Disk Image" {
        return false;
    }
    flag("RemovableMediaOrExternalDevice")
        || !values
            .get("Internal")
            .is_none_or(|n| n.has_tag_name("true"))
}

#[cfg(target_os = "macos")]
mod macos {
    use std::os::unix::fs::MetadataExt;
    use std::path::{Path, PathBuf};
    use std::time::Duration;

    use super::Cache;

    const DISKUTIL: &str = "/usr/sbin/diskutil";

    pub async fn removable(cache: &mut Cache) -> Vec<PathBuf> {
        let Ok(entries) = std::fs::read_dir("/Volumes") else {
            return vec![];
        };
        let mut out = vec![];
        let mut seen = vec![];
        for e in entries.flatten() {
            let path = e.path();
            // "Macintosh HD" is a link to "/".
            let Ok(meta) = std::fs::symlink_metadata(&path) else {
                continue;
            };
            if !meta.is_dir() {
                continue;
            }
            let key = (path.clone(), meta.dev());
            seen.push(key.clone());
            let yes = match cache.known.get(&key) {
                Some(&v) => v,
                None => {
                    let v = ask(&path).await;
                    cache.known.insert(key, v);
                    v
                }
            };
            if yes {
                out.push(path);
            }
        }
        // Forget unmounted volumes.
        cache.known.retain(|k, _| seen.contains(k));
        out
    }

    async fn ask(path: &Path) -> bool {
        let Some(p) = path.to_str() else {
            return false;
        };
        let args = ["info", "-plist", p];
        match crate::posture::exec::run(Path::new(DISKUTIL), &args, Duration::from_secs(15)).await {
            Ok(out) => super::diskutil_says_removable(&out.stdout),
            Err(_) => false,
        }
    }
}

#[cfg(windows)]
mod windows {
    use std::path::PathBuf;

    use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::Storage::FileSystem::{
        BusType1394, BusTypeMmc, BusTypeSd, BusTypeUsb, CreateFileW, FILE_SHARE_READ,
        FILE_SHARE_WRITE, GetDriveTypeW, GetLogicalDrives, OPEN_EXISTING,
    };
    use windows_sys::Win32::System::IO::DeviceIoControl;
    use windows_sys::Win32::System::Ioctl::{
        IOCTL_STORAGE_QUERY_PROPERTY, PropertyStandardQuery, STORAGE_DEVICE_DESCRIPTOR,
        STORAGE_PROPERTY_QUERY, StorageDeviceProperty,
    };

    /// `GetDriveTypeW`'s answer for a removable drive.
    const DRIVE_REMOVABLE: u32 = 2;

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain([0]).collect()
    }

    pub fn removable() -> Vec<PathBuf> {
        let system = std::env::var("SystemDrive")
            .unwrap_or_else(|_| "C:".into())
            .to_ascii_uppercase();
        // SAFETY: no arguments; returns a bitmask of drive letters.
        #[allow(unsafe_code)]
        let mask = unsafe { GetLogicalDrives() };
        let mut out = vec![];
        for i in 0..26u8 {
            if mask & (1 << i) == 0 {
                continue;
            }
            let letter = format!("{}:", char::from(b'A' + i));
            if letter == system {
                continue;
            }
            let root = wide(&format!("{letter}\\"));
            // SAFETY: `root` is a NUL-terminated UTF-16 string that outlives
            // the call.
            #[allow(unsafe_code)]
            let kind = unsafe { GetDriveTypeW(root.as_ptr()) };
            if kind == DRIVE_REMOVABLE || on_removable_bus(&letter) {
                out.push(PathBuf::from(format!("{letter}\\")));
            }
        }
        out
    }

    /// Whether the drive's disk is on a USB, SD, MMC or FireWire bus.
    fn on_removable_bus(letter: &str) -> bool {
        let device = wide(&format!("\\\\.\\{letter}"));
        // SAFETY: `device` is NUL-terminated and outlives the call. No
        // access rights are asked for: the storage query needs none, and
        // the volume isn't locked or read.
        #[allow(unsafe_code)]
        let h = unsafe {
            CreateFileW(
                device.as_ptr(),
                0,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                std::ptr::null(),
                OPEN_EXISTING,
                0,
                std::ptr::null_mut(),
            )
        };
        if h == INVALID_HANDLE_VALUE {
            return false;
        }
        let query = STORAGE_PROPERTY_QUERY {
            PropertyId: StorageDeviceProperty,
            QueryType: PropertyStandardQuery,
            AdditionalParameters: [0],
        };
        // The descriptor's fixed part; the strings after it aren't needed.
        let mut desc = STORAGE_DEVICE_DESCRIPTOR::default();
        let mut got = 0u32;
        // SAFETY: `h` is a valid handle; the input and output pointers
        // point at live values of the sizes given; no overlapped I/O.
        #[allow(unsafe_code)]
        let ok = unsafe {
            DeviceIoControl(
                h,
                IOCTL_STORAGE_QUERY_PROPERTY,
                (&query as *const STORAGE_PROPERTY_QUERY).cast(),
                size_of::<STORAGE_PROPERTY_QUERY>() as u32,
                (&mut desc as *mut STORAGE_DEVICE_DESCRIPTOR).cast(),
                size_of::<STORAGE_DEVICE_DESCRIPTOR>() as u32,
                &mut got,
                std::ptr::null_mut(),
            )
        };
        // SAFETY: `h` was opened above and is closed once.
        #[allow(unsafe_code)]
        unsafe {
            CloseHandle(h)
        };
        // A short answer (an error, or "more data") still has the bus type
        // if it covers that field.
        let need = std::mem::offset_of!(STORAGE_DEVICE_DESCRIPTOR, BusType) + 4;
        let _ = ok;
        (got as usize) >= need
            && [BusTypeUsb, BusTypeSd, BusTypeMmc, BusType1394].contains(&desc.BusType)
    }
}

#[cfg(test)]
mod tests {
    use super::diskutil_says_removable;

    fn plist(pairs: &str) -> String {
        format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \
             \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n<plist version=\"1.0\">\n<dict>{pairs}</dict>\n</plist>\n"
        )
    }

    #[test]
    fn diskutil_output_is_classified() {
        // As seen on a Mac: the boot volume, Recovery, a disk image.
        let boot = plist(
            "<key>BusProtocol</key><string>Apple Fabric</string><key>Internal</key><true/>\
             <key>MountPoint</key><string>/</string><key>RemovableMediaOrExternalDevice</key><false/>",
        );
        let recovery = plist(
            "<key>BusProtocol</key><string>Apple Fabric</string><key>Internal</key><true/>\
             <key>MountPoint</key><string>/Volumes/Recovery</string><key>RemovableMediaOrExternalDevice</key><false/>",
        );
        let image = plist(
            "<key>BusProtocol</key><string>Disk Image</string><key>Internal</key><false/>\
             <key>MountPoint</key><string>/Volumes/X</string><key>RemovableMediaOrExternalDevice</key><true/>",
        );
        let usb = plist(
            "<key>BusProtocol</key><string>USB</string><key>Internal</key><false/>\
             <key>MountPoint</key><string>/Volumes/STICK</string><key>RemovableMediaOrExternalDevice</key><true/>",
        );
        let sd = plist(
            "<key>BusProtocol</key><string>Secure Digital</string><key>Internal</key><true/>\
             <key>MountPoint</key><string>/Volumes/CARD</string><key>RemovableMediaOrExternalDevice</key><true/>",
        );
        let error = plist(
            "<key>Error</key><true/><key>ErrorMessage</key><string>Could not find disk</string>",
        );
        assert!(!diskutil_says_removable(&boot));
        // Booted from an external disk: still the boot volume.
        let external_boot = plist(
            "<key>BusProtocol</key><string>USB</string><key>Internal</key><false/>\
             <key>MountPoint</key><string>/</string><key>RemovableMediaOrExternalDevice</key><true/>",
        );
        assert!(!diskutil_says_removable(&external_boot));
        assert!(!diskutil_says_removable(&recovery));
        assert!(!diskutil_says_removable(&image));
        assert!(!diskutil_says_removable(&error));
        assert!(diskutil_says_removable(&usb));
        assert!(diskutil_says_removable(&sd));
        assert!(!diskutil_says_removable(""));
        assert!(!diskutil_says_removable("<plist><dict><key>Internal"));
        // A volume named to look like plist keys is only a string.
        let named = plist(
            "<key>BusProtocol</key><string>Apple Fabric</string><key>Internal</key><true/>\
             <key>MountPoint</key><string>/Volumes/&lt;key&gt;Internal&lt;/key&gt;&lt;false/&gt;</string>\
             <key>RemovableMediaOrExternalDevice</key><false/>",
        );
        assert!(!diskutil_says_removable(&named));
        // Entities declared in the document aren't expanded: no DTD.
        let entity = "<?xml version=\"1.0\"?>\n<!DOCTYPE plist [<!ENTITY e \"<key>Internal</key><false/>\">]>\n\
                      <plist version=\"1.0\"><dict>&e;<key>MountPoint</key><string>/Volumes/X</string></dict></plist>";
        assert!(!diskutil_says_removable(entity));
    }
}
