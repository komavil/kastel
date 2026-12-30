//! Disques virtuels (API Win32 VirtDisk) : ouverture en lecture seule d'un VHDX figé par un point de contrôle,
//! informations (taille, secteurs, suivi des modifications RCT), zones modifiées depuis un identifiant RCT
//! (QueryChangesVirtualDisk), attachement sans lettre de lecteur et accès au disque physique \\.\PhysicalDriveN.
//! Les décalages renvoyés par RCT sont des décalages du disque virtuel (pas du fichier VHDX) : la lecture passe
//! donc par le disque attaché.

#![cfg(windows)]

use std::ffi::OsStr;
use std::os::windows::ffi::OsStrExt;

use windows_sys::core::GUID;
use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, LUID};
use windows_sys::Win32::Security::{
    AdjustTokenPrivileges, LookupPrivilegeValueW, SE_PRIVILEGE_ENABLED, TOKEN_ADJUST_PRIVILEGES, TOKEN_PRIVILEGES,
    TOKEN_QUERY, LUID_AND_ATTRIBUTES,
};
use windows_sys::Win32::Storage::Vhd::*;
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

fn wide(s: &str) -> Vec<u16> {
    OsStr::new(s).encode_wide().chain(std::iter::once(0)).collect()
}

fn werr(what: &str, code: u32) -> String {
    let msg = std::io::Error::from_raw_os_error(code as i32);
    format!("{what} : {msg} (code {code})")
}

/// Privilège « Effectuer les tâches de maintenance de volume », exigé par AttachVirtualDisk.
pub fn enable_privileges() {
    unsafe {
        let mut tok: HANDLE = std::ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &mut tok) == 0 {
            return;
        }
        for name in ["SeManageVolumePrivilege", "SeBackupPrivilege", "SeRestorePrivilege"] {
            let mut luid = LUID { LowPart: 0, HighPart: 0 };
            if LookupPrivilegeValueW(std::ptr::null(), wide(name).as_ptr(), &mut luid) == 0 {
                continue;
            }
            let tp = TOKEN_PRIVILEGES {
                PrivilegeCount: 1,
                Privileges: [LUID_AND_ATTRIBUTES { Luid: luid, Attributes: SE_PRIVILEGE_ENABLED }],
            };
            AdjustTokenPrivileges(tok, 0, &tp, 0, std::ptr::null_mut(), std::ptr::null_mut());
        }
        CloseHandle(tok);
    }
}

pub struct Vhd {
    h: HANDLE,
    attached: bool,
    pub path: String,
}

unsafe impl Send for Vhd {}

impl Drop for Vhd {
    fn drop(&mut self) {
        unsafe {
            if self.attached {
                DetachVirtualDisk(self.h, DETACH_VIRTUAL_DISK_FLAG_NONE, 0);
            }
            CloseHandle(self.h);
        }
    }
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct Info {
    pub capacity: u64,
    pub physical_size: u64,
    pub block_size: u32,
    pub logical_sector: u32,
    pub physical_sector: u32,
    pub identifier: String,
    pub rct_enabled: bool,
    pub rct_newer_changes: bool,
    pub rct_id: Option<String>,
}

fn guid_str(g: &GUID) -> String {
    format!("{:08x}-{:04x}-{:04x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}", g.data1, g.data2, g.data3,
            g.data4[0], g.data4[1], g.data4[2], g.data4[3], g.data4[4], g.data4[5], g.data4[6], g.data4[7])
}

impl Vhd {
    /// Ouverture (version 2 des paramètres : accès selon ReadOnly / GetInfoOnly, masque d'accès NONE).
    pub fn open(path: &str, read_only: bool, info_only: bool) -> Result<Vhd, String> {
        let st = VIRTUAL_STORAGE_TYPE { DeviceId: VIRTUAL_STORAGE_TYPE_DEVICE_UNKNOWN, VendorId: unsafe { std::mem::zeroed() } };
        let mut p: OPEN_VIRTUAL_DISK_PARAMETERS = unsafe { std::mem::zeroed() };
        p.Version = OPEN_VIRTUAL_DISK_VERSION_2;
        p.Anonymous.Version2.ReadOnly = read_only as i32;
        p.Anonymous.Version2.GetInfoOnly = info_only as i32;
        let mut h: HANDLE = std::ptr::null_mut();
        let r = unsafe {
            OpenVirtualDisk(&st, wide(path).as_ptr(), VIRTUAL_DISK_ACCESS_NONE, OPEN_VIRTUAL_DISK_FLAG_NONE, &p, &mut h)
        };
        if r != 0 {
            return Err(werr(&format!("ouverture de {path}"), r));
        }
        Ok(Vhd { h, attached: false, path: path.to_string() })
    }

    fn info_raw(&self, version: GET_VIRTUAL_DISK_INFO_VERSION) -> Result<Vec<u64>, String> {
        let mut buf = vec![0u64; 512];
        let mut size = (buf.len() * 8) as u32;
        let mut used = 0u32;
        unsafe {
            let gi = buf.as_mut_ptr() as *mut GET_VIRTUAL_DISK_INFO;
            (*gi).Version = version;
            let r = GetVirtualDiskInformation(self.h, &mut size, gi, &mut used);
            if r != 0 {
                return Err(werr("GetVirtualDiskInformation", r));
            }
        }
        Ok(buf)
    }

    pub fn info(&self) -> Result<Info, String> {
        unsafe {
            let b = self.info_raw(GET_VIRTUAL_DISK_INFO_SIZE)?;
            let gi = &*(b.as_ptr() as *const GET_VIRTUAL_DISK_INFO);
            let sz = gi.Anonymous.Size;
            let mut out = Info {
                capacity: sz.VirtualSize, physical_size: sz.PhysicalSize, block_size: sz.BlockSize,
                logical_sector: sz.SectorSize, physical_sector: 0, identifier: String::new(), rct_enabled: false,
                rct_newer_changes: false, rct_id: None,
            };
            if let Ok(b) = self.info_raw(GET_VIRTUAL_DISK_INFO_VHD_PHYSICAL_SECTOR_SIZE) {
                out.physical_sector = (*(b.as_ptr() as *const GET_VIRTUAL_DISK_INFO)).Anonymous.VhdPhysicalSectorSize;
            }
            if let Ok(b) = self.info_raw(GET_VIRTUAL_DISK_INFO_IDENTIFIER) {
                out.identifier = guid_str(&(*(b.as_ptr() as *const GET_VIRTUAL_DISK_INFO)).Anonymous.Identifier);
            }
            if let Ok(b) = self.info_raw(GET_VIRTUAL_DISK_INFO_CHANGE_TRACKING_STATE) {
                let gi = b.as_ptr() as *const GET_VIRTUAL_DISK_INFO;
                let ct = &(*gi).Anonymous.ChangeTrackingState;
                out.rct_enabled = ct.Enabled != 0;
                out.rct_newer_changes = ct.NewerChanges != 0;
                // MostRecentId : chaîne UTF-16 terminée par un zéro, à la suite de la structure
                let p = ct.MostRecentId.as_ptr();
                let max = (b.len() * 8 - (p as usize - b.as_ptr() as usize)) / 2;
                let mut n = 0;
                while n < max && *p.add(n) != 0 {
                    n += 1;
                }
                if n > 0 {
                    out.rct_id = Some(String::from_utf16_lossy(std::slice::from_raw_parts(p, n)));
                }
            }
            Ok(out)
        }
    }

    /// Zones modifiées depuis l'identifiant RCT `since` (décalages du disque virtuel), par pages de 4096 zones.
    pub fn query_changes(&self, since: &str, capacity: u64) -> Result<Vec<(u64, u64)>, String> {
        let id = wide(since);
        let mut out = Vec::new();
        let mut off = 0u64;
        let mut ranges: Vec<QUERY_CHANGES_VIRTUAL_DISK_RANGE> = vec![unsafe { std::mem::zeroed() }; 4096];
        while off < capacity {
            let mut count = ranges.len() as u32;
            let mut processed = 0u64;
            let r = unsafe {
                QueryChangesVirtualDisk(self.h, id.as_ptr(), off, capacity - off, QUERY_CHANGES_VIRTUAL_DISK_FLAG_NONE,
                                        ranges.as_mut_ptr(), &mut count, &mut processed)
            };
            if r != 0 {
                return Err(werr(&format!("QueryChangesVirtualDisk depuis {since}"), r));
            }
            for z in &ranges[..count as usize] {
                out.push((z.ByteOffset, z.ByteLength));
            }
            if processed == 0 {
                return Err("QueryChangesVirtualDisk : aucune progression".into());
            }
            off += processed;
        }
        Ok(out)
    }

    /// Attachement local sans lettre de lecteur (lecture seule pour une sauvegarde), détaché à la fermeture.
    pub fn attach(&mut self, read_only: bool) -> Result<(), String> {
        let mut p: ATTACH_VIRTUAL_DISK_PARAMETERS = unsafe { std::mem::zeroed() };
        p.Version = ATTACH_VIRTUAL_DISK_VERSION_1;
        let mut flags = ATTACH_VIRTUAL_DISK_FLAG_NO_DRIVE_LETTER;
        if read_only {
            flags |= ATTACH_VIRTUAL_DISK_FLAG_READ_ONLY;
        }
        let r = unsafe { AttachVirtualDisk(self.h, std::ptr::null_mut(), flags, 0, &p, std::ptr::null()) };
        if r != 0 {
            return Err(werr(&format!("attachement de {}", self.path), r));
        }
        self.attached = true;
        Ok(())
    }

    pub fn physical_path(&self) -> Result<String, String> {
        let mut buf = vec![0u16; 512];
        let mut size = (buf.len() * 2) as u32;
        let r = unsafe { GetVirtualDiskPhysicalPath(self.h, &mut size, buf.as_mut_ptr()) };
        if r != 0 {
            return Err(werr("GetVirtualDiskPhysicalPath", r));
        }
        let n = buf.iter().position(|c| *c == 0).unwrap_or(buf.len());
        Ok(String::from_utf16_lossy(&buf[..n]))
    }
}
