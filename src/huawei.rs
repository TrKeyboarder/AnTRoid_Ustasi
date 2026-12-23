//! Huawei / HiSilicon Kirin support: USB mode identification, OEMINFO
//! parsing and the fastboot OEM surface (info, bootloader unlock, FRP erase).
//!
//! Scope notes (honest, per chipset):
//!   * Testpoint / USB COM 1.0 (`12d1:3609`) is the BootROM VCOM port. Free
//!     loader-based unlocking exists for Kirin 620-960 through open-source
//!     tools (PotatoNV, GPL-3); the loader images themselves are Huawei's
//!     property and are never bundled here.
//!   * DLOAD / USB Update (`12d1:107d`) speaks the HDLC-framed update protocol.
//!   * Fastboot OEM commands are vendor extensions; availability differs per
//!     EMUI build. Everything is best-effort and reports the device's answer.
//!   * Huawei stopped issuing unlock codes in 2018; Kirin 990/9000+ and
//!     HarmonyOS account locks are server-gated.
//!
//! Protocol facts are reimplemented from public documentation (see
//! operations/huawei_kirin/README.md); no Huawei binaries are included.

use crate::error::{BridgeError, Result};
use crate::flows::{fb_run, resolve_fastboot_target};
use serde::Serialize;
use std::time::Duration;

pub const HUAWEI_VID: u16 = 0x12D1;

/// BootROM / testpoint serial port (`HUAWEI USB COM 1.0`).
pub const PID_VCOM_TESTPOINT: u16 = 0x3609;

/// DLOAD / USB Update mode.
pub const PID_DLOAD: u16 = 0x107D;

/// What a Huawei USB PID means.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KirinMode {
    /// BootROM serial port after a testpoint short (VCOM).
    VcomTestpoint,
    /// DLOAD / USB Update firmware mode.
    Dload,
}

impl KirinMode {
    pub fn label(self) -> &'static str {
        match self {
            KirinMode::VcomTestpoint => "VCOM testpoint (USB COM 1.0)",
            KirinMode::Dload => "DLOAD / USB Update",
        }
    }

    pub fn detail(self) -> &'static str {
        match self {
            KirinMode::VcomTestpoint => {
                "BootROM serial. Factory loaders can be uploaded into RAM (Kirin 620-960 free path)."
            }
            KirinMode::Dload => "HDLC update protocol: AT^DLOADVER? / UPDATE.APP flashing.",
        }
    }
}

/// Map a Huawei product ID to a known Kirin USB mode.
pub fn mode_for_pid(pid: u16) -> Option<KirinMode> {
    match pid {
        PID_VCOM_TESTPOINT => Some(KirinMode::VcomTestpoint),
        PID_DLOAD => Some(KirinMode::Dload),
        _ => None,
    }
}

#[derive(Debug, Serialize)]
pub struct KirinPort {
    pub vid: u16,
    pub pid: u16,
    pub bus: u8,
    pub address: u8,
    pub mode: String,
    pub detail: String,
}

/// Enumerate Huawei USB devices, labelling the known Kirin modes.
pub fn kirin_ports() -> Result<Vec<KirinPort>> {
    let devices = crate::usb::collect_devices(None).unwrap_or_else(|e| {
        eprintln!("warning: USB enumeration failed: {e}");
        Vec::new()
    });
    Ok(devices
        .iter()
        .filter(|d| d.vid == HUAWEI_VID)
        .map(|d| match mode_for_pid(d.pid) {
            Some(m) => KirinPort {
                vid: d.vid,
                pid: d.pid,
                bus: d.bus,
                address: d.address,
                mode: m.label().to_string(),
                detail: m.detail().to_string(),
            },
            None => KirinPort {
                vid: d.vid,
                pid: d.pid,
                bus: d.bus,
                address: d.address,
                mode: "Huawei device (unclassified PID)".to_string(),
                detail: "Fastboot/ADB/MTP depending on the interface; check `detect-merged`.".to_string(),
            },
        })
        .collect())
}

/// `hu_detect` flow.
pub fn flow_hu_detect(out: &mut Vec<String>) -> Result<()> {
    out.push("HUAWEI / HONOR (HiSilicon Kirin) - USB MODE DETECT".to_string());
    let ports = kirin_ports()?;
    if ports.is_empty() {
        out.push("  No Huawei USB device found (VID 12d1).".to_string());
        out.push("  Known modes: 12d1:3609 = VCOM testpoint, 12d1:107d = DLOAD.".to_string());
        out.push("  Fastboot: connect in fastboot mode; ADB: enable USB debugging.".to_string());
        return Ok(());
    }
    for p in &ports {
        out.push(format!(
            "  {:04x}:{:04x} @ {bus}:{addr}  ->  {mode}",
            p.vid, p.pid, bus = p.bus, addr = p.address, mode = p.mode
        ));
        out.push(format!("      {}", p.detail));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// OEMINFO
// ---------------------------------------------------------------------------

pub const OEMINFO_MAGIC: &[u8; 8] = b"OEM_INFO";

/// Item stride inside a bank.
pub const OEMINFO_ENTRY_STRIDE: usize = 0x1000;

/// Payload offset inside an item block.
pub const OEMINFO_PAYLOAD_OFF: usize = 0x200;

/// Second (backup) bank base.
pub const OEMINFO_BANK2_BASE: usize = 0x20_0000_0;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct OeminfoEntry {
    pub id: u32,
    pub kind: u32,
    pub length: u32,
    pub age: u32,
    pub bank: u8,
}

fn be_u32(b: &[u8]) -> u32 {
    u32::from_be_bytes([b[0], b[1], b[2], b[3]])
}

/// Parse an `oeminfo.img`: two banks of 0x1000-strided items, each starting
/// with the `OEM_INFO` magic; a new record is written to the non-live bank
/// with an incremented age.
pub fn parse_oeminfo(data: &[u8]) -> Result<Vec<OeminfoEntry>> {
    if data.len() < OEMINFO_ENTRY_STRIDE {
        return Err(BridgeError::InvalidArgument(
            "oeminfo image too small (needs at least one 0x1000 item)".to_string(),
        ));
    }
    let mut entries = Vec::new();
    for (bank, base) in [(0u8, 0usize), (1u8, OEMINFO_BANK2_BASE)] {
        let mut offset = base;
        while offset + OEMINFO_PAYLOAD_OFF <= data.len()
            && data[offset..offset + 8] == *OEMINFO_MAGIC
        {
            let item = &data[offset..offset + OEMINFO_PAYLOAD_OFF];
            let id = be_u32(&item[0x0c..0x10]);
            let kind = be_u32(&item[0x10..0x14]);
            let length = be_u32(&item[0x14..0x18]);
            let age = be_u32(&item[0x18..0x1c]);
            if id == 0 || id == u32::MAX {
                break; // erased slot terminates the bank
            }
            entries.push(OeminfoEntry {
                id,
                kind,
                length,
                age,
                bank,
            });
            offset += OEMINFO_ENTRY_STRIDE;
        }
    }
    Ok(entries)
}

/// Newest record per item id (the live value).
pub fn oeminfo_latest(entries: &[OeminfoEntry]) -> Vec<OeminfoEntry> {
    let mut latest: Vec<OeminfoEntry> = Vec::new();
    for e in entries {
        match latest.iter_mut().find(|l| l.id == e.id) {
            Some(l) if e.age > l.age => *l = e.clone(),
            Some(_) => {}
            None => latest.push(e.clone()),
        }
    }
    latest.sort_by_key(|e| e.id);
    latest
}

/// `hu_oeminfo_parse` flow: read-only analysis of a backed-up oeminfo image.
pub fn flow_hu_oeminfo(file: &str, out: &mut Vec<String>) -> Result<()> {
    out.push(format!("HUAWEI OEMINFO PARSE - {file}"));
    if file.is_empty() {
        return Err(BridgeError::InvalidArgument(
            "oeminfo image required (--file /path/oeminfo.img)".to_string(),
        ));
    }
    let data = std::fs::read(file).map_err(|e| BridgeError::Io(format!("{file}: {e}")))?;
    let entries = parse_oeminfo(&data)?;
    out.push(format!(
        "  {} item record(s) across two banks, {} unique id(s).",
        entries.len(),
        oeminfo_latest(&entries).len()
    ));
    out.push("  READ-ONLY: nothing is written back. Repacking a larger payload".to_string());
    out.push("  than the original can brick the device - use ud3v0id/huawei-oeminfo-tool".to_string());
    out.push("  (MIT) if you need a repack.".to_string());
    for e in &entries {
        out.push(format!(
            "    id=0x{:02x} type={} len={} age={} bank={}",
            e.id, e.kind, e.length, e.age, e.bank
        ));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Fastboot OEM flows
// ---------------------------------------------------------------------------

/// `hu_fastboot_info` - read-only identity / lock / root state.
pub fn flow_hu_fastboot_info(target: &str, out: &mut Vec<String>) -> Result<()> {
    out.push("HUAWEI / KIRIN - FASTBOOT INFO (read-only)".to_string());
    let Some(t) = resolve_fastboot_target(target, Duration::from_secs(30), out) else {
        return Err(BridgeError::DeviceState(
            crate::error::DeviceStateError::NotInDownloadMode,
        ));
    };
    for cmd in [
        "getvar product",
        "getvar securestate",
        "oem get-bootinfo",
        "oem lock-state info",
        "oem check-rootinfo",
        "oem get-product-model",
        "oem get-build-number",
        "oem get_key_version",
    ] {
        fb_run(&t, cmd, Duration::from_secs(20), out);
    }
    out.push("  `oem` commands are vendor extensions: unknown ones fail cleanly".to_string());
    out.push("  per EMUI build - the answer above is the device's own.".to_string());
    Ok(())
}

/// `hu_bootloader_unlock` - token/code path, or the honest alternatives.
pub fn flow_hu_unlock(target: &str, code: &str, out: &mut Vec<String>) -> Result<()> {
    out.push("HUAWEI / KIRIN - BOOTLOADER UNLOCK".to_string());
    out.push("  Honest scope: Huawei stopped issuing unlock codes in 2018.".to_string());
    out.push("  * Kirin 620-960: free testpoint route (12d1:3609 + factory loader) via".to_string());
    out.push("    the open-source PotatoNV (GPL-3, not bundled - loader images are".to_string());
    out.push("    Huawei's property). This flow does not upload loaders.".to_string());
    out.push("  * Kirin 970: k970unlock (MIT) documents a handler-slot technique.".to_string());
    out.push("  * Kirin 990/9000+ and HarmonyOS: server-gated; no free path.".to_string());
    let Some(t) = resolve_fastboot_target(target, Duration::from_secs(30), out) else {
        out.push("  No fastboot device - nothing more to do here.".to_string());
        return Ok(());
    };
    if code.is_empty() {
        out.push("  No unlock code supplied (--code). Reading the identifier token:".to_string());
        fb_run(&t, "oem get_identifier_token", Duration::from_secs(20), out);
        out.push("  The token was consumed by Huawei's (closed) code channel.".to_string());
        out.push("  The testpoint route above does not need it.".to_string());
        return Ok(());
    }
    out.push("  WARNING: unlocking WIPES the device (factory reset).".to_string());
    let mut text = fb_run(&t, &format!("oem unlock {code}"), Duration::from_secs(120), out);
    if text.to_lowercase().contains("re-run") || text.to_lowercase().contains("again") {
        out.push("  Bootloader asks for confirmation - re-running ...".to_string());
        text = fb_run(&t, &format!("oem unlock {code}"), Duration::from_secs(120), out);
    }
    if text.contains("FAILED") || text.contains("ERROR") {
        out.push("  Unlock was refused. Check the code, `oem lock-state info` and".to_string());
        out.push("  the OEM-unlock toggle on the phone.".to_string());
        return Ok(());
    }
    fb_run(&t, "oem lock-state info", Duration::from_secs(20), out);
    Ok(())
}

/// `hu_frp_fastboot` - fastboot OEM FRP erase (availability varies).
pub fn flow_hu_frp(target: &str, out: &mut Vec<String>) -> Result<()> {
    out.push("HUAWEI / KIRIN - FRP ERASE (FASTBOOT OEM)".to_string());
    out.push("  Only works on builds that expose the OEM handlers (usually an".to_string());
    out.push("  unlocked/DIAG state). A refusal is normal - the ADB path is free.".to_string());
    let Some(t) = resolve_fastboot_target(target, Duration::from_secs(30), out) else {
        return Err(BridgeError::DeviceState(
            crate::error::DeviceStateError::NotInDownloadMode,
        ));
    };
    fb_run(&t, "oem lock-state info", Duration::from_secs(20), out);
    let text = fb_run(&t, "oem frp-erase", Duration::from_secs(60), out);
    if text.contains("FAILED") || text.contains("ERROR") || text.contains("unknown") {
        out.push("  `oem frp-erase` was refused - use the ADB FRP flow (huawei ADB".to_string());
        out.push("  page) or a service-centre account unlock.".to_string());
        return Ok(());
    }
    fb_run(&t, "oem frp-unlock", Duration::from_secs(60), out);
    out.push("  OEM FRP handlers answered. Reboot and complete setup.".to_string());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pid_table_maps_known_kirin_modes() {
        assert_eq!(mode_for_pid(0x3609), Some(KirinMode::VcomTestpoint));
        assert_eq!(mode_for_pid(0x107d), Some(KirinMode::Dload));
        assert_eq!(mode_for_pid(0x1050), None);
        assert!(KirinMode::VcomTestpoint.label().contains("COM 1.0"));
    }

    fn oeminfo_item(id: u32, len: u32, age: u32) -> [u8; OEMINFO_ENTRY_STRIDE] {
        let mut item = [0u8; OEMINFO_ENTRY_STRIDE];
        item[..8].copy_from_slice(OEMINFO_MAGIC);
        item[0x0c..0x10].copy_from_slice(&id.to_be_bytes());
        item[0x10..0x14].copy_from_slice(&1u32.to_be_bytes());
        item[0x14..0x18].copy_from_slice(&len.to_be_bytes());
        item[0x18..0x1c].copy_from_slice(&age.to_be_bytes());
        item
    }

    #[test]
    fn parses_two_banks_and_picks_latest() {
        let mut image = vec![0u8; OEMINFO_ENTRY_STRIDE * 3];
        image[..OEMINFO_ENTRY_STRIDE].copy_from_slice(&oeminfo_item(0x01, 0x20, 3));
        image[OEMINFO_ENTRY_STRIDE..2 * OEMINFO_ENTRY_STRIDE]
            .copy_from_slice(&oeminfo_item(0x5d, 0x20, 4));
        let bank2 = OEMINFO_BANK2_BASE;
        let mut full = vec![0u8; bank2 + OEMINFO_ENTRY_STRIDE * 2];
        full[..image.len()].copy_from_slice(&image);
        full[bank2..bank2 + OEMINFO_ENTRY_STRIDE].copy_from_slice(&oeminfo_item(0x01, 0x20, 1));
        full[bank2 + OEMINFO_ENTRY_STRIDE..bank2 + 2 * OEMINFO_ENTRY_STRIDE]
            .copy_from_slice(&oeminfo_item(0x5d, 0x20, 9));
        let entries = parse_oeminfo(&full).unwrap();
        assert_eq!(entries.len(), 4);
        let latest = oeminfo_latest(&entries);
        assert_eq!(latest.len(), 2);
        assert_eq!(latest[0].id, 0x01);
        assert_eq!(latest[0].age, 3);
        assert_eq!(latest[1].id, 0x5d);
        assert_eq!(latest[1].age, 9);
        assert_eq!(latest[1].bank, 1);
    }

    #[test]
    fn empty_or_tiny_image_is_rejected() {
        assert!(parse_oeminfo(&[]).is_err());
        assert!(parse_oeminfo(&[0u8; 0x100]).is_err());
        // A 0x1000 zero image has no magic -> zero entries, not an error.
        assert_eq!(parse_oeminfo(&vec![0u8; OEMINFO_ENTRY_STRIDE]).unwrap().len(), 0);
    }
}
