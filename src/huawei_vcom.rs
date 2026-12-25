//! Huawei VCOM (USB COM 1.0) bootloader upload — clean-room implementation.
//!
//! Wire facts (public documentation in `operations/huawei_kirin/README.md`):
//! the BootROM serial port (`12d1:3609`) accepts RAM-only loader stages.
//! Every packet is sealed with CRC-16/CCITT (poly 0x1021, init 0,
//! big-endian appended) and answered with a single `0xAA` byte:
//!
//!   header `0xFE` : FE 00 FF <comp> <size BE> <addr BE>
//!   data   `0xDA` : DA <seq> <~seq> <1024 bytes>
//!   reset  `0xED` : ED <seq> <~seq>
//!
//! Loader images are Huawei's property and are never bundled: the user
//! supplies a directory plus a `manifest.json` (our schema below) whose
//! SHA-1s are verified before anything is uploaded.

use crate::error::{BridgeError, Result};
use serde::Deserialize;
use sha1::{Digest, Sha1};
use std::path::Path;
use std::time::Duration;

pub const ACK: u8 = 0xAA;

/// CRC-16/CCITT: poly 0x1021, init 0x0000, non-reflected.
pub fn crc16_ccitt(data: &[u8]) -> u16 {
    let mut crc: u16 = 0;
    for &b in data {
        crc ^= (b as u16) << 8;
        for _ in 0..8 {
            crc = if crc & 0x8000 != 0 {
                (crc << 1) ^ 0x1021
            } else {
                crc << 1
            };
        }
    }
    crc
}

pub fn header_packet(comp: u8, size: u32, addr: u32) -> Vec<u8> {
    let mut pkt = vec![0xFE, 0x00, 0xFF, if comp == 0 { 1 } else { comp }];
    pkt.extend_from_slice(&size.to_be_bytes());
    pkt.extend_from_slice(&addr.to_be_bytes());
    pkt
}

pub fn data_packet(seq: u8, chunk: &[u8]) -> Vec<u8> {
    let mut pkt = Vec::with_capacity(3 + chunk.len());
    pkt.push(0xDA);
    pkt.push(seq);
    pkt.push(!seq);
    pkt.extend_from_slice(chunk);
    pkt
}

pub fn reset_packet(seq: u8) -> Vec<u8> {
    vec![0xED, seq, !seq]
}

/// Per-SoC stage load addresses (stage 1 = xloader/DDR init).
#[derive(Debug, Clone)]
pub struct SocConfig {
    pub chip_id: u32,
    pub name: &'static str,
    pub load_addrs: &'static [u32],
    /// USB re-enumerates after stage 1 (chip re-initializes its controller).
    pub requires_reconnect: bool,
}

pub const SOC_TABLE: &[SocConfig] = &[
    SocConfig { chip_id: 0x620, name: "Kirin 620", load_addrs: &[0xF980_0800, 0x0680_0000], requires_reconnect: true },
    SocConfig { chip_id: 0x650, name: "Kirin 650", load_addrs: &[0x0002_0000, 0x1000_0000], requires_reconnect: true },
    SocConfig { chip_id: 0x655, name: "Kirin 655", load_addrs: &[0x0002_0000, 0x1000_0000], requires_reconnect: true },
    SocConfig { chip_id: 0x658, name: "Kirin 658", load_addrs: &[0x0002_0000, 0x1000_0000], requires_reconnect: true },
    SocConfig { chip_id: 0x659, name: "Kirin 659", load_addrs: &[0x0002_0000, 0x1000_0000], requires_reconnect: true },
    SocConfig { chip_id: 0x710, name: "Kirin 710", load_addrs: &[0x0002_2000, 0x6000_D000, 0x0002_4118, 0x1C00_0000], requires_reconnect: false },
    SocConfig { chip_id: 0x711, name: "Kirin 710F", load_addrs: &[0x0002_2000, 0x6000_D000, 0x0002_4118, 0x1C00_0000], requires_reconnect: false },
    SocConfig { chip_id: 0x910, name: "Kirin 910", load_addrs: &[0xFFF1_0000, 0x0820_0000], requires_reconnect: true },
    SocConfig { chip_id: 0x920, name: "Kirin 920", load_addrs: &[0x0002_0000, 0x1000_0000], requires_reconnect: true },
    SocConfig { chip_id: 0x925, name: "Kirin 925", load_addrs: &[0xFFF1_0000, 0x0820_0000], requires_reconnect: true },
    SocConfig { chip_id: 0x930, name: "Kirin 930", load_addrs: &[0x0002_0000, 0x1000_0000], requires_reconnect: true },
    SocConfig { chip_id: 0x935, name: "Kirin 935", load_addrs: &[0x0002_0000, 0x1000_0000], requires_reconnect: true },
    SocConfig { chip_id: 0x950, name: "Kirin 950", load_addrs: &[0x0002_0000, 0x1000_0000], requires_reconnect: true },
    SocConfig { chip_id: 0x955, name: "Kirin 955", load_addrs: &[0x0002_0000, 0x1000_0000], requires_reconnect: true },
    SocConfig { chip_id: 0x960, name: "Kirin 960", load_addrs: &[0x0002_0000, 0x1AC0_0000], requires_reconnect: true },
    SocConfig { chip_id: 0x970, name: "Kirin 970", load_addrs: &[0x0002_2000, 0x1680_0000], requires_reconnect: true },
    SocConfig { chip_id: 0x980, name: "Kirin 980", load_addrs: &[0x0002_2000, 0x1A40_0000], requires_reconnect: false },
];

/// Resolve a user chip string ("970", "kirin970", "710F", "Kirin 710") to a row.
pub fn soc_for(chip: &str) -> Option<&'static SocConfig> {
    let needle = chip
        .trim()
        .to_ascii_lowercase()
        .replace("kirin", "")
        .replace(' ', "");
    if needle.is_empty() {
        return None;
    }
    SOC_TABLE.iter().find(|s| {
        let id = format!("{:x}", s.chip_id);
        let name = s.name.to_ascii_lowercase().replace(' ', "");
        name == needle || name.contains(&needle) || id == needle
    })
}

// ---------------------------------------------------------------------------
// Loader manifest (our schema - the user supplies images + this file)
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
pub struct LoaderStage {
    pub file: String,
    #[serde(default)]
    pub addr: Option<u32>,
    #[serde(default)]
    pub sha1: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct LoaderManifest {
    #[serde(default)]
    pub chip: Option<String>,
    pub stages: Vec<LoaderStage>,
}

#[derive(Debug)]
pub struct ResolvedStage {
    pub path: std::path::PathBuf,
    pub addr: u32,
    pub data: Vec<u8>,
}

/// Load + verify the loader directory BEFORE touching any device:
/// every stage file must exist, be non-empty, and match its SHA-1 when one
/// is recorded. Addresses come from the manifest or the SoC table.
pub fn load_manifest(dir: &Path, soc: Option<&SocConfig>) -> Result<Vec<ResolvedStage>> {
    let manifest_path = dir.join("manifest.json");
    let text = std::fs::read_to_string(&manifest_path).map_err(|e| {
        BridgeError::InvalidArgument(format!(
            "{}: {e} (a manifest.json listing stages is required; loaders are never bundled)",
            manifest_path.display()
        ))
    })?;
    let manifest: LoaderManifest = serde_json::from_str(&text)
        .map_err(|e| BridgeError::InvalidArgument(format!("manifest.json: {e}")))?;
    if manifest.stages.is_empty() {
        return Err(BridgeError::InvalidArgument(
            "manifest.json: no stages".to_string(),
        ));
    }
    let mut resolved = Vec::new();
    for (idx, stage) in manifest.stages.iter().enumerate() {
        // Stage files must be plain file names inside the loader dir.
        if stage.file.contains('/') || stage.file.contains('\\') || stage.file.contains("..") {
            return Err(BridgeError::InvalidArgument(format!(
                "stage file must be a plain file name: {:?}",
                stage.file
            )));
        }
        let path = dir.join(&stage.file);
        let data = std::fs::read(&path)
            .map_err(|e| BridgeError::Io(format!("{}: {e}", path.display())))?;
        if data.is_empty() {
            return Err(BridgeError::InvalidArgument(format!(
                "{} is empty",
                path.display()
            )));
        }
        if let Some(want) = &stage.sha1 {
            let got = hex_lower(&Sha1::digest(&data));
            if !got.eq_ignore_ascii_case(want.trim()) {
                return Err(BridgeError::InvalidArgument(format!(
                    "SHA-1 mismatch for {}: folder has {got}, manifest wants {want}",
                    stage.file
                )));
            }
        }
        let addr = stage.addr.or_else(|| {
            soc.and_then(|s| s.load_addrs.get(idx).copied())
        }).unwrap_or(0x0002_0000);
        resolved.push(ResolvedStage { path, addr, data });
    }
    Ok(resolved)
}

fn hex_lower(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn manifest_chip(dir: &Path) -> Option<String> {
    let text = std::fs::read_to_string(dir.join("manifest.json")).ok()?;
    let manifest: LoaderManifest = serde_json::from_str(&text).ok()?;
    manifest.chip
}

// ---------------------------------------------------------------------------
// Session
// ---------------------------------------------------------------------------

pub trait VcomTransport {
    fn write_all(&mut self, bytes: &[u8]) -> Result<()>;
    /// One byte with timeout; Ok(None) on timeout.
    fn read_one(&mut self, timeout: Duration) -> Result<Option<u8>>;
}

pub struct VcomSession<T: VcomTransport> {
    transport: T,
}

impl<T: VcomTransport> VcomSession<T> {
    pub fn new(transport: T) -> Self {
        Self { transport }
    }

    pub fn transport_mut(&mut self) -> &mut T {
        &mut self.transport
    }

    fn send_packet(&mut self, body: &[u8], timeout: Duration) -> Result<()> {
        let mut frame = body.to_vec();
        frame.extend_from_slice(&crc16_ccitt(body).to_be_bytes());
        self.transport.write_all(&frame)?;
        match self.transport.read_one(timeout)? {
            Some(ACK) => Ok(()),
            Some(other) => Err(BridgeError::Protocol(
                crate::error::ProtocolError::UnexpectedResponse(format!(
                    "VCOM: expected ACK 0xAA, got 0x{other:02X}"
                )),
            )),
            None => Err(BridgeError::Usb(crate::error::UsbError::Timeout)),
        }
    }

    /// Drain pending bytes, then probe with AT^DLOADVER? — the BootROM
    /// answers 0x55 when it is listening.
    pub fn query_boot_mode(&mut self) -> bool {
        for _ in 0..10 {
            match self.transport.read_one(Duration::from_millis(50)) {
                Ok(Some(_)) => continue,
                _ => break,
            }
        }
        if self.transport.write_all(b"AT^DLOADVER?\r").is_err() {
            return false;
        }
        matches!(self.transport.read_one(Duration::from_secs(2)), Ok(Some(0x55)))
    }

    /// Upload one stage image to `addr`; returns Ok(false) if the reset
    /// command was rejected (intermediate stages may legitimately do that).
    pub fn upload_stage(
        &mut self,
        data: &[u8],
        addr: u32,
        out: &mut Vec<String>,
        label: &str,
    ) -> Result<bool> {
        let header = header_packet(0x01, data.len() as u32, addr);
        self.send_packet(&header, Duration::from_secs(2))?;
        let mut seq: u8 = 1;
        for chunk in data.chunks(1024) {
            self.send_packet(&data_packet(seq, chunk), Duration::from_secs(2))?;
            seq = seq.wrapping_add(1);
        }
        let reset_ok = self.send_packet(&reset_packet(seq), Duration::from_secs(2)).is_ok();
        out.push(format!(
            "    {label}: {} bytes -> 0x{addr:08X} {}",
            data.len(),
            if reset_ok { "OK" } else { "(reset not ACKed - continuing)" }
        ));
        Ok(reset_ok)
    }
}

struct UsbTransport {
    dev: crate::usb::UsbDevice,
    out_ep: u8,
    in_ep: u8,
}

impl VcomTransport for UsbTransport {
    fn write_all(&mut self, bytes: &[u8]) -> Result<()> {
        let mut off = 0;
        while off < bytes.len() {
            let n = self.dev.write_bulk(self.out_ep, &bytes[off..], Duration::from_secs(10))?;
            if n == 0 {
                return Err(BridgeError::Usb(crate::error::UsbError::TransferFailed(
                    "VCOM bulk write made no progress".into(),
                )));
            }
            off += n;
        }
        Ok(())
    }

    fn read_one(&mut self, timeout: Duration) -> Result<Option<u8>> {
        let mut buf = [0u8; 64];
        match self.dev.read_bulk(self.in_ep, &mut buf, timeout) {
            Ok(n) if n > 0 => Ok(Some(buf[0])),
            _ => Ok(None),
        }
    }
}

fn open_vcom_transport() -> Result<UsbTransport> {
    let devices = crate::usb::collect_devices(None)?;
    let dev = devices
        .iter()
        .find(|d| d.vid == crate::huawei::HUAWEI_VID && d.pid == crate::huawei::PID_VCOM_TESTPOINT)
        .ok_or(BridgeError::Usb(crate::error::UsbError::DeviceNotFound))?;
    // Bulk endpoints of the first interface that has both directions.
    let iface = dev
        .interfaces
        .iter()
        .find(|i| {
            i.endpoints.iter().any(|e| e.transfer_type == "bulk" && e.direction == "out")
                && i.endpoints.iter().any(|e| e.transfer_type == "bulk" && e.direction == "in")
        })
        .ok_or_else(|| {
            BridgeError::Protocol(crate::error::ProtocolError::CommandFailed {
                cmd: 0,
                sub: 0,
                reason: "no bulk in/out interface on the VCOM device".into(),
            })
        })?;
    let out_ep = iface
        .endpoints
        .iter()
        .find(|e| e.transfer_type == "bulk" && e.direction == "out")
        .map(|e| e.address)
        .unwrap_or(0x01);
    let in_ep = iface
        .endpoints
        .iter()
        .find(|e| e.transfer_type == "bulk" && e.direction == "in")
        .map(|e| e.address)
        .unwrap_or(0x81);
    let bus_addr = format!("{}:{}", dev.bus, dev.address);
    let mut handle = crate::usb::UsbDevice::open_target(dev.vid, dev.pid, &bus_addr)?;
    let _ = handle.set_auto_detach_kernel_driver(true);
    handle.claim_interface(iface.number)?;
    Ok(UsbTransport {
        dev: handle,
        out_ep,
        in_ep,
    })
}

/// `hu_vcom_upload` flow: verify manifest, upload stages into RAM (EXPERIMENTAL).
pub fn flow_hu_vcom_upload(chip_arg: &str, dir: &str, out: &mut Vec<String>) -> Result<()> {
    out.push("HUAWEI VCOM UPLOAD (USB COM 1.0, EXPERIMENTAL)".to_string());
    out.push("  Loader images are uploaded to RAM only - nothing is flashed.".to_string());
    out.push("  A half-finished upload wedges the chip: power off and re-short.".to_string());
    if dir.is_empty() {
        return Err(BridgeError::InvalidArgument(
            "loader directory required (--firmware-dir <dir with manifest.json>)".to_string(),
        ));
    }
    let dir = Path::new(dir);
    let chip = if !chip_arg.is_empty() {
        chip_arg.to_string()
    } else {
        manifest_chip(dir).unwrap_or_default()
    };
    let soc = soc_for(&chip);
    if chip.is_empty() {
        out.push("  No chip named (manifest has no \"chip\") - default load addresses apply.".to_string());
    } else if soc.is_none() {
        return Err(BridgeError::InvalidArgument(format!(
            "unknown Kirin chip {chip:?} (try 620/650/655/658/659/710/710F/920/925/930/935/950/955/960/970/980)"
        )));
    }
    if let Some(s) = soc {
        out.push(format!("  Chip: {} (0x{:x})", s.name, s.chip_id));
    }
    let stages = load_manifest(dir, soc)?;
    out.push(format!("  {} stage(s) verified against the manifest.", stages.len()));

    let mut session = VcomSession::new(open_vcom_transport().map_err(|_| {
        BridgeError::DeviceState(crate::error::DeviceStateError::NotInDownloadMode)
    })?);
    if session.query_boot_mode() {
        out.push("  BootROM answered the DLOADVER probe (0x55).".to_string());
    } else {
        out.push("  No 0x55 answer to the probe - continuing (some builds stay silent).".to_string());
    }
    for (idx, stage) in stages.iter().enumerate() {
        let label = stage
            .path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| format!("stage {}", idx + 1));
        session.upload_stage(&stage.data, stage.addr, out, &label)?;
        if idx == 0 {
            if let Some(cfg) = soc {
                if cfg.requires_reconnect {
                    out.push("  Stage 1 done: waiting for USB re-enumeration ...".to_string());
                    std::thread::sleep(Duration::from_millis(1500));
                    let mut reopened = None;
                    for _ in 0..30 {
                        if let Ok(t) = open_vcom_transport() {
                            reopened = Some(t);
                            break;
                        }
                        std::thread::sleep(Duration::from_millis(500));
                    }
                    match reopened {
                        Some(t) => {
                            *session.transport_mut() = t;
                            let _ = session.query_boot_mode();
                        }
                        None => {
                            return Err(BridgeError::Io(
                                "device did not re-enumerate after stage 1".to_string(),
                            ))
                        }
                    }
                }
            }
        }
    }
    out.push("  All stages uploaded. The device should boot into fastboot.".to_string());
    out.push("  Verify with `fastboot devices`.".to_string());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;

    #[test]
    fn crc_matches_xmodem_check_value() {
        // CRC-16/XMODEM("123456789") == 0x31C3.
        assert_eq!(crc16_ccitt(b"123456789"), 0x31C3);
        assert_eq!(crc16_ccitt(b""), 0x0000);
    }

    #[test]
    fn packet_layouts() {
        let h = header_packet(0, 0x11223344, 0xAABBCCDD);
        assert_eq!(&h[..4], &[0xFE, 0x00, 0xFF, 0x01]); // comp 0 defaults to 1
        assert_eq!(&h[4..8], &0x11223344u32.to_be_bytes());
        assert_eq!(&h[8..12], &0xAABBCCDDu32.to_be_bytes());
        assert_eq!(data_packet(7, &[1, 2])[..5], [0xDA, 7, 0xF8, 1, 2]);
        assert_eq!(reset_packet(9), vec![0xED, 9, !9]);
    }

    #[test]
    fn soc_lookup() {
        assert_eq!(soc_for("970").unwrap().chip_id, 0x970);
        assert_eq!(soc_for("Kirin 710F").unwrap().chip_id, 0x711);
        assert_eq!(soc_for("kirin960").unwrap().name, "Kirin 960");
        assert!(soc_for("9999").is_none());
        assert!(soc_for("").is_none());
    }

    struct MockTransport {
        acks: VecDeque<u8>,
        written: Vec<u8>,
    }

    impl VcomTransport for MockTransport {
        fn write_all(&mut self, bytes: &[u8]) -> Result<()> {
            self.written.extend_from_slice(bytes);
            Ok(())
        }
        fn read_one(&mut self, _t: Duration) -> Result<Option<u8>> {
            Ok(self.acks.pop_front())
        }
    }

    #[test]
    fn upload_stage_sends_header_chunks_reset() {
        // header + 2 chunks (1024 max) + reset = 4 ACKs for 1500 bytes.
        let mut session = VcomSession::new(MockTransport {
            acks: VecDeque::from(vec![ACK, ACK, ACK, ACK]),
            written: Vec::new(),
        });
        let mut out = Vec::new();
        let data = vec![0x5Au8; 1500];
        assert!(session.upload_stage(&data, 0x20000, &mut out, "xloader.img").unwrap());
        let w = &session.transport_mut().written;
        assert_eq!(w[0], 0xFE);
        assert!(w.windows(3).any(|x| x == [0xDA, 1, !1u8]));
        assert!(w.windows(3).any(|x| x == [0xED, 3, !3u8]));
        // Every framed packet ends with its big-endian CRC.
        let crc = crc16_ccitt(&w[..12]);
        assert_eq!(&w[12..14], &crc.to_be_bytes());
    }

    #[test]
    fn rejected_ack_aborts_stage() {
        let mut session = VcomSession::new(MockTransport {
            acks: VecDeque::from(vec![0x00]),
            written: Vec::new(),
        });
        let mut out = Vec::new();
        assert!(session.upload_stage(&[1, 2, 3], 0x20000, &mut out, "x").is_err());
    }

    #[test]
    fn manifest_verifies_sha1_and_rejects_traversal() {
        let tmp = std::env::temp_dir().join(format!("hu-vcom-test-{}", std::process::id()));
        std::fs::create_dir_all(&tmp).unwrap();
        std::fs::write(tmp.join("1_xloader.img"), b"loader-bytes").unwrap();
        let good = hex_lower(&Sha1::digest(b"loader-bytes"));
        std::fs::write(
            tmp.join("manifest.json"),
            format!(
                "{{\"chip\":\"970\",\"stages\":[{{\"file\":\"1_xloader.img\",\"sha1\":\"{good}\"}}]}}"
            ),
        )
        .unwrap();
        let soc = soc_for("970");
        let stages = load_manifest(&tmp, soc).unwrap();
        assert_eq!(stages.len(), 1);
        assert_eq!(stages[0].addr, 0x0002_2000); // table fallback, stage 0

        std::fs::write(
            tmp.join("manifest.json"),
            "{\"stages\":[{\"file\":\"../evil.img\"}]}",
        )
        .unwrap();
        assert!(load_manifest(&tmp, soc).is_err());

        std::fs::write(
            tmp.join("manifest.json"),
            "{\"stages\":[{\"file\":\"1_xloader.img\",\"sha1\":\"0000000000000000000000000000000000000000\"}]}",
        )
        .unwrap();
        assert!(load_manifest(&tmp, soc).is_err());
        std::fs::remove_dir_all(&tmp).ok();
    }
}
