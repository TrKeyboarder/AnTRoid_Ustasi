//! Huawei DLOAD (USB Update) session engine — clean-room implementation.
//!
//! Wire facts (public documentation in `operations/huawei_kirin/README.md`):
//! HDLC-framed packets over USB `12d1:107d` bulk endpoints. Modern framing
//! delimits with `0x7E` at both ends, legacy with a trailing `0x7E` only.
//! Data is escaped (`0x7E`/`0x7D` -> `0x7D 0x5E`/`0x7D 0x5D`) and sealed with
//! CRC-16: poly 0x8408 reflected, init 0xFFFF, xorout 0xFFFF, low byte first.
//!
//! Commands: hello `0x26`, params/unlock `0x0B` (+ HWID), open `0x41`,
//! data `0x0F`, close `0x43`, reboot `0x0A`, force-reboot `0x32`.
//! Data packets carry zlib chunks (2 MiB blocks): `0x0F || seq_addr BE ||
//! chunk_len BE || zlib(chunk)`, where seq_addr = header file sequence +
//! running byte offset. Acks: `0x02` any, or `0x06`/`0x08`/`0x0D` with zero
//! status bytes, or any `0x26` rescue reply.

use crate::error::{BridgeError, ProtocolError, Result};
use crate::huawei_update::{parse_update_app, UpdateEntry};
use std::io::Write as _;
use std::time::{Duration, Instant};

pub const CMD_ACK: u8 = 0x02;
pub const CMD_REBOOT: u8 = 0x0A;
pub const CMD_PARAMS_REQ: u8 = 0x0B;
pub const CMD_WRITE_DATA: u8 = 0x0F;
pub const CMD_HELLO: u8 = 0x26;
pub const CMD_FORCE_REBOOT: u8 = 0x32;
pub const CMD_WRITE_HDR: u8 = 0x41;
pub const CMD_FINISH_HDR: u8 = 0x43;

pub const DATA_BLOCK: usize = 0x20_0000; // 2 MiB
/// Fixed device-init handshake issued right after sync (protocol constant).
const RESCUE_HANDSHAKE: [u8; 19] = [
    0x26, 0x00, 0x00, 0x25, 0xA7, 0x00, 0x06, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x01, 0x00,
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(dead_code)] // Legacy framing is exercised by tests; no flow selects it yet.
pub enum HdlcMode {
    Modern,
    Legacy,
}

/// CRC-16 (reflected poly 0x8408, init 0xFFFF, final XOR 0xFFFF).
pub fn crc16_huawei(data: &[u8]) -> u16 {
    let mut crc: u16 = 0xFFFF;
    for &b in data {
        crc ^= b as u16;
        for _ in 0..8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ 0x8408
            } else {
                crc >> 1
            };
        }
    }
    !crc
}

fn escape_into(out: &mut Vec<u8>, data: &[u8]) {
    for &b in data {
        match b {
            0x7E => out.extend_from_slice(&[0x7D, 0x5E]),
            0x7D => out.extend_from_slice(&[0x7D, 0x5D]),
            _ => out.push(b),
        }
    }
}

fn unescape(data: &[u8]) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(data.len());
    let mut i = 0;
    while i < data.len() {
        if data[i] == 0x7D {
            if i + 1 >= data.len() {
                return Err(BridgeError::Protocol(ProtocolError::UnexpectedResponse(
                    "dangling HDLC escape".into(),
                )));
            }
            out.push(data[i + 1] ^ 0x20);
            i += 2;
        } else {
            out.push(data[i]);
            i += 1;
        }
    }
    Ok(out)
}

/// Frame a payload: payload + CRC (low byte first), escaped, delimited.
pub fn pack_frame(payload: &[u8], mode: HdlcMode) -> Vec<u8> {
    let crc = crc16_huawei(payload);
    let mut body = Vec::with_capacity(payload.len() + 2);
    body.extend_from_slice(payload);
    body.extend_from_slice(&crc.to_le_bytes());
    let mut frame = Vec::with_capacity(body.len() + 4);
    if mode == HdlcMode::Modern {
        frame.push(0x7E);
    }
    escape_into(&mut frame, &body);
    frame.push(0x7E);
    frame
}

/// Unframe (strip flags if present, unescape, verify CRC). Returns payload.
pub fn unpack_frame(frame: &[u8], mode: HdlcMode) -> Result<Vec<u8>> {
    let mut inner: &[u8] = frame;
    if mode == HdlcMode::Modern && inner.first() == Some(&0x7E) {
        inner = &inner[1..];
    }
    if inner.last() != Some(&0x7E) {
        return Err(BridgeError::Protocol(ProtocolError::UnexpectedResponse(
            "HDLC frame without trailing flag".into(),
        )));
    }
    let body = unescape(&inner[..inner.len() - 1])?;
    if body.len() < 2 {
        return Err(BridgeError::Protocol(ProtocolError::UnexpectedResponse(
            "HDLC frame too short for CRC".into(),
        )));
    }
    let (payload, crc_bytes) = body.split_at(body.len() - 2);
    let got = u16::from_le_bytes([crc_bytes[0], crc_bytes[1]]);
    if got != crc16_huawei(payload) {
        return Err(BridgeError::Protocol(ProtocolError::ChecksumMismatch));
    }
    Ok(payload.to_vec())
}

pub fn is_ack(resp: &[u8]) -> bool {
    match resp.first() {
        Some(&CMD_ACK) => true,
        Some(&0x26) => true,
        Some(&(0x06 | 0x08 | 0x0D)) => resp.len() < 3 || (resp[1] == 0 && resp[2] == 0),
        _ => false,
    }
}

/// Byte transport for a DLOAD session (USB bulk in production, mock in tests).
pub trait DloadTransport {
    fn write_all(&mut self, bytes: &[u8]) -> Result<()>;
    /// Returns 0 on timeout (no data), never blocks past `timeout`.
    fn read_some(&mut self, buf: &mut [u8], timeout: Duration) -> Result<usize>;
}

pub struct DloadSession<T: DloadTransport> {
    transport: T,
    mode: HdlcMode,
    rx: Vec<u8>,
}

impl<T: DloadTransport> DloadSession<T> {
    pub fn new(transport: T) -> Self {
        Self {
            transport,
            mode: HdlcMode::Modern,
            rx: Vec::new(),
        }
    }

    pub fn set_mode(&mut self, mode: HdlcMode) {
        self.mode = mode;
    }

    #[allow(dead_code)] // test access to queued/recorded transport bytes
    pub fn transport_mut(&mut self) -> &mut T {
        &mut self.transport
    }

    fn send_payload(&mut self, payload: &[u8]) -> Result<()> {
        let frame = pack_frame(payload, self.mode);
        self.transport.write_all(&frame)
    }

    /// Receive one complete frame before the deadline.
    pub fn recv_payload(&mut self, timeout: Duration) -> Result<Vec<u8>> {
        let deadline = Instant::now() + timeout;
        let mut chunk = [0u8; 256];
        loop {
            if let Some(payload) = self.try_extract() {
                return payload;
            }
            if Instant::now() >= deadline {
                return Err(BridgeError::Usb(crate::error::UsbError::Timeout));
            }
            let remain = deadline - Instant::now();
            let n = self.transport.read_some(&mut chunk, remain.min(Duration::from_millis(200)))?;
            if n > 0 {
                self.rx.extend_from_slice(&chunk[..n]);
            }
        }
    }

    fn try_extract(&mut self) -> Option<Result<Vec<u8>>> {
        // Modern: leading flag optional in buffer; frame ends at a 0x7E that
        // is not at position 0. Legacy: same trailing rule without a leader.
        let end = self.rx.iter().skip(1).position(|&b| b == 0x7E).map(|p| p + 1)?;
        let frame: Vec<u8> = self.rx.drain(..=end).collect();
        Some(unpack_frame(&frame, self.mode))
    }

    /// Send a command and wait for an acknowledgement-shaped reply.
    pub fn expect_ack(&mut self, payload: &[u8], timeout: Duration) -> bool {
        if self.send_payload(payload).is_err() {
            return false;
        }
        match self.recv_payload(timeout) {
            Ok(resp) => is_ack(&resp),
            Err(_) => false,
        }
    }

    pub fn sync(&mut self) -> bool {
        for attempt in 0..5 {
            if attempt > 0 {
                std::thread::sleep(Duration::from_millis(100));
            }
            if self.expect_ack(&[CMD_HELLO, 0x00, 0x00], Duration::from_millis(500)) {
                return true;
            }
        }
        false
    }

    pub fn init_rescue(&mut self) -> bool {
        self.expect_ack(&RESCUE_HANDSHAKE, Duration::from_secs(3))
    }

    /// CMD 0x0B + HWID (ASCII, 0xFF-padded to at least 9 bytes total).
    pub fn unlock_params(&mut self, hwid: &str) -> Result<()> {
        let mut pkt = vec![CMD_PARAMS_REQ];
        pkt.extend_from_slice(hwid.as_bytes());
        while pkt.len() < 9 {
            pkt.push(0xFF);
        }
        if self.expect_ack(&pkt, Duration::from_secs(3)) {
            Ok(())
        } else {
            Err(BridgeError::Protocol(ProtocolError::CommandFailed {
                cmd: CMD_PARAMS_REQ,
                sub: 0,
                reason: format!("device refused HWID params ({hwid})"),
            }))
        }
    }

    pub fn reboot(&mut self) {
        let _ = self.expect_ack(&[CMD_REBOOT], Duration::from_secs(1));
        std::thread::sleep(Duration::from_millis(100));
        let _ = self.send_payload(&[CMD_FORCE_REBOOT]);
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// The 95-byte open/close header: first 94 raw-header bytes, bytes 92..94
/// zeroed, plus a trailing zero.
pub fn open_header95(raw_header: &[u8]) -> Vec<u8> {
    let mut hdr: Vec<u8> = raw_header.iter().take(94).copied().collect();
    hdr.resize(94, 0);
    hdr[92] = 0;
    hdr[93] = 0;
    hdr.push(0);
    hdr
}

fn seq_of(hdr95: &[u8]) -> u32 {
    if hdr95.len() >= 24 {
        u32::from_be_bytes([hdr95[20], hdr95[21], hdr95[22], hdr95[23]])
    } else {
        0
    }
}

/// Flash one parsed package (already-read file bytes) through `session`;
/// progress is reported as human-readable lines in `out`.
pub fn flash_package<T: DloadTransport>(
    session: &mut DloadSession<T>,
    data: &[u8],
    entries: &[UpdateEntry],
    label: &str,
    skip_verlist: bool,
    skip_gpt: bool,
    out: &mut Vec<String>,
) -> Result<()> {
    out.push(format!("  Flashing {label}"));
    for e in entries {
        let name = e.name.as_str();
        if skip_verlist && name == "AMSS_VERLIST" {
            out.push(format!("    skipping {name} (--skip-verlist)"));
            continue;
        }
        if skip_gpt && name == "PTABLE" {
            out.push(format!("    skipping {name} (--skip-gpt)"));
            continue;
        }
        let raw_start = e.header_offset as usize;
        let raw_end = raw_start + e.header_len as usize;
        let hdr95 = open_header95(&data[raw_start..raw_end.min(data.len())]);

        let mut open_pkt = vec![CMD_WRITE_HDR];
        open_pkt.extend_from_slice(&hdr95);
        if !session.expect_ack(&open_pkt, Duration::from_secs(20)) {
            return Err(BridgeError::Protocol(ProtocolError::CommandFailed {
                cmd: CMD_WRITE_HDR,
                sub: 0,
                reason: format!("open failed for {name}"),
            }));
        }
        let fileseq = seq_of(&hdr95);
        let start = e.offset as usize;
        let mut addr: u32 = 0;
        let mut sent: u64 = 0;
        while sent < e.length {
            let take = ((e.length - sent) as usize).min(DATA_BLOCK);
            let chunk = &data[start + sent as usize..start + sent as usize + take];
            let mut encoder = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
            encoder
                .write_all(chunk)
                .map_err(|err| BridgeError::Io(format!("zlib: {err}")))?;
            let comp = encoder
                .finish()
                .map_err(|err| BridgeError::Io(format!("zlib: {err}")))?;
            let mut pkt = Vec::with_capacity(9 + comp.len());
            pkt.push(CMD_WRITE_DATA);
            pkt.extend_from_slice(&(fileseq.wrapping_add(addr)).to_be_bytes());
            pkt.extend_from_slice(&(take as u32).to_be_bytes());
            pkt.extend_from_slice(&comp);
            let mut ok = false;
            for attempt in 0..3 {
                if attempt > 0 {
                    std::thread::sleep(Duration::from_millis(150));
                }
                if session.expect_ack(&pkt, Duration::from_secs(30)) {
                    ok = true;
                    break;
                }
            }
            if !ok {
                return Err(BridgeError::Protocol(ProtocolError::CommandFailed {
                    cmd: CMD_WRITE_DATA,
                    sub: 0,
                    reason: format!("write failed for {name} at +{addr}"),
                }));
            }
            sent += take as u64;
            addr = addr.wrapping_add(DATA_BLOCK as u32);
            std::thread::sleep(Duration::from_millis(35));
        }
        let close_timeout = if matches!(name, "USERDATA" | "SYSTEM" | "CUST" | "VENDOR" | "PRODUCT") {
            Duration::from_secs(180)
        } else {
            Duration::from_secs(60)
        };
        let mut close_pkt = vec![CMD_FINISH_HDR];
        close_pkt.extend_from_slice(&hdr95);
        if !session.expect_ack(&close_pkt, close_timeout) {
            return Err(BridgeError::Protocol(ProtocolError::CommandFailed {
                cmd: CMD_FINISH_HDR,
                sub: 0,
                reason: format!("close/verify failed for {name}"),
            }));
        }
        std::thread::sleep(Duration::from_millis(100));
        out.push(format!("    {name}: {} bytes OK", e.length));
    }
    Ok(())
}

struct UsbTransport {
    dev: crate::usb::UsbDevice,
    out_ep: u8,
    in_ep: u8,
}

impl DloadTransport for UsbTransport {
    fn write_all(&mut self, bytes: &[u8]) -> Result<()> {
        let mut off = 0;
        while off < bytes.len() {
            let n = self.dev.write_bulk(self.out_ep, &bytes[off..], Duration::from_secs(10))?;
            if n == 0 {
                return Err(BridgeError::Usb(crate::error::UsbError::TransferFailed(
                    "bulk write made no progress".into(),
                )));
            }
            off += n;
        }
        Ok(())
    }

    fn read_some(&mut self, buf: &mut [u8], timeout: Duration) -> Result<usize> {
        Ok(self.dev.read_bulk(self.in_ep, buf, timeout).unwrap_or(0))
    }
}

fn open_usb_transport(pid: u16) -> Result<(UsbTransport, (u8, u8))> {
    let devices = crate::usb::collect_devices(None)?;
    let dev = devices
        .iter()
        .find(|d| d.vid == crate::huawei::HUAWEI_VID && d.pid == pid)
        .ok_or(BridgeError::Usb(crate::error::UsbError::DeviceNotFound))?;
    let iface = dev
        .interfaces
        .iter()
        .find(|i| {
            i.endpoints.iter().any(|e| e.transfer_type == "bulk" && e.direction == "out")
                && i.endpoints.iter().any(|e| e.transfer_type == "bulk" && e.direction == "in")
        })
        .ok_or_else(|| {
            BridgeError::Protocol(ProtocolError::CommandFailed {
                cmd: 0,
                sub: 0,
                reason: "no bulk in/out interface".into(),
            })
        })?;
    let out_ep = iface
        .endpoints
        .iter()
        .find(|e| e.transfer_type == "bulk" && e.direction == "out")
        .map(|e| e.address)
        .unwrap_or(0x02);
    let in_ep = iface
        .endpoints
        .iter()
        .find(|e| e.transfer_type == "bulk" && e.direction == "in")
        .map(|e| e.address)
        .unwrap_or(0x83);
    let bus_addr = format!("{}:{}", dev.bus, dev.address);
    let mut handle = crate::usb::UsbDevice::open_target(dev.vid, dev.pid, &bus_addr)?;
    let _ = handle.set_auto_detach_kernel_driver(true);
    handle.claim_interface(iface.number)?;
    Ok((
        UsbTransport {
            dev: handle,
            out_ep,
            in_ep,
        },
        (dev.bus, dev.address),
    ))
}

fn hwid_of(data: &[u8]) -> String {
    let start = crate::huawei_update::HEADER_SKIP + 12;
    if data.len() < start + 8 {
        return String::new();
    }
    let raw = &data[start..start + 8];
    let end = raw
        .iter()
        .position(|&b| b == 0 || b == 0xFF)
        .unwrap_or(raw.len());
    String::from_utf8_lossy(&raw[..end]).trim().to_string()
}

/// `hu_dload_flash` flow: rescue init, per-package unlock + partitions, reboot.
pub fn flow_hu_dload_flash(
    base: &str,
    cust: &str,
    preload: &str,
    skip_verlist: bool,
    skip_gpt: bool,
    mode: HdlcMode,
    out: &mut Vec<String>,
) -> Result<()> {
    out.push("HUAWEI DLOAD FLASH (USB Update, EXPERIMENTAL)".to_string());
    out.push("  Writes firmware to eMMC. A wrong package can brick the device.".to_string());
    out.push("  The device must be in USB Update mode (12d1:107d).".to_string());
    if base.is_empty() && cust.is_empty() && preload.is_empty() {
        return Err(BridgeError::InvalidArgument(
            "no UPDATE.APP supplied (--file/--base <UPDATE.APP>)".to_string(),
        ));
    }
    let (transport, (bus, addr)) = open_usb_transport(crate::huawei::PID_DLOAD).map_err(|_| {
        BridgeError::DeviceState(crate::error::DeviceStateError::NotInDownloadMode)
    })?;
    out.push(format!("  DLOAD device at {bus}:{addr}"));
    let mut session = DloadSession::new(transport);
    session.set_mode(mode);
    if !session.sync() {
        return Err(BridgeError::Io(
            "device did not answer the DLOAD hello (0x26) - wrong mode/cable?".to_string(),
        ));
    }
    if !session.init_rescue() {
        out.push("  Rescue handshake was not acknowledged - proceeding anyway.".to_string());
    }
    let packages: [(&str, &str); 3] = [(base, "Base"), (cust, "Cust"), (preload, "Preload")];
    for (path, label) in packages {
        if path.is_empty() {
            continue;
        }
        let data =
            std::fs::read(path).map_err(|e| BridgeError::Io(format!("{path}: {e}")))?;
        let entries = parse_update_app(&data)?;
        session.unlock_params(&hwid_of(&data))?;
        flash_package(
            &mut session,
            &data,
            &entries,
            label,
            skip_verlist,
            skip_gpt,
            out,
        )?;
    }
    session.reboot();
    out.push("  Done. The device should reboot; hold Power 10 s if it does not.".to_string());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;

    #[test]
    fn crc_matches_x25_check_value() {
        // Huawei uses the X-25 parameter set: CRC-16/X-25("123456789") == 0x906E.
        // Cross-check: a bare ACK command frames as 7E 02 6A D3 7E.
        assert_eq!(crc16_huawei(b"123456789"), 0x906E);
        assert_eq!(crc16_huawei(&[0x02]), 0xD36A);
        assert_eq!(crc16_huawei(b""), 0x0000);
    }

    #[test]
    fn framing_roundtrips_and_escapes() {
        let payload = [0x41u8, 0x7E, 0x7D, 0x00, 0xFF];
        let frame = pack_frame(&payload, HdlcMode::Modern);
        assert_eq!(frame.first(), Some(&0x7E));
        assert_eq!(frame.last(), Some(&0x7E));
        assert!(frame.windows(2).any(|w| w == [0x7D, 0x5E]));
        assert!(frame.windows(2).any(|w| w == [0x7D, 0x5D]));
        assert_eq!(unpack_frame(&frame, HdlcMode::Modern).unwrap(), payload);
        let legacy = pack_frame(&payload, HdlcMode::Legacy);
        assert_eq!(legacy.first(), Some(&0x41));
        assert_eq!(unpack_frame(&legacy, HdlcMode::Legacy).unwrap(), payload);
    }

    #[test]
    fn tampered_frame_fails_crc() {
        let mut frame = pack_frame(b"hello", HdlcMode::Modern);
        frame[2] ^= 0x01;
        assert!(matches!(
            unpack_frame(&frame, HdlcMode::Modern),
            Err(BridgeError::Protocol(ProtocolError::ChecksumMismatch))
        ));
    }

    #[test]
    fn ack_rules() {
        assert!(is_ack(&[0x02]));
        assert!(is_ack(&[0x02, 9, 9]));
        assert!(is_ack(&[0x06, 0, 0]));
        assert!(!is_ack(&[0x06, 1, 0]));
        assert!(is_ack(&[0x0D]));
        assert!(is_ack(&[0x26, 1]));
        assert!(!is_ack(&[0x03]));
        assert!(!is_ack(&[]));
    }

    // Session read path is exercised with a queue-backed transport:
    struct QueueTransport {
        rx: VecDeque<u8>,
        written: Vec<u8>,
    }
    impl DloadTransport for QueueTransport {
        fn write_all(&mut self, bytes: &[u8]) -> Result<()> {
            self.written.extend_from_slice(bytes);
            Ok(())
        }
        fn read_some(&mut self, buf: &mut [u8], _timeout: Duration) -> Result<usize> {
            let n = buf.len().min(self.rx.len());
            for slot in buf.iter_mut().take(n) {
                *slot = self.rx.pop_front().unwrap();
            }
            Ok(n)
        }
    }

    fn queue_with(frames: Vec<Vec<u8>>) -> QueueTransport {
        let mut rx = VecDeque::new();
        for f in frames {
            rx.extend(f);
        }
        QueueTransport {
            rx,
            written: Vec::new(),
        }
    }

    #[test]
    fn sync_and_unlock_handshake_shapes() {
        let t = queue_with(vec![
            pack_frame(&[CMD_ACK], HdlcMode::Modern),
            pack_frame(&[CMD_ACK], HdlcMode::Modern),
        ]);
        let mut session = DloadSession::new(t);
        assert!(session.sync());
        session.unlock_params("HW123").unwrap();
        let written = session.transport_mut().written.clone();
        // Two frames were written and both unframe cleanly.
        let mut rest: &[u8] = &written;
        let mut payloads = Vec::new();
        while !rest.is_empty() {
            let end = rest.iter().skip(1).position(|&b| b == 0x7E).unwrap() + 1;
            payloads.push(unpack_frame(&rest[..=end], HdlcMode::Modern).unwrap());
            rest = &rest[end + 1..];
        }
        assert_eq!(payloads[0], vec![CMD_HELLO, 0x00, 0x00]);
        assert_eq!(payloads[1][0], CMD_PARAMS_REQ);
        assert!(payloads[1].len() >= 9);
    }

    #[test]
    fn open_header95_shape() {
        let raw: Vec<u8> = (0u8..=120).collect();
        let h = open_header95(&raw);
        assert_eq!(h.len(), 95);
        assert_eq!(h[92], 0);
        assert_eq!(h[93], 0);
        assert_eq!(h[94], 0);
        assert_eq!(&h[..4], &[0, 1, 2, 3]);
        assert_eq!(seq_of(&h), u32::from_be_bytes([20, 21, 22, 23]));
    }
}
