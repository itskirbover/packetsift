//! Pure-Rust reader and writer for standard libpcap (`.pcap`) capture files.
//!
//! Supports both little-endian and big-endian capture files as well as both
//! microsecond (`0xa1b2c3d4`) and nanosecond (`0xa1b23c4d`) timestamp formats.

use std::fmt;
use std::fs::File;
use std::io::{self, BufReader, BufWriter, Read, Write};
use std::path::Path;

/// Ethernet II link-layer header type (`DLT_EN10MB`).
pub const LINKTYPE_ETHERNET: u32 = 1;
/// Raw IP link-layer header type (`DLT_RAW`).
pub const LINKTYPE_RAW: u32 = 101;
/// Linux cooked capture v1 (`DLT_LINUX_SLL`).
pub const LINKTYPE_LINUX_SLL: u32 = 113;

/// Maximum allowed packet record payload size (16 MiB) to protect against OOM
/// on malformed or malicious PCAP headers.
const MAX_RECORD_LEN: u32 = 16 * 1024 * 1024;

/// Errors returned while reading or writing PCAP files.
#[derive(Debug)]
pub enum PcapError {
    Io(io::Error),
    InvalidMagic(u32),
    TruncatedHeader,
    TruncatedRecord,
    InvalidRecordLength { incl_len: u32, snaplen: u32 },
}

impl fmt::Display for PcapError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PcapError::Io(e) => write!(f, "I/O error: {e}"),
            PcapError::InvalidMagic(m) => write!(f, "unsupported PCAP magic: 0x{m:08x}"),
            PcapError::TruncatedHeader => write!(f, "truncated PCAP global header (< 24 bytes)"),
            PcapError::TruncatedRecord => write!(f, "truncated PCAP packet record"),
            PcapError::InvalidRecordLength { incl_len, snaplen } => {
                write!(
                    f,
                    "packet length {incl_len} exceeds safe limit (snaplen {snaplen})"
                )
            }
        }
    }
}

impl std::error::Error for PcapError {}

impl From<io::Error> for PcapError {
    fn from(err: io::Error) -> Self {
        PcapError::Io(err)
    }
}

/// Byte order of the PCAP headers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Endianness {
    Little,
    Big,
}

/// Parsed 24-byte PCAP global header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GlobalHeader {
    pub endianness: Endianness,
    pub nanosecond_resolution: bool,
    pub version_major: u16,
    pub version_minor: u16,
    pub snaplen: u32,
    pub network: u32,
}

/// A single captured packet record from a PCAP stream.
#[derive(Debug, Clone, PartialEq)]
pub struct PacketRecord {
    /// Capture timestamp in seconds since Unix epoch (floating point for analysis).
    pub timestamp_sec: f64,
    /// Whole seconds field from PCAP record header.
    pub ts_sec: u32,
    /// Sub-second field (microseconds or nanoseconds depending on global header).
    pub ts_subsec: u32,
    /// Number of bytes captured in `data`.
    pub incl_len: u32,
    /// Original wire length of the packet.
    pub orig_len: u32,
    /// Raw link-layer frame bytes.
    pub data: Vec<u8>,
}

/// Streaming PCAP reader over any `Read` source.
pub struct PcapReader<R: Read> {
    reader: R,
    header: GlobalHeader,
}

impl PcapReader<BufReader<File>> {
    /// Open and parse a `.pcap` file from disk.
    pub fn open<P: AsRef<Path>>(path: P) -> Result<Self, PcapError> {
        let file = File::open(path)?;
        Self::new(BufReader::new(file))
    }
}

impl<R: Read> PcapReader<R> {
    /// Create a new PCAP reader and parse the 24-byte global header.
    pub fn new(mut reader: R) -> Result<Self, PcapError> {
        let mut buf = [0u8; 24];
        match reader.read_exact(&mut buf) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => {
                return Err(PcapError::TruncatedHeader);
            }
            Err(e) => return Err(PcapError::Io(e)),
        }

        let magic_be = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]);
        let (endianness, nanosecond_resolution) = match magic_be {
            0xa1b2c3d4 => (Endianness::Big, false),
            0xd4c3b2a1 => (Endianness::Little, false),
            0xa1b23c4d => (Endianness::Big, true),
            0x4d3cb2a1 => (Endianness::Little, true),
            other => return Err(PcapError::InvalidMagic(other)),
        };

        let read_u16 = |slice: &[u8]| -> u16 {
            let arr = [slice[0], slice[1]];
            match endianness {
                Endianness::Little => u16::from_le_bytes(arr),
                Endianness::Big => u16::from_be_bytes(arr),
            }
        };
        let read_u32 = |slice: &[u8]| -> u32 {
            let arr = [slice[0], slice[1], slice[2], slice[3]];
            match endianness {
                Endianness::Little => u32::from_le_bytes(arr),
                Endianness::Big => u32::from_be_bytes(arr),
            }
        };

        let header = GlobalHeader {
            endianness,
            nanosecond_resolution,
            version_major: read_u16(&buf[4..6]),
            version_minor: read_u16(&buf[6..8]),
            snaplen: read_u32(&buf[16..20]),
            network: read_u32(&buf[20..24]),
        };

        Ok(Self { reader, header })
    }

    /// Return the parsed PCAP global header.
    pub fn header(&self) -> GlobalHeader {
        self.header
    }

    /// Read the next packet record, or `Ok(None)` at clean EOF.
    pub fn next_packet(&mut self) -> Result<Option<PacketRecord>, PcapError> {
        let mut hdr = [0u8; 16];
        let mut filled = 0;
        while filled < hdr.len() {
            let n = self.reader.read(&mut hdr[filled..])?;
            if n == 0 {
                if filled == 0 {
                    return Ok(None);
                }
                return Err(PcapError::TruncatedRecord);
            }
            filled += n;
        }

        let read_u32 = |slice: &[u8]| -> u32 {
            let arr = [slice[0], slice[1], slice[2], slice[3]];
            match self.header.endianness {
                Endianness::Little => u32::from_le_bytes(arr),
                Endianness::Big => u32::from_be_bytes(arr),
            }
        };

        let ts_sec = read_u32(&hdr[0..4]);
        let ts_subsec = read_u32(&hdr[4..8]);
        let incl_len = read_u32(&hdr[8..12]);
        let orig_len = read_u32(&hdr[12..16]);

        let snap_limit = if self.header.snaplen == 0 {
            MAX_RECORD_LEN
        } else {
            self.header.snaplen.min(MAX_RECORD_LEN)
        };
        let max_cap = snap_limit.max(65_535).min(MAX_RECORD_LEN);
        if incl_len > max_cap {
            return Err(PcapError::InvalidRecordLength {
                incl_len,
                snaplen: self.header.snaplen,
            });
        }

        let mut data = vec![0u8; incl_len as usize];
        match self.reader.read_exact(&mut data) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => {
                return Err(PcapError::TruncatedRecord);
            }
            Err(e) => return Err(PcapError::Io(e)),
        }

        let divisor = if self.header.nanosecond_resolution {
            1_000_000_000.0
        } else {
            1_000_000.0
        };
        let frac = ((ts_subsec as f64) / divisor).clamp(0.0, 0.999_999_999);
        let timestamp_sec = (ts_sec as f64) + frac;

        Ok(Some(PacketRecord {
            timestamp_sec,
            ts_sec,
            ts_subsec,
            incl_len,
            orig_len,
            data,
        }))
    }

    /// Read all remaining packet records into a `Vec`.
    pub fn read_all(mut self) -> Result<(GlobalHeader, Vec<PacketRecord>), PcapError> {
        let header = self.header;
        let mut records = Vec::new();
        while let Some(rec) = self.next_packet()? {
            records.push(rec);
        }
        Ok((header, records))
    }
}

/// Standard little-endian microsecond PCAP writer compatible with Wireshark and tcpdump.
pub struct PcapWriter<W: Write> {
    writer: W,
}

impl PcapWriter<BufWriter<File>> {
    /// Create a new `.pcap` file on disk with Ethernet link-layer framing.
    pub fn create<P: AsRef<Path>>(path: P) -> Result<Self, PcapError> {
        let file = File::create(path)?;
        Self::new(BufWriter::new(file), LINKTYPE_ETHERNET)
    }
}

impl<W: Write> PcapWriter<W> {
    /// Write the 24-byte libpcap global header to `writer`.
    pub fn new(mut writer: W, link_type: u32) -> Result<Self, PcapError> {
        let mut hdr = [0u8; 24];
        hdr[0..4].copy_from_slice(&0xa1b2c3d4u32.to_le_bytes());
        hdr[4..6].copy_from_slice(&2u16.to_le_bytes()); // major 2
        hdr[6..8].copy_from_slice(&4u16.to_le_bytes()); // minor 4
        hdr[16..20].copy_from_slice(&65535u32.to_le_bytes()); // snaplen
        hdr[20..24].copy_from_slice(&link_type.to_le_bytes());
        writer.write_all(&hdr)?;
        Ok(Self { writer })
    }

    /// Append a packet record with the given Unix timestamp (`ts_sec`, `ts_usec`) and frame bytes.
    pub fn write_packet(
        &mut self,
        ts_sec: u32,
        ts_usec: u32,
        frame: &[u8],
    ) -> Result<(), PcapError> {
        let len = frame.len() as u32;
        let mut rec = [0u8; 16];
        rec[0..4].copy_from_slice(&ts_sec.to_le_bytes());
        rec[4..8].copy_from_slice(&ts_usec.to_le_bytes());
        rec[8..12].copy_from_slice(&len.to_le_bytes());
        rec[12..16].copy_from_slice(&len.to_le_bytes());
        self.writer.write_all(&rec)?;
        self.writer.write_all(frame)?;
        Ok(())
    }

    /// Flush buffered bytes to the underlying writer.
    pub fn flush(&mut self) -> Result<(), PcapError> {
        self.writer.flush()?;
        Ok(())
    }

    /// Consume the writer and return the underlying sink after flushing.
    pub fn into_inner(mut self) -> Result<W, PcapError> {
        self.writer.flush()?;
        Ok(self.writer)
    }
}
