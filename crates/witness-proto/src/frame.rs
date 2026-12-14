//! Framing for a byte stream (USB CDC-ACM serial, a pty, or TCP).
//!
//! ```text
//! frame = COBS( postcard(Envelope<T>) || crc32_le(postcard bytes) ) || 0x00
//! ```
//!
//! * **postcard**: compact, serde-based, no_std-friendly; the same encoding runs on
//!   the Dabao.
//! * **CRC-32** catches line noise. It is not authentication: the host is untrusted
//!   and the device never assumes otherwise.
//! * **COBS** removes every 0x00 from the payload so 0x00 can mark frame ends.
//!   A reader that joins mid-stream resynchronises at the next 0x00.
//! * **`MAX_FRAME`** bounds what the parser will buffer, so a hostile host cannot
//!   make the device allocate without limit.

use std::io::{self, BufRead, Read, Write};

use serde::{Deserialize, Serialize, de::DeserializeOwned};

use crate::PROTOCOL_VERSION;

/// Largest encoded frame (before the delimiter) the reader accepts. A production
/// Witness proof bundle is 5-60 KiB as JSON and smaller as postcard.
pub const MAX_FRAME: usize = 512 * 1024;

/// Every message travels in an envelope: protocol version, and a request id the
/// response echoes so the host can match replies and drop stale ones.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Envelope<T> {
    pub version: u16,
    pub id: u32,
    pub body: T,
}

impl<T> Envelope<T> {
    pub fn new(id: u32, body: T) -> Self {
        Envelope { version: PROTOCOL_VERSION, id, body }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum FrameError {
    #[error("i/o error: {0}")]
    Io(#[from] io::Error),
    #[error("link closed")]
    Closed,
    #[error("frame larger than {MAX_FRAME} bytes")]
    TooLarge,
    #[error("malformed COBS encoding")]
    Cobs,
    #[error("CRC mismatch")]
    Crc,
    #[error("frame too short")]
    Short,
    #[error("could not decode message: {0}")]
    Decode(String),
    #[error("protocol version {0} not supported (want {PROTOCOL_VERSION})")]
    Version(u16),
}

// ------------------------------------------------------------------ COBS

/// Consistent Overhead Byte Stuffing. Output contains no 0x00 bytes.
pub fn cobs_encode(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len() + data.len() / 254 + 2);
    let mut code_idx = 0;
    out.push(0);
    let mut code: u8 = 1;
    for &b in data {
        if b == 0 {
            out[code_idx] = code;
            code_idx = out.len();
            out.push(0);
            code = 1;
        } else {
            out.push(b);
            code += 1;
            if code == 0xFF {
                out[code_idx] = code;
                code_idx = out.len();
                out.push(0);
                code = 1;
            }
        }
    }
    out[code_idx] = code;
    out
}

/// Inverse of [`cobs_encode`]. `None` if the input is not valid COBS.
pub fn cobs_decode(data: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(data.len());
    let mut i = 0;
    while i < data.len() {
        let code = data[i] as usize;
        if code == 0 {
            return None;
        }
        i += 1;
        let end = i + code - 1;
        if end > data.len() {
            return None;
        }
        for &b in &data[i..end] {
            if b == 0 {
                return None;
            }
            out.push(b);
        }
        i = end;
        if code < 0xFF && i < data.len() {
            out.push(0);
        }
    }
    Some(out)
}

// ------------------------------------------------------------------ frames

/// Encode an envelope as a complete frame, delimiter included.
pub fn encode_frame<T: Serialize>(env: &Envelope<T>) -> Vec<u8> {
    let mut raw = postcard::to_stdvec(env).expect("postcard encoding of an in-memory value cannot fail");
    let crc = crc32fast::hash(&raw);
    raw.extend_from_slice(&crc.to_le_bytes());
    let mut frame = cobs_encode(&raw);
    frame.push(0);
    frame
}

/// Decode one frame (without its 0x00 delimiter).
pub fn decode_frame<T: DeserializeOwned>(frame: &[u8]) -> Result<Envelope<T>, FrameError> {
    if frame.len() > MAX_FRAME {
        return Err(FrameError::TooLarge);
    }
    let raw = cobs_decode(frame).ok_or(FrameError::Cobs)?;
    if raw.len() < 4 {
        return Err(FrameError::Short);
    }
    let (body, crc) = raw.split_at(raw.len() - 4);
    if crc32fast::hash(body).to_le_bytes() != crc {
        return Err(FrameError::Crc);
    }
    // Check the version before decoding the body, so a future version with a
    // different body layout gets a clear error rather than a decode failure.
    let (version, _) = postcard::take_from_bytes::<u16>(body).map_err(|e| FrameError::Decode(e.to_string()))?;
    if version != PROTOCOL_VERSION {
        return Err(FrameError::Version(version));
    }
    postcard::from_bytes(body).map_err(|e| FrameError::Decode(e.to_string()))
}

pub fn write_frame<W: Write, T: Serialize>(w: &mut W, env: &Envelope<T>) -> io::Result<()> {
    w.write_all(&encode_frame(env))?;
    w.flush()
}

/// Reads delimited frames from a byte stream.
pub struct FrameReader<R> {
    inner: R,
    buf: Vec<u8>,
}

impl<R: BufRead> FrameReader<R> {
    pub fn new(inner: R) -> Self {
        FrameReader { inner, buf: Vec::with_capacity(1024) }
    }

    /// Next frame's raw bytes (without delimiter). Skips empty frames (bare 0x00s,
    /// used to resync). On an oversized frame, discards through its delimiter.
    pub fn next_raw(&mut self) -> Result<Vec<u8>, FrameError> {
        loop {
            self.buf.clear();
            let n = (&mut self.inner).take(MAX_FRAME as u64 + 1).read_until(0, &mut self.buf)?;
            if n == 0 {
                return Err(FrameError::Closed);
            }
            match self.buf.last() {
                Some(0) => {
                    self.buf.pop();
                    if self.buf.is_empty() {
                        continue;
                    }
                    return Ok(std::mem::take(&mut self.buf));
                }
                _ if self.buf.len() > MAX_FRAME => {
                    // Drain the rest of the oversized frame so the stream stays in sync.
                    let mut sink = Vec::new();
                    self.inner.read_until(0, &mut sink)?;
                    return Err(FrameError::TooLarge);
                }
                _ => return Err(FrameError::Closed), // EOF in the middle of a frame
            }
        }
    }

    pub fn read_frame<T: DeserializeOwned>(&mut self) -> Result<Envelope<T>, FrameError> {
        let raw = self.next_raw()?;
        decode_frame(&raw)
    }
}

