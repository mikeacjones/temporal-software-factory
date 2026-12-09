//! Pure-`std`, zero-dependency guest MCP reverse-pipe relay (`tsf-mcp-relay`, ADR-0011).
//!
//! Multiplexes concurrent in-Runner CLI/subagent Unix-socket connections over a single
//! `{docker,tart} exec -i` stdio stream using 9-byte big-endian headers:
//! `[stream_id: u32][kind: u8][len: u32]`.

use std::collections::HashMap;
use std::env;
use std::io::{self, Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::process::ExitCode;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;

/// Readiness banner written to stdout by `serve` once the Unix socket is listening.
pub const READY_MAGIC: &[u8; 8] = b"TSFMCP01";

/// Maximum payload size per multiplexed frame (4 MiB + framing headroom).
pub const MAX_FRAME_LEN: usize = 8 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum FrameKind {
    Open = 1,
    Data = 2,
    Close = 3,
}

impl FrameKind {
    pub fn from_u8(byte: u8) -> io::Result<Self> {
        match byte {
            1 => Ok(Self::Open),
            2 => Ok(Self::Data),
            3 => Ok(Self::Close),
            other => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unknown frame kind: {other}"),
            )),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Frame {
    pub stream_id: u32,
    pub kind: FrameKind,
    pub payload: Vec<u8>,
}

pub fn write_frame<W: Write>(writer: &mut W, frame: &Frame) -> io::Result<()> {
    let len = u32::try_from(frame.payload.len()).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "frame payload exceeds u32::MAX",
        )
    })?;
    let mut header = [0u8; 9];
    header[0..4].copy_from_slice(&frame.stream_id.to_be_bytes());
    header[4] = frame.kind as u8;
    header[5..9].copy_from_slice(&len.to_be_bytes());
    writer.write_all(&header)?;
    if !frame.payload.is_empty() {
        writer.write_all(&frame.payload)?;
    }
    writer.flush()
}

pub fn read_frame<R: Read>(reader: &mut R) -> io::Result<Option<Frame>> {
    let mut header = [0u8; 9];
    match reader.read_exact(&mut header) {
        Ok(()) => {}
        Err(err) if err.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(err) => return Err(err),
    }

    let stream_id = u32::from_be_bytes([header[0], header[1], header[2], header[3]]);
    let kind = FrameKind::from_u8(header[4])?;
    let len = u32::from_be_bytes([header[5], header[6], header[7], header[8]]) as usize;
    if len > MAX_FRAME_LEN {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("frame length {len} exceeds maximum {MAX_FRAME_LEN}"),
        ));
    }

    let mut payload = vec![0u8; len];
    if len > 0 {
        reader.read_exact(&mut payload)?;
    }
    Ok(Some(Frame {
        stream_id,
        kind,
        payload,
    }))
}

fn run_serve(sock_path: &Path) -> io::Result<()> {
    if sock_path.exists() {
        let _ = std::fs::remove_file(sock_path);
    }
    let listener = UnixListener::bind(sock_path)?;
    std::fs::set_permissions(sock_path, std::fs::Permissions::from_mode(0o600))?;

    let stdout = Arc::new(Mutex::new(io::stdout()));
    {
        let mut out = stdout.lock().expect("stdout mutex poisoned");
        out.write_all(READY_MAGIC)?;
        out.flush()?;
    }

    let streams: Arc<Mutex<HashMap<u32, UnixStream>>> = Arc::new(Mutex::new(HashMap::new()));
    let next_id = Arc::new(AtomicU32::new(1));

    // Reader thread: demultiplex frames from host stdin -> guest UnixStream writers.
    let demux_streams = Arc::clone(&streams);
    let demux_handle = thread::spawn(move || {
        let mut stdin = io::stdin().lock();
        while let Ok(Some(frame)) = read_frame(&mut stdin) {
            match frame.kind {
                FrameKind::Data => {
                    let target = demux_streams
                        .lock()
                        .expect("streams mutex poisoned")
                        .get(&frame.stream_id)
                        .and_then(|s| s.try_clone().ok());
                    if let Some(mut stream) = target
                        && stream.write_all(&frame.payload).is_err()
                    {
                        demux_streams
                            .lock()
                            .expect("streams mutex poisoned")
                            .remove(&frame.stream_id);
                    }
                }
                FrameKind::Close => {
                    if let Some(stream) = demux_streams
                        .lock()
                        .expect("streams mutex poisoned")
                        .remove(&frame.stream_id)
                    {
                        let _ = stream.shutdown(std::net::Shutdown::Both);
                    }
                }
                FrameKind::Open => {}
            }
        }
    });

    // Accept loop: each guest `connect` client gets a unique stream_id.
    for incoming in listener.incoming() {
        let stream = match incoming {
            Ok(s) => s,
            Err(_) => break,
        };
        let stream_id = next_id.fetch_add(1, Ordering::Relaxed);
        let write_half = match stream.try_clone() {
            Ok(w) => w,
            Err(_) => continue,
        };
        streams
            .lock()
            .expect("streams mutex poisoned")
            .insert(stream_id, write_half);

        let open_frame = Frame {
            stream_id,
            kind: FrameKind::Open,
            payload: Vec::new(),
        };
        {
            let mut out = stdout.lock().expect("stdout mutex poisoned");
            if write_frame(&mut *out, &open_frame).is_err() {
                break;
            }
        }

        let out_ref = Arc::clone(&stdout);
        let streams_ref = Arc::clone(&streams);
        thread::spawn(move || {
            let mut reader = stream;
            let mut buf = [0u8; 16 * 1024];
            loop {
                match reader.read(&mut buf) {
                    Ok(0) | Err(_) => {
                        streams_ref
                            .lock()
                            .expect("streams mutex poisoned")
                            .remove(&stream_id);
                        let close_frame = Frame {
                            stream_id,
                            kind: FrameKind::Close,
                            payload: Vec::new(),
                        };
                        let mut out = out_ref.lock().expect("stdout mutex poisoned");
                        let _ = write_frame(&mut *out, &close_frame);
                        break;
                    }
                    Ok(n) => {
                        let data_frame = Frame {
                            stream_id,
                            kind: FrameKind::Data,
                            payload: buf[..n].to_vec(),
                        };
                        let mut out = out_ref.lock().expect("stdout mutex poisoned");
                        if write_frame(&mut *out, &data_frame).is_err() {
                            break;
                        }
                    }
                }
            }
        });
    }

    let _ = demux_handle.join();
    Ok(())
}

fn run_connect(sock_path: &Path) -> io::Result<()> {
    let mut read_stream = UnixStream::connect(sock_path)?;
    let mut write_stream = read_stream.try_clone()?;

    let to_sock = thread::spawn(move || {
        let mut stdin = io::stdin().lock();
        let mut buf = [0u8; 16 * 1024];
        loop {
            match stdin.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if write_stream.write_all(&buf[..n]).is_err() {
                        break;
                    }
                    let _ = write_stream.flush();
                }
            }
        }
        let _ = write_stream.shutdown(std::net::Shutdown::Write);
    });

    let mut stdout = io::stdout().lock();
    let mut buf = [0u8; 16 * 1024];
    loop {
        match read_stream.read(&mut buf) {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                if stdout.write_all(&buf[..n]).is_err() {
                    break;
                }
                if stdout.flush().is_err() {
                    break;
                }
            }
        }
    }
    let _ = to_sock.join();
    Ok(())
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().collect();
    let result = match args.as_slice() {
        [_, cmd, path] if cmd == "serve" => run_serve(Path::new(path)),
        [_, cmd, path] if cmd == "connect" => run_connect(Path::new(path)),
        _ => {
            eprintln!("usage: tsf-mcp-relay <serve|connect> <unix-socket-path>");
            return ExitCode::from(2);
        }
    };

    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("tsf-mcp-relay error: {err}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Frame, FrameKind, read_frame, write_frame};
    use std::io::Cursor;

    #[test]
    fn frame_codec_round_trips_open_data_close() {
        let frames = vec![
            Frame {
                stream_id: 1,
                kind: FrameKind::Open,
                payload: Vec::new(),
            },
            Frame {
                stream_id: 1,
                kind: FrameKind::Data,
                payload: b"{\"jsonrpc\":\"2.0\"}".to_vec(),
            },
            Frame {
                stream_id: 1,
                kind: FrameKind::Close,
                payload: Vec::new(),
            },
        ];

        let mut wire = Vec::new();
        for frame in &frames {
            write_frame(&mut wire, frame).expect("write frame");
        }

        let mut cursor = Cursor::new(wire);
        let mut decoded = Vec::new();
        while let Some(frame) = read_frame(&mut cursor).expect("read frame") {
            decoded.push(frame);
        }

        assert_eq!(decoded, frames);
    }

    #[test]
    fn frame_codec_rejects_unknown_kind() {
        let mut cursor = Cursor::new(vec![0, 0, 0, 1, 99, 0, 0, 0, 0]);
        let err = read_frame(&mut cursor).expect_err("unknown kind must error");
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
    }
}
