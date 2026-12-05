//! Pipe-compatible command interface.
//!
//! Two wire formats, both over byte streams:
//!
//! * Null-terminated: the client sends one command as UTF-8 bytes followed
//!   by a `0x00` byte; the server replies with the command output followed
//!   by `0x00`. This is the classic r2pipe protocol.
//! * JSON-lines: each line is either a raw command or a JSON object
//!   `{"cmd": "..."}`; each reply line is a JSON object
//!   `{"result": "...", "error": null}`.

use std::io::{BufRead, Read, Write};

use r2core::Core;
use serde::{Deserialize, Serialize};

/// A decoded client request.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PipeRequest {
    pub cmd: String,
}

/// A response to one request.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PipeResponse {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

impl PipeResponse {
    pub fn ok(result: String) -> Self {
        Self {
            result: Some(result),
            error: None,
        }
    }

    pub fn err(message: String) -> Self {
        Self {
            result: None,
            error: Some(message),
        }
    }

    pub fn to_json(&self) -> String {
        serde_json::to_string(self).unwrap_or_else(|_| r#"{"error":"encode failed"}"#.into())
    }
}

/// Serves commands from a `Core` over a pipe.
pub struct PipeServer {
    pub core: Core,
}

impl PipeServer {
    pub fn new(core: Core) -> Self {
        Self { core }
    }

    /// Run one command line, returning output or an error message.
    pub fn handle(&mut self, cmd: &str) -> PipeResponse {
        let cmd = cmd.trim();
        if cmd.is_empty() {
            return PipeResponse::ok(String::new());
        }
        match r2shell::dispatch(&mut self.core, cmd) {
            Ok(outcome) => PipeResponse::ok(outcome.output),
            Err(e) => PipeResponse::err(e.to_string()),
        }
    }

    /// Handle one input unit: a raw command, or a JSON `{"cmd": ...}` object.
    /// Always returns a JSON response string.
    pub fn handle_json(&mut self, input: &str) -> String {
        let input = input.trim();
        if input.is_empty() {
            return PipeResponse::ok(String::new()).to_json();
        }
        if let Ok(req) = serde_json::from_str::<PipeRequest>(input) {
            return self.handle(&req.cmd).to_json();
        }
        // Fall back to treating the whole line as a command.
        self.handle(input).to_json()
    }

    /// Null-terminated protocol: read commands until EOF, reply to each.
    pub fn serve<R: Read, W: Write>(&mut self, reader: R, writer: W) -> std::io::Result<()> {
        let mut reader = reader;
        let mut writer = writer;
        let mut buf = Vec::new();
        let mut byte = [0u8; 1];
        loop {
            buf.clear();
            loop {
                match reader.read(&mut byte)? {
                    0 => {
                        if buf.is_empty() {
                            return Ok(());
                        }
                        break;
                    }
                    _ => {
                        if byte[0] == 0 {
                            break;
                        }
                        buf.push(byte[0]);
                    }
                }
            }
            let cmd = String::from_utf8_lossy(&buf).into_owned();
            let response = if cmd.trim_start().starts_with('{') {
                self.handle_json(&cmd)
            } else {
                match r2shell::dispatch(&mut self.core, &cmd) {
                    Ok(outcome) => outcome.output,
                    Err(e) => format!("Error: {e}"),
                }
            };
            writer.write_all(response.as_bytes())?;
            writer.write_all(&[0])?;
            writer.flush()?;
        }
    }

    /// JSON-lines protocol: one request per line, one JSON reply per line.
    pub fn serve_lines<R: BufRead, W: Write>(
        &mut self,
        reader: R,
        writer: W,
    ) -> std::io::Result<()> {
        let mut writer = writer;
        for line in reader.lines() {
            let line = line?;
            let response = self.handle_json(&line);
            writer.write_all(response.as_bytes())?;
            writer.write_all(b"\n")?;
            writer.flush()?;
        }
        Ok(())
    }
}

/// Convenience: serve the null-terminated protocol on stdio.
pub fn serve_stdio(core: Core) -> std::io::Result<()> {
    let stdin = std::io::stdin();
    let stdout = std::io::stdout();
    PipeServer::new(core).serve(stdin.lock(), stdout.lock())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    fn server() -> PipeServer {
        PipeServer::new(Core::open_bytes(b"hello world".to_vec(), "t.bin"))
    }

    #[test]
    fn handle_commands() {
        let mut s = server();
        let r = s.handle("s 6");
        assert_eq!(r.result.as_deref(), Some("0x00000006"));
        assert!(r.error.is_none());
        let r = s.handle("bogus-cmd");
        assert!(r.error.is_some());
        let r = s.handle("ps");
        assert_eq!(r.result.as_deref(), Some("world"));
    }

    #[test]
    fn json_request_response() {
        let mut s = server();
        let out = s.handle_json(r#"{"cmd": "px 4"}"#);
        let v: serde_json::Value = serde_json::from_str(&out).unwrap();
        assert!(v["result"].as_str().unwrap().contains("68 65 6c 6c"));
        let out = s.handle_json("p8 2");
        let v: serde_json::Value = serde_json::from_str(&out).unwrap();
        assert_eq!(v["result"], "6865");
        let out = s.handle_json(r#"{"cmd": "bogus"}"#);
        let v: serde_json::Value = serde_json::from_str(&out).unwrap();
        assert!(v["error"].is_string());
    }

    #[test]
    fn null_terminated_roundtrip() {
        let mut s = server();
        let input = b"s 6\x00ps\x00";
        let mut output = Vec::new();
        s.serve(Cursor::new(input.to_vec()), &mut output).unwrap();
        assert_eq!(output, b"0x00000006\x00world\x00");
    }

    #[test]
    fn json_lines_roundtrip() {
        let mut s = server();
        let input = b"{\"cmd\": \"s 6\"}\nps\n";
        let mut output = Vec::new();
        s.serve_lines(Cursor::new(input.to_vec()), &mut output)
            .unwrap();
        let text = String::from_utf8(output).unwrap();
        let mut lines = text.lines();
        let v: serde_json::Value = serde_json::from_str(lines.next().unwrap()).unwrap();
        assert_eq!(v["result"], "0x00000006");
        let v: serde_json::Value = serde_json::from_str(lines.next().unwrap()).unwrap();
        assert_eq!(v["result"], "world");
    }
}
