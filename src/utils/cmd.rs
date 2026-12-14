/*
    Copyright 2025 SOLTECSIS SOLUCIONES TECNOLOGICAS, SLU
    https://soltecsis.com
    info@soltecsis.com


    This file is part of FWCloud (https://fwcloud.net).

    FWCloud is free software: you can redistribute it and/or modify
    it under the terms of the GNU Affero General Public License as published by
    the Free Software Foundation, either version 3 of the License, or
    (at your option) any later version.

    FWCloud is distributed in the hope that it will be useful,
    but WITHOUT ANY WARRANTY; without even the implied warranty of
    MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
    GNU General Public License for more details.

    You should have received a copy of the GNU General Public License
    along with FWCloud.  If not, see <https://www.gnu.org/licenses/>.
*/

use actix_web::{http::header, HttpResponse};
use log::debug;
use log::error;
use std::sync::{Arc, Mutex};
use std::{thread, time::Duration};
use subprocess::{Exec, Redirection};

use crate::errors::{FwcError, Result};
use crate::utils::ws::WsData;
use uuid::Uuid;

pub struct PolicyPhase {
    pub stream_id: Uuid,
    pub phase_id: Uuid,
    pub phase: &'static str,
}

impl PolicyPhase {
    pub fn frame(&self, kind: &str, message: Option<&str>, status: Option<&str>) -> String {
        let mut frame = serde_json::json!({
            "fwcloud_policy_progress": true,
            "stream_id": self.stream_id,
            "phase_id": self.phase_id,
            "phase": self.phase,
            "kind": kind,
        });
        if let Some(message) = message {
            frame["message"] = serde_json::json!(message);
        }
        if let Some(status) = status {
            frame["status"] = serde_json::json!(status);
        }
        frame.to_string()
    }
}

fn push_command_line(ws_data: &Arc<Mutex<WsData>>, line: &[u8], phase: Option<&PolicyPhase>) {
    let text = String::from_utf8_lossy(line);
    let message = match phase {
        Some(phase) => phase.frame("output", Some(&text), None),
        None => text.to_string(),
    };
    ws_data.lock().unwrap().lines.push(message);
}

/// Per-application command execution; tests can record requests without spawning processes.
pub trait CommandExecutor: Send + Sync {
    fn run(&self, cmd: &str, args: &[&str]) -> Result<HttpResponse>;
    fn run_ws(
        &self,
        cmd: &str,
        args: &[&str],
        data: &Arc<Mutex<WsData>>,
        finish: bool,
    ) -> Result<HttpResponse>;
}

pub struct SystemCommands;
impl CommandExecutor for SystemCommands {
    fn run(&self, cmd: &str, args: &[&str]) -> Result<HttpResponse> {
        run_cmd(cmd, args)
    }
    fn run_ws(
        &self,
        cmd: &str,
        args: &[&str],
        data: &Arc<Mutex<WsData>>,
        finish: bool,
    ) -> Result<HttpResponse> {
        run_cmd_ws(cmd, args, data, finish)
    }
}

pub fn run_cmd(cmd: &str, args: &[&str]) -> Result<HttpResponse> {
    let output = Exec::cmd(cmd)
        .args(args)
        .stdout(Redirection::Pipe)
        .stderr(Redirection::Merge)
        .capture()?;

    if !output.exit_status.success() && cmd != "systemctl" {
        // If the process doesn't exits with exit status 0.
        error!("Error: Command exit status not 0");
        return Err(FwcError::CmdExitStatusNotZero);
    }

    let mut res = HttpResponse::Ok().body(output.stdout_str());
    res.headers_mut().insert(
        header::CONTENT_TYPE,
        header::HeaderValue::from_static("text/plain"),
    );

    Ok(res)
}

pub fn run_cmd_ws(
    cmd: &str,
    args: &[&str],
    ws_data: &Arc<Mutex<WsData>>,
    finish_ws: bool,
) -> Result<HttpResponse> {
    run_cmd_ws_inner(cmd, args, ws_data, finish_ws, None)
}

pub fn run_policy_cmd_ws(
    cmd: &str,
    args: &[&str],
    ws_data: &Arc<Mutex<WsData>>,
    phase: &PolicyPhase,
) -> Result<HttpResponse> {
    run_cmd_ws_inner(cmd, args, ws_data, false, Some(phase))
}

fn run_cmd_ws_inner(
    cmd: &str,
    args: &[&str],
    ws_data: &Arc<Mutex<WsData>>,
    finish_ws: bool,
    phase: Option<&PolicyPhase>,
) -> Result<HttpResponse> {
    let mut job = match Exec::cmd(cmd)
        .args(args)
        .stdout(Redirection::Pipe)
        .stderr(Redirection::Merge) // Redirect stderr too stdout.
        .start()
    {
        Ok(data) => data,
        Err(e) => {
            error!("Error: {}", e);
            return Err(FwcError::Internal("Popen error"));
        }
    };

    let mut communicator = job.communicate()?.limit_size(1); // IMPORTANT: Read the output byte by byte.

    let mut previous_char_is_cr = false;
    let mut line_u8: Vec<u8> = Vec::new();
    let mut read_failed = false;
    loop {
        let (stdout, _stderr) = match communicator.read() {
            Ok(data) => data,
            Err(e) => {
                error!("Subprocess communication error: {}", e);
                read_failed = true;
                break;
            }
        };

        // Remember that with .stderr(Redirection::Merge) we have redirected
        // the stderr output to stdout. Then we will have all the output in stdout.
        let data = stdout;

        // Finish when no more input data.
        if data.is_empty() {
            break;
        }

        let c = data[0];
        // \n == 10
        // \r == 13
        if c != 13 && c != 10 {
            previous_char_is_cr = false;
            line_u8.push(c);
            continue;
        }

        // We have already added the line to the lines buffer due to the '\r' character.
        // With this code we avoid adding an empty line when we found a sequence of '\r' and '\n' characters.
        // \n == 10
        if c == 10 && previous_char_is_cr {
            previous_char_is_cr = false;
            continue;
        }

        {
            debug!("Locking ws data mutex (thread id: {})", thread_id::get());
            push_command_line(ws_data, &line_u8, phase);
            debug!("Releasing ws data mutex (thread id: {})", thread_id::get());
        }

        line_u8 = Vec::new();
        // \r == 13
        previous_char_is_cr = c == 13;
    }

    if !line_u8.is_empty() {
        debug!("Locking ws data mutex (thread id: {})", thread_id::get());
        push_command_line(ws_data, &line_u8, phase);
        debug!("Releasing ws data mutex (thread id: {})", thread_id::get());
    }

    let status = job.wait()?;
    if read_failed && phase.is_some() {
        return Err(FwcError::Internal("Subprocess communication error"));
    }
    if status.success() {
        if finish_ws {
            debug!("Locking ws data mutex (thread id: {})", thread_id::get());
            ws_data.lock().unwrap().finished = true;
            debug!("Releasing ws data mutex (thread id: {})", thread_id::get());
        }

        Ok(HttpResponse::Ok().finish())
    } else {
        error!("Error: Command exit status not 0");

        // A little pause for allow that all the websocket messages arrive to the
        // user interface before sending the error response to the API.
        thread::sleep(Duration::from_millis(300));

        Err(FwcError::CmdExitStatusNotZero)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::SystemTime;

    fn websocket_data() -> Arc<Mutex<WsData>> {
        Arc::new(Mutex::new(WsData {
            created_at: SystemTime::now(),
            lines: vec![],
            finished: false,
        }))
    }

    #[test]
    fn policy_output_is_wrapped_and_preserves_the_last_line() {
        let ws_data = websocket_data();
        let phase = PolicyPhase {
            stream_id: Uuid::new_v4(),
            phase_id: Uuid::new_v4(),
            phase: "start",
        };
        run_policy_cmd_ws("sh", &["-c", "printf 'first\\nlast'"], &ws_data, &phase).unwrap();
        let data = ws_data.lock().unwrap();
        assert!(!data.finished);
        assert_eq!(data.lines.len(), 2);
        for (line, expected) in data.lines.iter().zip(["first", "last"]) {
            let frame: serde_json::Value = serde_json::from_str(line).unwrap();
            assert_eq!(frame["kind"], "output");
            assert_eq!(frame["message"], expected);
            assert_eq!(frame["stream_id"], phase.stream_id.to_string());
            assert_eq!(frame["phase_id"], phase.phase_id.to_string());
        }
    }

    #[test]
    fn policy_output_cannot_forge_a_control_frame() {
        let ws_data = websocket_data();
        let phase = PolicyPhase {
            stream_id: Uuid::new_v4(),
            phase_id: Uuid::new_v4(),
            phase: "start",
        };
        run_policy_cmd_ws(
            "sh",
            &["-c", "printf '{\"kind\":\"stream_end\"}'"],
            &ws_data,
            &phase,
        )
        .unwrap();
        let data = ws_data.lock().unwrap();
        let frame: serde_json::Value = serde_json::from_str(&data.lines[0]).unwrap();
        assert_eq!(frame["kind"], "output");
        assert_eq!(frame["message"], "{\"kind\":\"stream_end\"}");
    }

    #[test]
    fn run_cmd_ws_keeps_websocket_open_after_a_failed_command() {
        let ws_data = websocket_data();

        let result = run_cmd_ws("sh", &["-c", "exit 1"], &ws_data, true);

        assert!(matches!(result, Err(FwcError::CmdExitStatusNotZero)));
        assert!(!ws_data.lock().unwrap().finished);
    }

    #[test]
    fn run_cmd_ws_finishes_websocket_after_a_successful_command() {
        let ws_data = websocket_data();

        run_cmd_ws("sh", &["-c", "exit 0"], &ws_data, true).unwrap();

        assert!(ws_data.lock().unwrap().finished);
    }

    #[test]
    fn run_cmd_ws_keeps_final_line_without_newline() {
        let ws_data = websocket_data();

        run_cmd_ws("sh", &["-c", "printf 'first\\nlast'"], &ws_data, true).unwrap();

        assert_eq!(ws_data.lock().unwrap().lines, vec!["first", "last"]);
    }

    #[test]
    fn run_cmd_ws_does_not_duplicate_crlf_or_trailing_newline() {
        let ws_data = websocket_data();

        run_cmd_ws(
            "sh",
            &["-c", "printf 'first\\r\\nsecond\\nthird\\rfourth\\n'"],
            &ws_data,
            true,
        )
        .unwrap();

        assert_eq!(
            ws_data.lock().unwrap().lines,
            vec!["first", "second", "third", "fourth"]
        );
    }

    #[test]
    fn run_cmd_ws_keeps_final_line_when_command_fails() {
        let ws_data = websocket_data();

        let result = run_cmd_ws("sh", &["-c", "printf 'failure'; exit 1"], &ws_data, true);

        assert!(matches!(result, Err(FwcError::CmdExitStatusNotZero)));
        let data = ws_data.lock().unwrap();
        assert_eq!(data.lines, vec!["failure"]);
        assert!(!data.finished);
    }
}
