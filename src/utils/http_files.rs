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

use actix_multipart::{Field, Multipart};
use actix_web::{web, HttpResponse};
use chrono::Local;
use futures::{StreamExt, TryStreamExt};
use log::{debug, error, warn};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::{io::Write, os::unix::prelude::PermissionsExt};
use uuid::Uuid;
use validator::Validate;

use crate::config::Config;
use crate::crowdsec::{
    bouncers,
    models::CrowdSecFirewallBackend,
    progress::{CrowdSecProgress, CrowdSecProgressMessageType},
};
use crate::errors::{FwcError, Result};
use crate::utils::cmd::{run_cmd, run_cmd_ws, run_policy_cmd_ws, PolicyPhase};
use crate::workers::crowdsec_firewall_bouncer_statistics::CrowdSecFirewallBouncerStatisticsCollector;

use super::ws::WsData;

fn complete_policy_stream(ws_data: &Arc<Mutex<WsData>>, stream_id: Uuid, structured: bool) {
    let mut data = ws_data.lock().unwrap();
    if !data.finished {
        if structured {
            data.lines.push(
                serde_json::json!({
                    "fwcloud_policy_progress": true,
                    "stream_id": stream_id,
                    "kind": "stream_end",
                })
                .to_string(),
            );
        }
        data.finished = true;
    }
}

fn load_restored_policy<T>(
    mut info: impl FnMut(&str),
    load: impl FnOnce() -> Result<T>,
) -> Result<T> {
    info("Restoring previous firewall policy");
    let result = load()?;
    info("Previous policy restored");
    Ok(result)
}

struct FileData {
    src_path: String,
    src_name: String,
    dst_path: String,
    dst_name: String,
    size: usize,
}

struct PolicyBackup {
    script_path: String,
    backup_path: PathBuf,
}

#[derive(Validate)]
pub struct HttpFiles {
    tmp_dir: &'static str,
    dst_dir: String,
    create_dst_dir: bool,
    files: Vec<FileData>,
    #[validate(regex(
        path = "crate::utils::myregex::FILE_PERMISSIONS",
        message = "Invalid file permissions"
    ))]
    perms: String,
    perms_u32: u32,
    max_files: u32,
    max_file_size: usize,
    expected_files: u32,
    n_files: u32,
    ws_id: Uuid,
    ws_id_buf: String,
    policy_backup_name: Option<String>,
    accept_policy_backup_name: bool,
    crowdsec_backend: Option<String>,
    crowdsec_reset_statistics: Option<String>,
    structured_policy_progress: bool,
}

impl HttpFiles {
    pub fn restore_named_policy(
        cfg: &Config,
        script_path: &str,
        backup_name: &str,
        ws_id: Option<Uuid>,
        structured: bool,
    ) -> Result<HttpResponse> {
        let mut files = Self::new(cfg.tmp_dir, false);
        files.structured_policy_progress = structured;
        if let Some(ws_id) = ws_id {
            if ws_id.is_nil() || !cfg.ws_map.lock().unwrap().contains_key(&ws_id) {
                return Err(FwcError::WebSocketIdNotFound);
            }
            files.ws_id = ws_id;
        }

        let result = (|| {
            if !Self::valid_policy_backup_name(backup_name) {
                return Err(FwcError::BadRequest(String::from(
                    "Invalid policy backup name",
                )));
            }
            let backup =
                Self::named_policy_backup(&cfg.fwcloud_script_paths, script_path, backup_name)?;
            let phase = files.start_policy_phase(cfg, "restore");
            let restored = Self::restore_policy_script(&backup);
            files.end_policy_phase(cfg, &phase, restored.is_ok());
            restored?;
            load_restored_policy(
                |message| files.push_stream_info(cfg, message),
                || files.run_policy_command(script_path, "start", cfg, "restore_start"),
            )
        })();
        if let Err(error) = &result {
            files.push_stream_error(cfg, error.to_string());
        }
        files.finish_websocket(cfg);
        result
    }

    fn named_policy_backup(
        script_paths: &[String],
        script_path: &str,
        backup_name: &str,
    ) -> Result<PolicyBackup> {
        if !script_paths.iter().any(|path| path == script_path) {
            return Err(FwcError::BadRequest(String::from(
                "Invalid policy script path",
            )));
        }

        let backup_path = Path::new(script_path).with_file_name(backup_name);
        let metadata = fs::symlink_metadata(&backup_path)?;
        if !metadata.file_type().is_file() {
            return Err(FwcError::BadRequest(String::from("Invalid policy backup")));
        }

        Ok(PolicyBackup {
            script_path: script_path.to_owned(),
            backup_path,
        })
    }

    pub fn new(tmp_dir: &'static str, create_dst_dir: bool) -> Self {
        HttpFiles {
            tmp_dir,
            dst_dir: String::from(""),
            create_dst_dir,
            files: Vec::new(),
            perms: String::from("640"),
            perms_u32: 420,
            max_files: 1000,
            max_file_size: 10_485_760, // Ten megabytes.
            expected_files: 0,
            n_files: 0,
            ws_id: Uuid::nil(),
            ws_id_buf: String::from(""),
            policy_backup_name: None,
            accept_policy_backup_name: false,
            crowdsec_backend: None,
            crowdsec_reset_statistics: None,
            structured_policy_progress: false,
        }
    }

    pub fn with_structured_policy_progress(mut self, structured: bool) -> Self {
        self.structured_policy_progress = structured;
        self
    }

    pub async fn files_upload(&mut self, payload: Multipart) -> Result<()> {
        self.extract_multipart_data(payload).await?;
        self.check_data()?;

        self.move_tmp_files()?;

        Ok(())
    }

    pub async fn fwcloud_script(
        &mut self,
        payload: Multipart,
        cfg: &web::Data<Arc<Config>>,
        statistics: &CrowdSecFirewallBouncerStatisticsCollector,
    ) -> Result<HttpResponse> {
        let result = self.fwcloud_script_inner(payload, cfg, statistics).await;
        if let Err(error) = &result {
            self.push_stream_error(cfg, error.to_string());
        }
        self.finish_websocket(cfg);
        result
    }

    async fn fwcloud_script_inner(
        &mut self,
        payload: Multipart,
        cfg: &web::Data<Arc<Config>>,
        statistics: &CrowdSecFirewallBouncerStatisticsCollector,
    ) -> Result<HttpResponse> {
        self.expected_files = 1;
        self.accept_policy_backup_name = true;
        self.extract_multipart_data(payload).await?;
        self.check_data()?;
        self.check_crowdsec_policy_options()?;

        if let Some(name) = &self.policy_backup_name {
            if !Self::valid_policy_backup_name(name) {
                return Err(FwcError::BadRequest(String::from(
                    "Invalid policy backup name",
                )));
            }
        }

        if self.files[0].dst_name != "fwcloud.sh" {
            return Err(FwcError::NotExpectedFileName);
        }

        self.move_tmp_files()?;

        let backup_phase = self.start_policy_phase(cfg, "backup");
        self.push_policy_message(
            cfg,
            &backup_phase,
            "info",
            "Checking previous firewall script",
        );
        let backup_result = self.backup_policy_script(cfg);
        if matches!(&backup_result, Ok(Some(_))) {
            self.push_policy_message(
                cfg,
                &backup_phase,
                "info",
                "Previous firewall script backed up",
            );
        }
        self.end_policy_phase(cfg, &backup_phase, backup_result.is_ok());
        let policy_backup = backup_result?;

        // Install de FWCloud script.
        if let Err(err) =
            self.run_policy_command(&self.files[0].dst_path, "install", cfg, "install")
        {
            return self
                .recover_policy(policy_backup.as_ref(), cfg, "install", err)
                .await;
        }

        // Load policy.
        let script_path = cfg
            .fwcloud_script_paths
            .iter()
            .find(|file| Path::new(file).is_file())
            .ok_or(FwcError::Internal("Installed policy script not found"));
        let script_path = match script_path {
            Ok(script_path) => script_path,
            Err(err) => {
                return self
                    .recover_policy(policy_backup.as_ref(), cfg, "install", err)
                    .await
            }
        };

        let res: HttpResponse = match self.run_policy_command(script_path, "start", cfg, "start") {
            Ok(start_res) => start_res,
            Err(err) => {
                return self
                    .recover_policy(policy_backup.as_ref(), cfg, "start", err)
                    .await
            }
        };

        let statistics_result = if self.crowdsec_reset_statistics.as_deref() == Some("true") {
            match statistics.reset_after_policy_load() {
                Ok(()) => Some("completed"),
                Err(error) => {
                    warn!("Unable to reset CrowdSec statistics after policy load: {error}");
                    Some("failed")
                }
            }
        } else {
            None
        };

        let bouncer_result = if let Some(backend) = self.requested_crowdsec_backend() {
            let phase = self.start_policy_phase(cfg, "crowdsec_reconciliation");
            let result = async {
                let _guard = cfg.mutex.crowdsec.lock().await;
                crate::crowdsec::transitions::address::ensure_idle(cfg.data_dir).await?;
                let ws_id = (self.ws_id != Uuid::nil()).then_some(self.ws_id);
                let progress = CrowdSecProgress::for_policy(
                    cfg,
                    ws_id,
                    PolicyPhase {
                        stream_id: phase.stream_id,
                        phase_id: phase.phase_id,
                        phase: phase.phase,
                    },
                    self.structured_policy_progress,
                )?;
                let configured =
                    bouncers::reconcile_after_policy_deployment(backend, Some(&progress)).await?;
                if !configured {
                    progress.typed_message(
                        CrowdSecProgressMessageType::Warning,
                        "CrowdSec Firewall Bouncer configuration remains pending",
                    );
                }
                Ok::<bool, FwcError>(configured)
            }
            .await;
            self.end_policy_phase(cfg, &phase, matches!(result, Ok(true)));
            match result {
                Ok(true) => Some("configured"),
                Ok(false) => Some("pending"),
                Err(error) => {
                    warn!(
                        "Unable to configure CrowdSec Firewall Bouncer after policy load: {error}"
                    );
                    self.push_stream_info(cfg, "CrowdSec Firewall Bouncer configuration failed");
                    Some("failed")
                }
            }
        } else {
            None
        };

        if let Some(body) =
            self.policy_success_body(policy_backup.as_ref(), statistics_result, bouncer_result)
        {
            return Ok(HttpResponse::Ok().json(body));
        }

        Ok(res)
    }

    fn policy_success_body(
        &self,
        backup: Option<&PolicyBackup>,
        statistics_result: Option<&str>,
        bouncer_result: Option<&str>,
    ) -> Option<serde_json::Value> {
        let mut body = serde_json::Map::new();
        if let Some(backup_name) = &self.policy_backup_name {
            body.insert(
                "backup_name".into(),
                serde_json::json!(backup.map(|_| backup_name)),
            );
            body.insert(
                "script_path".into(),
                serde_json::json!(backup.map(|item| &item.script_path)),
            );
            body.insert("recovery_status".into(), serde_json::json!("not_needed"));
        }
        if statistics_result.is_some() || bouncer_result.is_some() {
            let mut crowdsec = serde_json::Map::new();
            if let Some(result) = statistics_result {
                crowdsec.insert("statistics_reset".into(), serde_json::json!(result));
            }
            if let Some(result) = bouncer_result {
                crowdsec.insert("bouncer_configuration".into(), serde_json::json!(result));
            }
            body.insert("crowdsec".into(), serde_json::Value::Object(crowdsec));
        }
        (!body.is_empty()).then_some(serde_json::Value::Object(body))
    }

    pub(crate) fn valid_policy_backup_name(name: &str) -> bool {
        name.len() == 25
            && name.starts_with("fwcloud-")
            && name.ends_with(".sh")
            && name.as_bytes()[8..22].iter().all(u8::is_ascii_digit)
    }

    fn check_crowdsec_policy_options(&self) -> Result<()> {
        match self.crowdsec_backend.as_deref() {
            None => {}
            Some("iptables" | "nftables") => {}
            Some(_) => {
                return Err(FwcError::BadRequest(String::from(
                    "Invalid CrowdSec Firewall Bouncer backend",
                )));
            }
        }
        match self.crowdsec_reset_statistics.as_deref() {
            None | Some("false" | "true") => Ok(()),
            Some(_) => Err(FwcError::BadRequest(String::from(
                "Invalid CrowdSec statistics reset option",
            ))),
        }
    }

    fn requested_crowdsec_backend(&self) -> Option<CrowdSecFirewallBackend> {
        match self.crowdsec_backend.as_deref() {
            Some("iptables") => Some(CrowdSecFirewallBackend::Iptables),
            Some("nftables") => Some(CrowdSecFirewallBackend::Nftables),
            _ => None,
        }
    }

    fn backup_policy_script(&self, cfg: &Config) -> Result<Option<PolicyBackup>> {
        let backup_name = self
            .policy_backup_name
            .clone()
            .unwrap_or_else(|| format!("fwcloud-{}.sh", Local::now().format("%Y%m%d%H%M%S")));

        Self::backup_policy_script_from_paths(&cfg.fwcloud_script_paths, &backup_name)
    }

    fn backup_policy_script_from_paths(
        script_paths: &[String],
        backup_name: &str,
    ) -> Result<Option<PolicyBackup>> {
        for file in script_paths.iter() {
            let script_path = Path::new(file);
            if !script_path.is_file() {
                continue;
            }

            let backup_path = script_path.with_file_name(backup_name);
            if backup_path.exists() {
                return Err(FwcError::Internal("Policy backup file already exists"));
            }

            fs::rename(script_path, &backup_path)?;

            return Ok(Some(PolicyBackup {
                script_path: file.clone(),
                backup_path,
            }));
        }

        Ok(None)
    }

    async fn recover_policy(
        &self,
        policy_backup: Option<&PolicyBackup>,
        cfg: &Config,
        failed_action: &str,
        original_error: FwcError,
    ) -> Result<HttpResponse> {
        let policy_backup = match policy_backup {
            Some(policy_backup) => policy_backup,
            None => {
                self.push_stream_error(
                    cfg,
                    format!(
                        "ERROR: Policy {failed_action} failed and no previous policy is available"
                    ),
                );
                return self.policy_failure(original_error, "unavailable");
            }
        };

        self.push_stream_error(
            cfg,
            format!("ERROR: Policy {failed_action} failed. Restoring previous policy"),
        );

        tokio::time::sleep(std::time::Duration::from_secs(1)).await;

        let recovery_result: Result<()> = (|| {
            let phase = self.start_policy_phase(cfg, "restore");
            let restored = Self::restore_policy_script(policy_backup);
            self.end_policy_phase(cfg, &phase, restored.is_ok());
            restored?;
            load_restored_policy(
                |message| self.push_stream_info(cfg, message),
                || {
                    self.run_policy_command(
                        &policy_backup.script_path,
                        "start",
                        cfg,
                        "restore_start",
                    )
                },
            )?;

            Ok(())
        })();

        match recovery_result {
            Ok(()) => self.policy_failure(original_error, "restored"),
            Err(err) => {
                error!("Policy recovery failed: {}", err);
                self.push_stream_error(cfg, format!("ERROR: Policy recovery failed: {err}"));
                self.policy_failure(err, "failed")
            }
        }
    }

    fn policy_failure(&self, error: FwcError, recovery_status: &str) -> Result<HttpResponse> {
        Ok(HttpResponse::InternalServerError().json(serde_json::json!({
            "message": error.to_string(),
            "recovery_status": recovery_status,
        })))
    }

    fn restore_policy_script(policy_backup: &PolicyBackup) -> Result<()> {
        let script_path = Path::new(&policy_backup.script_path);
        if script_path.is_file() {
            fs::remove_file(script_path)?;
        }
        fs::rename(&policy_backup.backup_path, script_path)?;

        Ok(())
    }

    fn push_policy_frame(&self, cfg: &Config, frame: String) {
        if self.ws_id == Uuid::nil() {
            return;
        }
        let ws_data = cfg.ws_map.lock().unwrap().get(&self.ws_id).cloned();
        if let Some(ws_data) = ws_data {
            ws_data.lock().unwrap().lines.push(frame);
        }
    }

    fn start_policy_phase(&self, cfg: &Config, name: &'static str) -> PolicyPhase {
        let phase = PolicyPhase {
            stream_id: self.ws_id,
            phase_id: Uuid::new_v4(),
            phase: name,
        };
        if self.structured_policy_progress {
            self.push_policy_frame(cfg, phase.frame("phase_start", None, None));
        }
        phase
    }

    fn end_policy_phase(&self, cfg: &Config, phase: &PolicyPhase, success: bool) {
        let status = if success { "success" } else { "failed" };
        if self.structured_policy_progress {
            self.push_policy_frame(cfg, phase.frame("phase_end", None, Some(status)));
        }
    }

    fn push_policy_message(&self, cfg: &Config, phase: &PolicyPhase, kind: &str, message: &str) {
        if self.structured_policy_progress {
            self.push_policy_frame(cfg, phase.frame(kind, Some(message), None));
        } else {
            self.push_stream_message(cfg, kind, message);
        }
    }

    fn push_stream_message(&self, cfg: &Config, kind: &str, message: &str) {
        if !self.structured_policy_progress {
            self.push_policy_frame(cfg, message.to_owned());
            return;
        }
        self.push_policy_frame(
            cfg,
            serde_json::json!({
                "fwcloud_policy_progress": true, "stream_id": self.ws_id,
                "kind": kind, "message": message,
            })
            .to_string(),
        );
    }

    fn push_stream_info(&self, cfg: &Config, message: &str) {
        self.push_stream_message(cfg, "info", message);
    }

    fn push_stream_error(&self, cfg: &Config, message: String) {
        self.push_stream_message(cfg, "error", &message);
    }

    fn finish_websocket(&self, cfg: &Config) {
        if self.ws_id == Uuid::nil() {
            return;
        }

        debug!("Locking ws map mutex (thread id: {})", thread_id::get());
        let ws_data = cfg.ws_map.lock().unwrap().get(&self.ws_id).cloned();
        debug!("Releasing ws map mutex (thread id: {})", thread_id::get());

        if let Some(ws_data) = ws_data {
            debug!("Locking ws data mutex (thread id: {})", thread_id::get());
            complete_policy_stream(&ws_data, self.ws_id, self.structured_policy_progress);
            debug!("Releasing ws data mutex (thread id: {})", thread_id::get());
        }

        self.remove_websocket(cfg);
    }

    fn remove_websocket(&self, cfg: &Config) {
        debug!("Locking ws map mutex (thread id: {})", thread_id::get());
        cfg.ws_map.lock().unwrap().remove(&self.ws_id);
        debug!("Releasing ws map mutex (thread id: {})", thread_id::get());
    }

    fn run_policy_command(
        &self,
        script_path: &str,
        action: &str,
        cfg: &Config,
        phase_name: &'static str,
    ) -> Result<HttpResponse> {
        if self.ws_id == Uuid::nil() {
            return run_cmd("sh", &[script_path, action]);
        }

        let ws_data: Arc<Mutex<WsData>>;
        {
            debug!("Locking ws map mutex (thread id: {})", thread_id::get());
            let ws_map = cfg.ws_map.lock().unwrap();
            ws_data = ws_map
                .get(&self.ws_id)
                .ok_or(FwcError::WebSocketIdNotFound)?
                .clone();
            debug!("Releasing ws map mutex (thread id: {})", thread_id::get());
        }

        let phase = self.start_policy_phase(cfg, phase_name);
        let result = if self.structured_policy_progress {
            run_policy_cmd_ws("sh", &[script_path, action], &ws_data, &phase)
        } else {
            run_cmd_ws("sh", &[script_path, action], &ws_data, false)
        };
        self.end_policy_phase(cfg, &phase, result.is_ok());
        result
    }

    async fn extract_multipart_data(&mut self, mut payload: Multipart) -> Result<()> {
        // iterate over multipart stream
        while let Ok(Some(mut field)) = payload.try_next().await {
            let content_type = field.content_disposition();

            let filename = sanitize_filename::sanitize(
                content_type.expect("filename").get_filename().unwrap_or(""),
            );
            if filename.is_empty() {
                let name = content_type
                    .expect("filename")
                    .get_name()
                    .unwrap_or("")
                    .to_string();
                self.extract_field_data(field, name).await?;
                continue;
            }

            // Parameter for destination dir (dst_dir) must go before any file contents in the
            // multipart stream.
            if self.dst_dir.is_empty() {
                return Err(FwcError::DstDirFirst);
            }

            // Apply controls over the amount of files before getting the next file.
            self.n_files += 1;
            if self.max_files > 0 && self.n_files > self.max_files {
                return Err(FwcError::TooManyFiles);
            }
            if self.expected_files > 0 && self.n_files > self.expected_files {
                return Err(FwcError::MoreFilesThanExpected);
            }

            let random_file_name = Uuid::new_v4();
            let mut file_data = FileData {
                src_path: format!("{}/{}.tmp", self.tmp_dir, random_file_name),
                src_name: format!("{random_file_name}.tmp"),
                dst_path: format!("{}/{}", self.dst_dir, filename),
                dst_name: filename,
                size: 0,
            };

            // File::create is blocking operation, use threadpool
            let file_path = file_data.src_path.clone();
            let mut f = web::block(|| std::fs::File::create(file_path))
                .await?
                .unwrap();

            // Field in turn is stream of *Bytes* object
            while let Some(chunk) = field.next().await {
                let data = chunk.unwrap();

                // File size control.
                file_data.size += data.len();
                if self.max_file_size > 0 && file_data.size > self.max_file_size {
                    return Err(FwcError::TooBigFile);
                }

                // filesystem operations are blocking, we have to use threadpool
                f = web::block(move || f.write_all(&data).map(|_| f))
                    .await?
                    .unwrap();
            }

            self.files.push(file_data);
        }

        Ok(())
    }

    async fn extract_field_data(&mut self, mut field: Field, name: String) -> Result<()> {
        // We only accept these NO file parameter in the multipart stream and it must be the destination directory.
        let buf: &mut String = if name == "dst_dir" {
            &mut self.dst_dir
        } else if name == "perms" {
            self.perms.clear();
            &mut self.perms
        } else if name == "ws_id" {
            &mut self.ws_id_buf
        } else if name == "backup_name" && self.accept_policy_backup_name {
            self.policy_backup_name.get_or_insert_with(String::new)
        } else if name == "crowdsec_backend" && self.accept_policy_backup_name {
            self.crowdsec_backend.get_or_insert_with(String::new)
        } else if name == "crowdsec_reset_statistics" && self.accept_policy_backup_name {
            self.crowdsec_reset_statistics
                .get_or_insert_with(String::new)
        } else {
            return Err(FwcError::NotAllowedParameter);
        };

        // Field in turn is stream of *Bytes* object
        while let Some(chunk) = field.next().await {
            let data = chunk.unwrap();
            for byte in data {
                buf.push(byte as char);
            }
        }

        // Verify that destination directory exists.
        // The parameter dst_dir must go before any file into the multipart stream.
        // If the destination directory doesn't exists we will response with error before processing the files
        // data.
        if name == "dst_dir" && !Path::new(&self.dst_dir).is_dir() {
            // If destination directory doesn't exists.
            if self.create_dst_dir {
                // Create the destination directory if it doesn't exists.
                fs::create_dir_all(&self.dst_dir)?;
            } else {
                return Err(FwcError::DirNotFound);
            }
        }

        // If we receive a WebSocket id verify that it is a valid one.
        if name == "ws_id" {
            match Uuid::parse_str(&self.ws_id_buf) {
                Ok(id) => self.ws_id = id,
                Err(_e) => return Err(FwcError::WebSocketIdBad),
            }
        }

        Ok(())
    }

    fn move_tmp_files(&mut self) -> Result<()> {
        for file_data in self.files.iter() {
            fs::copy(&file_data.src_path, &file_data.dst_path)?;
            fs::remove_file(&file_data.src_path)?;

            let mut perms = fs::metadata(&file_data.dst_path)?.permissions();
            perms.set_mode(self.perms_u32);
            fs::set_permissions(&file_data.dst_path, perms)?;
        }

        Ok(())
    }

    fn check_data(&mut self) -> Result<()> {
        // Validate data using the Validator crate and the marco annotations over struct fields.
        self.validate()?;

        // Destination directory parameter is mandatory.
        if self.dst_dir.is_empty() {
            return Err(FwcError::Internal(
                "Destination directory parameter not found in multipart/form-data stream",
            ));
        }

        if self.files.is_empty() {
            return Err(FwcError::AtLeastOneFile);
        }

        if self.n_files < self.expected_files {
            return Err(FwcError::LessFilesThanExpected);
        }

        self.perms_to_u32();

        Ok(())
    }

    fn perms_to_u32(&mut self) {
        let d0 = (self.perms.as_bytes()[0] as u32) - 48;
        let d1 = (self.perms.as_bytes()[1] as u32) - 48;
        let d2 = (self.perms.as_bytes()[2] as u32) - 48;

        self.perms_u32 = (d0 * 64) + (d1 * 8) + d2;
    }
}

// Make sure that temporary files are removed after the HttpFiles object instance goes out of scope.
impl Drop for HttpFiles {
    fn drop(&mut self) {
        for file_data in self.files.iter() {
            let src = format!("{}/{}", self.tmp_dir, file_data.src_name);

            // Ignore the Result enum returned by the remove_file method.
            let _ = fs::remove_file(&src);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::utils::ws::FwcAgentWs;
    use std::cell::RefCell;
    use std::path::PathBuf;

    #[test]
    fn recovery_messages_surround_successful_loading() {
        let events = RefCell::new(Vec::new());
        load_restored_policy(
            |message| events.borrow_mut().push(message.to_string()),
            || {
                events.borrow_mut().push(String::from("load"));
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(
            events.into_inner(),
            [
                "Restoring previous firewall policy",
                "load",
                "Previous policy restored"
            ]
        );
    }

    #[test]
    fn recovery_failure_does_not_report_a_restored_policy() {
        let events = RefCell::new(Vec::new());
        let result = load_restored_policy(
            |message| events.borrow_mut().push(message.to_string()),
            || {
                events.borrow_mut().push(String::from("load"));
                Err::<(), _>(FwcError::CmdExitStatusNotZero)
            },
        );
        assert!(matches!(result, Err(FwcError::CmdExitStatusNotZero)));
        assert_eq!(
            events.into_inner(),
            ["Restoring previous firewall policy", "load"]
        );
    }

    #[test]
    fn policy_stream_finishes_once_after_pending_output() {
        let stream_id = Uuid::new_v4();
        let data = Arc::new(Mutex::new(WsData {
            created_at: std::time::SystemTime::now(),
            lines: vec![String::from("pending output")],
            finished: false,
        }));
        complete_policy_stream(&data, stream_id, true);
        complete_policy_stream(&data, stream_id, true);
        let data = data.lock().unwrap();
        assert!(data.finished);
        assert_eq!(data.lines.len(), 2);
        assert_eq!(data.lines[0], "pending output");
        let frame: serde_json::Value = serde_json::from_str(&data.lines[1]).unwrap();
        assert_eq!(frame["kind"], "stream_end");
        assert_eq!(frame["stream_id"], stream_id.to_string());
    }

    #[test]
    fn legacy_stream_finishes_without_structured_frame() {
        let data = Arc::new(Mutex::new(WsData {
            created_at: std::time::SystemTime::now(),
            lines: vec![String::from("output")],
            finished: false,
        }));
        complete_policy_stream(&data, Uuid::new_v4(), false);
        let data = data.lock().unwrap();
        assert!(data.finished);
        assert_eq!(data.lines, vec!["output"]);
    }

    #[test]
    fn legacy_progress_messages_are_plain_text() {
        let cfg = Config::policy_test_config(vec![]);
        let ws = FwcAgentWs::new(cfg.ws_map.clone());
        let mut files = HttpFiles::new(cfg.tmp_dir, false);
        files.ws_id = ws.get_id();
        let phase = files.start_policy_phase(&cfg, "backup");
        files.push_policy_message(&cfg, &phase, "info", "Checking previous firewall script");
        files.push_stream_error(&cfg, String::from("ERROR: Policy start failed"));
        files.end_policy_phase(&cfg, &phase, false);
        files.finish_websocket(&cfg);
        let data = ws.data.lock().unwrap();
        assert!(data.finished);
        assert_eq!(
            data.lines,
            [
                "Checking previous firewall script",
                "ERROR: Policy start failed"
            ]
        );
    }

    #[test]
    fn recovery_messages_have_no_final_period_in_both_protocols() {
        for structured in [false, true] {
            let tmp_dir = create_tmp_dir();
            let script_path = tmp_dir.join("fwcloud.sh").to_string_lossy().to_string();
            fs::write(
                tmp_dir.join("fwcloud-20261116153045.sh"),
                "#!/bin/sh\nprintf 'script output.'\n",
            )
            .unwrap();
            let cfg = Config::policy_test_config(vec![script_path.clone()]);
            let ws = FwcAgentWs::new(cfg.ws_map.clone());
            HttpFiles::restore_named_policy(
                &cfg,
                &script_path,
                "fwcloud-20261116153045.sh",
                Some(ws.get_id()),
                structured,
            )
            .unwrap();
            let data = ws.data.lock().unwrap();
            for expected in [
                "Restoring previous firewall policy",
                "Previous policy restored",
            ] {
                assert!(data.lines.iter().any(|line| if structured {
                    serde_json::from_str::<serde_json::Value>(line)
                        .ok()
                        .is_some_and(|frame| {
                            frame["message"] == expected && frame["kind"] == "info"
                        })
                } else {
                    line == expected
                }));
            }
            assert!(data.lines.iter().any(|line| if structured {
                serde_json::from_str::<serde_json::Value>(line)
                    .ok()
                    .is_some_and(|frame| {
                        frame["kind"] == "output" && frame["message"] == "script output."
                    })
            } else {
                line == "script output."
            }));
            fs::remove_dir_all(tmp_dir).unwrap();
        }
    }

    #[test]
    fn legacy_recovery_sends_plain_output_and_legacy_messages() {
        let tmp_dir = create_tmp_dir();
        let script_path = tmp_dir.join("fwcloud.sh").to_string_lossy().to_string();
        fs::write(
            tmp_dir.join("fwcloud-20261116153045.sh"),
            "#!/bin/sh\nprintf 'last line'\n",
        )
        .unwrap();
        let cfg = Config::policy_test_config(vec![script_path.clone()]);
        let ws = FwcAgentWs::new(cfg.ws_map.clone());
        HttpFiles::restore_named_policy(
            &cfg,
            &script_path,
            "fwcloud-20261116153045.sh",
            Some(ws.get_id()),
            false,
        )
        .unwrap();
        let data = ws.data.lock().unwrap();
        assert!(data.finished);
        assert!(data.lines.iter().any(|line| line == "last line"));
        assert!(data
            .lines
            .iter()
            .any(|line| line == "Restoring previous firewall policy"));
        assert!(data
            .lines
            .iter()
            .any(|line| line == "Previous policy restored"));
        assert!(!data
            .lines
            .iter()
            .any(|line| line.contains("fwcloud_agent_progress")));
        assert!(!data
            .lines
            .iter()
            .any(|line| line.contains("fwcloud_policy_progress")));
        fs::remove_dir_all(tmp_dir).unwrap();
    }

    fn create_tmp_dir() -> PathBuf {
        let path =
            std::env::temp_dir().join(format!("fwcloud-agent-http-files-{}", Uuid::new_v4()));
        fs::create_dir_all(&path).unwrap();

        path
    }

    #[test]
    fn missing_backup_ends_the_associated_stream_with_an_error() {
        let tmp_dir = create_tmp_dir();
        let script_path = tmp_dir.join("fwcloud.sh").to_string_lossy().to_string();
        let cfg = Config::policy_test_config(vec![script_path.clone()]);
        let ws = FwcAgentWs::new(cfg.ws_map.clone());
        let ws_id = ws.get_id();
        let result = HttpFiles::restore_named_policy(
            &cfg,
            &script_path,
            "fwcloud-20261116153045.sh",
            Some(ws_id),
            true,
        );
        assert!(result.is_err());
        let data = ws.data.lock().unwrap();
        let frames: Vec<serde_json::Value> = data
            .lines
            .iter()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        assert!(data.finished);
        assert_eq!(frames.len(), 2);
        assert_eq!(frames[0]["kind"], "error");
        assert_eq!(frames[1]["kind"], "stream_end");
        assert!(!cfg.ws_map.lock().unwrap().contains_key(&ws_id));
        fs::remove_dir_all(tmp_dir).unwrap();
    }

    #[test]
    fn recovery_can_finish_after_websocket_actor_is_dropped() {
        let tmp_dir = create_tmp_dir();
        let script_path = tmp_dir.join("fwcloud.sh").to_string_lossy().to_string();
        fs::write(
            tmp_dir.join("fwcloud-20261116153045.sh"),
            "#!/bin/sh\necho restored\n",
        )
        .unwrap();
        let cfg = Config::policy_test_config(vec![script_path.clone()]);
        let ws = FwcAgentWs::new(cfg.ws_map.clone());
        let ws_id = ws.get_id();
        let data = ws.data.clone();
        drop(ws);
        let result = HttpFiles::restore_named_policy(
            &cfg,
            &script_path,
            "fwcloud-20261116153045.sh",
            Some(ws_id),
            true,
        );
        assert!(result.is_ok());
        let data = data.lock().unwrap();
        assert!(data.finished);
        let last: serde_json::Value = serde_json::from_str(data.lines.last().unwrap()).unwrap();
        assert_eq!(last["kind"], "stream_end");
        assert!(!cfg.ws_map.lock().unwrap().contains_key(&ws_id));
        fs::remove_dir_all(tmp_dir).unwrap();
    }

    #[test]
    fn concurrent_recoveries_keep_streams_separate() {
        let tmp_dir = create_tmp_dir();
        let directories: Vec<_> = ["first", "second"]
            .iter()
            .map(|name| {
                let dir = tmp_dir.join(name);
                fs::create_dir(&dir).unwrap();
                fs::write(
                    dir.join("fwcloud-20261116153045.sh"),
                    format!("#!/bin/sh\necho {name}\n"),
                )
                .unwrap();
                dir
            })
            .collect();
        let paths: Vec<String> = directories
            .iter()
            .map(|dir| dir.join("fwcloud.sh").to_string_lossy().to_string())
            .collect();
        let cfg = Arc::new(Config::policy_test_config(paths.clone()));
        let sockets: Vec<_> = paths
            .iter()
            .map(|_| FwcAgentWs::new(cfg.ws_map.clone()))
            .collect();
        let handles: Vec<_> = paths
            .into_iter()
            .zip(sockets.iter())
            .map(|(path, ws)| {
                let cfg = cfg.clone();
                let id = ws.get_id();
                std::thread::spawn(move || {
                    HttpFiles::restore_named_policy(
                        &cfg,
                        &path,
                        "fwcloud-20261116153045.sh",
                        Some(id),
                        true,
                    )
                    .is_ok()
                })
            })
            .collect();
        for handle in handles {
            assert!(handle.join().unwrap());
        }
        for (index, ws) in sockets.iter().enumerate() {
            let data = ws.data.lock().unwrap();
            assert!(data.finished);
            let frames: Vec<serde_json::Value> = data
                .lines
                .iter()
                .map(|line| serde_json::from_str(line).unwrap())
                .collect();
            assert!(frames
                .iter()
                .all(|frame| frame["stream_id"] == ws.get_id().to_string()));
            assert!(frames
                .iter()
                .any(|frame| frame["kind"] == "output"
                    && frame["message"] == ["first", "second"][index]));
            assert_eq!(frames.last().unwrap()["kind"], "stream_end");
        }
        fs::remove_dir_all(tmp_dir).unwrap();
    }

    #[test]
    fn unix_permissions_to_u32() {
        let mut item = HttpFiles::new("", false);

        item.perms = String::from("777");
        item.perms_to_u32();
        assert_eq!(item.perms_u32, 511);

        item.perms = String::from("644");
        item.perms_to_u32();
        assert_eq!(item.perms_u32, 420);

        item.perms = String::from("650");
        item.perms_to_u32();
        assert_eq!(item.perms_u32, 424);
    }

    #[test]
    fn policy_backup_name_requires_timestamped_basename() {
        assert!(HttpFiles::valid_policy_backup_name(
            "fwcloud-20261116153045.sh"
        ));
        assert!(!HttpFiles::valid_policy_backup_name(
            "../fwcloud-20261116153045.sh"
        ));
        assert!(!HttpFiles::valid_policy_backup_name(
            "fwcloud-2026111615304x.sh"
        ));
        assert!(!HttpFiles::valid_policy_backup_name(""));
    }

    #[test]
    fn policy_success_body_preserves_legacy_and_reports_requested_results() {
        let mut files = HttpFiles::new("", false);
        assert!(files.policy_success_body(None, None, None).is_none());

        let body = files
            .policy_success_body(None, Some("failed"), Some("pending"))
            .unwrap();
        assert_eq!(body["crowdsec"]["statistics_reset"], "failed");
        assert_eq!(body["crowdsec"]["bouncer_configuration"], "pending");
        assert!(body.get("backup_name").is_none());

        files.policy_backup_name = Some(String::from("fwcloud-20261116153045.sh"));
        let body = files
            .policy_success_body(None, None, Some("configured"))
            .unwrap();
        assert!(body["backup_name"].is_null());
        assert!(body["script_path"].is_null());
        assert_eq!(body["recovery_status"], "not_needed");
        assert_eq!(body["crowdsec"]["bouncer_configuration"], "configured");
        assert!(body["crowdsec"].get("statistics_reset").is_none());
    }

    #[test]
    fn crowdsec_policy_contract_covers_deployment_cases() {
        for (backend, statistics) in [
            (None, None),
            (None, Some("true")),
            (Some("nftables"), Some("true")),
            (Some("iptables"), Some("true")),
        ] {
            let mut files = HttpFiles::new("", false);
            files.crowdsec_backend = backend.map(str::to_owned);
            files.crowdsec_reset_statistics = statistics.map(str::to_owned);
            assert!(files.check_crowdsec_policy_options().is_ok());
            assert_eq!(
                files.requested_crowdsec_backend().is_some(),
                backend.is_some()
            );
        }
    }

    #[test]
    fn policy_success_body_keeps_backup_for_all_crowdsec_outcomes() {
        let mut files = HttpFiles::new("", false);
        files.policy_backup_name = Some(String::from("fwcloud-20261116153045.sh"));
        let backup = PolicyBackup {
            script_path: String::from("/tmp/fwcloud.sh"),
            backup_path: PathBuf::from("/tmp/fwcloud-20261116153045.sh"),
        };
        for statistics in ["completed", "failed"] {
            for bouncer in ["configured", "pending", "failed"] {
                let body = files
                    .policy_success_body(Some(&backup), Some(statistics), Some(bouncer))
                    .unwrap();
                assert_eq!(body["backup_name"], "fwcloud-20261116153045.sh");
                assert_eq!(body["script_path"], "/tmp/fwcloud.sh");
                assert_eq!(body["recovery_status"], "not_needed");
                assert_eq!(body["crowdsec"]["statistics_reset"], statistics);
                assert_eq!(body["crowdsec"]["bouncer_configuration"], bouncer);
            }
        }
    }

    #[test]
    fn crowdsec_policy_options_validate_requests() {
        let mut files = HttpFiles::new("", false);
        assert!(files.check_crowdsec_policy_options().is_ok());
        files.crowdsec_reset_statistics = Some(String::from("false"));
        assert!(files.check_crowdsec_policy_options().is_ok());
        files.crowdsec_reset_statistics = Some(String::from("true"));
        assert!(files.check_crowdsec_policy_options().is_ok());
        files.crowdsec_reset_statistics = Some(String::from("invalid"));
        assert!(files.check_crowdsec_policy_options().is_err());
        files.crowdsec_reset_statistics = None;
        for backend in ["iptables", "nftables"] {
            files.crowdsec_backend = Some(String::from(backend));
            assert!(files.check_crowdsec_policy_options().is_ok());
            assert!(files.requested_crowdsec_backend().is_some());
        }
        files.crowdsec_backend = Some(String::from("invalid"));
        assert!(files.check_crowdsec_policy_options().is_err());
    }

    #[test]
    fn coordinated_installation_failure_remains_an_error_response() {
        let mut files = HttpFiles::new("", false);
        files.policy_backup_name = Some(String::from("fwcloud-20261116153045.sh"));
        let response = files
            .policy_failure(FwcError::CmdExitStatusNotZero, "restored")
            .unwrap();
        assert_eq!(
            response.status(),
            actix_web::http::StatusCode::INTERNAL_SERVER_ERROR
        );
    }

    #[actix_web::test]
    async fn individual_installation_failure_reports_recovery_status() {
        let files = HttpFiles::new("", false);
        for status in ["restored", "failed", "unavailable"] {
            let response = files
                .policy_failure(FwcError::CmdExitStatusNotZero, status)
                .unwrap();
            assert_eq!(
                response.status(),
                actix_web::http::StatusCode::INTERNAL_SERVER_ERROR
            );
            let body = actix_web::body::to_bytes(response.into_body())
                .await
                .unwrap();
            let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(json["recovery_status"], status);
        }
    }

    #[test]
    fn policy_backup_renames_existing_script() {
        let tmp_dir = create_tmp_dir();
        let script_path = tmp_dir.join("fwcloud.sh");
        let backup_path = tmp_dir.join("fwcloud-20261116153045.sh");
        fs::write(&script_path, "previous policy").unwrap();

        let backup = HttpFiles::backup_policy_script_from_paths(
            &[script_path.to_string_lossy().to_string()],
            "fwcloud-20261116153045.sh",
        )
        .unwrap()
        .unwrap();

        assert_eq!(backup.script_path, script_path.to_string_lossy());
        assert_eq!(backup.backup_path, backup_path);
        assert!(!script_path.exists());
        assert_eq!(fs::read_to_string(&backup_path).unwrap(), "previous policy");

        fs::remove_dir_all(tmp_dir).unwrap();
    }

    #[test]
    fn policy_backup_skips_first_installation() {
        let tmp_dir = create_tmp_dir();
        let script_path = tmp_dir.join("fwcloud.sh");

        let backup = HttpFiles::backup_policy_script_from_paths(
            &[script_path.to_string_lossy().to_string()],
            "fwcloud-20261116153045.sh",
        )
        .unwrap();

        assert!(backup.is_none());

        fs::remove_dir_all(tmp_dir).unwrap();
    }

    #[test]
    fn policy_backup_does_not_overwrite_existing_backup() {
        let tmp_dir = create_tmp_dir();
        let script_path = tmp_dir.join("fwcloud.sh");
        let backup_path = tmp_dir.join("fwcloud-20261116153045.sh");
        fs::write(&script_path, "previous policy").unwrap();
        fs::write(&backup_path, "existing backup").unwrap();

        let result = HttpFiles::backup_policy_script_from_paths(
            &[script_path.to_string_lossy().to_string()],
            "fwcloud-20261116153045.sh",
        );

        assert!(matches!(
            result,
            Err(FwcError::Internal("Policy backup file already exists"))
        ));
        assert_eq!(fs::read_to_string(&script_path).unwrap(), "previous policy");
        assert_eq!(fs::read_to_string(&backup_path).unwrap(), "existing backup");

        fs::remove_dir_all(tmp_dir).unwrap();
    }

    #[test]
    fn policy_restore_replaces_failed_script() {
        let tmp_dir = create_tmp_dir();
        let script_path = tmp_dir.join("fwcloud.sh");
        let backup_path = tmp_dir.join("fwcloud-20261116153045.sh");
        fs::write(&script_path, "failed policy").unwrap();
        fs::write(&backup_path, "previous policy").unwrap();
        let policy_backup = PolicyBackup {
            script_path: script_path.to_string_lossy().to_string(),
            backup_path: backup_path.clone(),
        };

        HttpFiles::restore_policy_script(&policy_backup).unwrap();

        assert!(!backup_path.exists());
        assert_eq!(fs::read_to_string(&script_path).unwrap(), "previous policy");

        fs::remove_dir_all(tmp_dir).unwrap();
    }

    #[test]
    fn named_policy_backup_requires_configured_path_and_regular_file() {
        let tmp_dir = create_tmp_dir();
        let script_path = tmp_dir.join("fwcloud.sh");
        let script = script_path.to_string_lossy().to_string();
        let backup_name = "fwcloud-20261116153045.sh";
        let backup_path = tmp_dir.join(backup_name);
        fs::write(&backup_path, "previous policy").unwrap();

        assert!(HttpFiles::named_policy_backup(&[], &script, backup_name).is_err());
        assert!(HttpFiles::named_policy_backup(&[script.clone()], &script, backup_name).is_ok());
        fs::remove_file(&backup_path).unwrap();
        assert!(HttpFiles::named_policy_backup(&[script.clone()], &script, backup_name).is_err());
        std::os::unix::fs::symlink(&script_path, &backup_path).unwrap();
        assert!(HttpFiles::named_policy_backup(&[script.clone()], &script, backup_name).is_err());

        fs::remove_dir_all(tmp_dir).unwrap();
    }
}
