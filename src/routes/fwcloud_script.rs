/*
    Copyright 2022 SOLTECSIS SOLUCIONES TECNOLOGICAS, SLU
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

use actix_multipart::Multipart;
use actix_web::{delete, get, post, web, HttpRequest, HttpResponse};
use chrono::NaiveDateTime;
use futures::StreamExt;
use log::debug;
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fs;
use std::io;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::process::Command;
use std::sync::Arc;

use crate::config::Config;
use crate::utils::http_files::HttpFiles;
use crate::workers::crowdsec_firewall_bouncer_statistics::CrowdSecFirewallBouncerStatisticsCollector;

use crate::errors::{FwcError, Result};

const TEMPORARY_POLICY_NAME: &str = "fwcloud-not-installed.sh";

#[derive(Serialize)]
pub struct TemporaryPolicyResponse {
    pub path: String,
}

fn write_temporary_policy(
    script_paths: &[String],
    script_bytes: &[u8],
) -> Result<std::path::PathBuf> {
    let active = script_paths
        .iter()
        .map(Path::new)
        .find(|path| path.is_file())
        .ok_or_else(|| FwcError::BadRequest(String::from("Installed policy script not found")))?;
    let directory = active
        .parent()
        .ok_or(FwcError::Internal("Invalid installed policy script path"))?
        .canonicalize()?;
    let destination = directory.join(TEMPORARY_POLICY_NAME);

    for script_path in script_paths {
        let path = Path::new(script_path);
        if let Some(parent) = path.parent() {
            if parent.canonicalize().ok().as_deref() == Some(directory.as_path())
                && path.file_name() == destination.file_name()
            {
                return Err(FwcError::BadRequest(String::from(
                    "Temporary policy path is active",
                )));
            }
        }
        if destination.exists() && path.canonicalize().ok() == destination.canonicalize().ok() {
            return Err(FwcError::BadRequest(String::from(
                "Temporary policy path is active",
            )));
        }
    }

    match fs::symlink_metadata(&destination) {
        Ok(metadata) if !metadata.file_type().is_file() => {
            return Err(FwcError::BadRequest(String::from(
                "Invalid temporary policy file",
            )));
        }
        Ok(_) => {}
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
    }

    if destination.exists() {
        fs::remove_file(&destination)?;
    }
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&destination)?;
    file.write_all(script_bytes)?;
    Ok(destination)
}

#[post("/fwcloud_script/temporary")]
async fn upload_temporary(
    mut payload: web::Payload,
    cfg: web::Data<Arc<Config>>,
) -> Result<HttpResponse> {
    let mut script_bytes = Vec::new();
    while let Some(chunk) = payload.next().await {
        let chunk = chunk.map_err(|error| FwcError::BadRequest(error.to_string()))?;
        script_bytes.extend_from_slice(&chunk);
    }
    if script_bytes.is_empty() {
        return Err(FwcError::AtLeastOneFile);
    }

    let path;
    // Mutex scope start.
    {
        debug!("Locking script mutex (thread id: {})", thread_id::get());
        let mutex = Arc::clone(&cfg.mutex.fwcloud_script);
        let _mutex_data = mutex.lock().await;
        debug!("Script mutex locked (thread id: {})", thread_id::get());
        path = write_temporary_policy(&cfg.fwcloud_script_paths, &script_bytes)?;
        debug!("Releasing script mutex (thread id: {})", thread_id::get());
    } // End of mutex scope.
    Ok(HttpResponse::Ok().json(TemporaryPolicyResponse {
        path: path.to_string_lossy().to_string(),
    }))
}

#[derive(Serialize)]
pub struct PolicyScriptBackup {
    pub path: String,
    pub compilation_date: String,
    pub installation_date: String,
}

#[derive(Deserialize)]
pub struct PolicyScriptContentRequest {
    pub file: String,
}

#[derive(Serialize)]
pub struct PolicyScriptContent {
    pub content: String,
}

#[derive(Deserialize)]
pub struct PolicyScriptComparisonRequest {
    pub file1: String,
    pub file2: String,
}

#[derive(Serialize)]
pub struct PolicyScriptComparison {
    pub diff: String,
}

#[derive(Deserialize)]
pub struct PolicyScriptRecoveryRequest {
    pub backup_name: String,
    pub script_path: String,
    pub ws_id: Option<uuid::Uuid>,
}

#[derive(Deserialize)]
pub struct PolicyScriptCleanupRequest {
    pub cutoff: String,
}

#[derive(Serialize)]
pub struct PolicyScriptCleanupResponse {
    pub deleted_count: usize,
}

lazy_static! {
    static ref POLICY_SCRIPT_BACKUP_NAME: Regex = Regex::new(r"^fwcloud-\d{14}\.sh$").unwrap();
}

fn policy_script_backups(script_paths: &[String]) -> Result<Vec<PolicyScriptBackup>> {
    let active_paths: HashSet<_> = script_paths
        .iter()
        .map(|script_path| Path::new(script_path).to_path_buf())
        .collect();
    let directories: HashSet<_> = script_paths
        .iter()
        .filter_map(|script_path| Path::new(script_path).parent().map(Path::to_path_buf))
        .collect();
    let mut backups: Vec<PolicyScriptBackup> = vec![];

    for directory in directories {
        if !directory.is_dir() {
            continue;
        }

        for entry in fs::read_dir(directory)? {
            let entry = entry?;
            if !entry.file_type()?.is_file() {
                continue;
            }

            let path = entry.path();
            let file_name = match path.file_name().and_then(|file_name| file_name.to_str()) {
                Some(file_name) => file_name,
                None => continue,
            };
            if !POLICY_SCRIPT_BACKUP_NAME.is_match(file_name) {
                continue;
            }

            if let Some((compilation_date, installation_date)) = policy_script_dates(&path)? {
                backups.push(PolicyScriptBackup {
                    path: path.to_string_lossy().to_string(),
                    compilation_date,
                    installation_date,
                });
            }
        }
    }

    for path in active_paths {
        if !path.is_file() {
            continue;
        }

        if let Some((compilation_date, installation_date)) = policy_script_dates(&path)? {
            backups.push(PolicyScriptBackup {
                path: path.to_string_lossy().to_string(),
                compilation_date,
                installation_date,
            });
        }
    }

    backups.sort_by(|left, right| right.path.cmp(&left.path));

    Ok(backups)
}

fn cleanup_policy_script_backups(
    script_paths: &[String],
    cutoff: NaiveDateTime,
) -> io::Result<usize> {
    cleanup_policy_script_backups_with(script_paths, cutoff, |path| fs::remove_file(path))
}

fn cleanup_policy_script_backups_with<F>(
    script_paths: &[String],
    cutoff: NaiveDateTime,
    mut remove: F,
) -> io::Result<usize>
where
    F: FnMut(&Path) -> io::Result<()>,
{
    let mut directories = HashSet::new();
    let mut active_paths = HashSet::new();

    for script_path in script_paths {
        let path = Path::new(script_path);
        let (Some(parent), Some(name)) = (path.parent(), path.file_name()) else {
            continue;
        };
        let directory = match fs::canonicalize(parent) {
            Ok(directory) => directory,
            Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
            Err(error) => return Err(error),
        };
        active_paths.insert(directory.join(name));
        directories.insert(directory);
    }

    let mut deleted = 0;
    for directory in directories {
        for entry in fs::read_dir(directory)? {
            let entry = entry?;
            let path = entry.path();
            if active_paths.contains(&path) || !entry.file_type()?.is_file() {
                continue;
            }
            let name = match entry.file_name().into_string() {
                Ok(name) if HttpFiles::valid_policy_backup_name(&name) => name,
                _ => continue,
            };
            let date = match NaiveDateTime::parse_from_str(&name[8..22], "%Y%m%d%H%M%S") {
                Ok(date) => date,
                Err(_) => continue,
            };
            if date < cutoff
                && matches!(fs::symlink_metadata(&path), Ok(metadata) if metadata.is_file())
                && remove(&path).is_ok()
            {
                deleted += 1;
            }
        }
    }
    Ok(deleted)
}

fn policy_script_dates(path: &Path) -> Result<Option<(String, String)>> {
    let file = fs::File::open(path)?;
    let reader = BufReader::new(file);
    let mut compilation_date = None;
    let mut installation_date = None;

    for line in reader.lines().take(25) {
        let line = line?;
        if let Some(value) = line.strip_prefix("FWCLOUD_COMPILATION_DATE=") {
            compilation_date = Some(value.trim_matches('"').to_string());
        } else if let Some(value) = line.strip_prefix("FWCLOUD_INSTALLATION_DATE=") {
            installation_date = Some(value.trim_matches('"').to_string());
        }

        if let (Some(compilation_date), Some(installation_date)) =
            (&compilation_date, &installation_date)
        {
            if compilation_date.is_empty() || installation_date.is_empty() {
                return Ok(None);
            }
            return Ok(Some((compilation_date.clone(), installation_date.clone())));
        }
    }

    Ok(None)
}

fn policy_script_path(path: &str, script_paths: &[String]) -> Option<std::path::PathBuf> {
    let path = Path::new(path);
    if !path.is_file() {
        return None;
    }

    let path = path.canonicalize().ok()?;
    policy_script_dates(&path).ok().flatten()?;
    let active_script =
        script_paths
            .iter()
            .any(|script_path| match Path::new(script_path).canonicalize() {
                Ok(script_path) => script_path == path,
                Err(_) => false,
            });
    if active_script {
        return Some(path);
    }

    let file_name = path.file_name()?.to_str()?;
    if !POLICY_SCRIPT_BACKUP_NAME.is_match(file_name) {
        return None;
    }

    let parent = path.parent()?;
    script_paths.iter().find_map(|script_path| {
        Path::new(script_path)
            .parent()
            .and_then(|directory| directory.canonicalize().ok())
            .filter(|directory| directory == parent)
            .map(|_| path.clone())
    })
}

fn temporary_policy_path(path: &str, script_paths: &[String]) -> Option<std::path::PathBuf> {
    let path = Path::new(path);
    if path.file_name()?.to_str()? != TEMPORARY_POLICY_NAME
        || !fs::symlink_metadata(path).ok()?.file_type().is_file()
    {
        return None;
    }

    let path = path.canonicalize().ok()?;
    let parent = path.parent()?;
    let allowed_directory = script_paths.iter().any(|script_path| {
        Path::new(script_path)
            .parent()
            .and_then(|directory| directory.canonicalize().ok())
            .as_deref()
            == Some(parent)
    });
    let active_script = script_paths
        .iter()
        .filter_map(|script_path| Path::new(script_path).canonicalize().ok())
        .any(|active| active == path);
    if allowed_directory && !active_script {
        Some(path)
    } else {
        None
    }
}

fn comparison_policy_path(path: &str, script_paths: &[String]) -> Option<std::path::PathBuf> {
    let active = Path::new(path);
    if active.is_file() {
        if let Ok(active) = active.canonicalize() {
            if script_paths.iter().any(|script_path| {
                Path::new(script_path).canonicalize().ok().as_deref() == Some(active.as_path())
            }) {
                return Some(active);
            }
        }
    }

    policy_script_path(path, script_paths).or_else(|| temporary_policy_path(path, script_paths))
}

fn policy_script_content(path: &Path) -> Result<PolicyScriptContent> {
    Ok(PolicyScriptContent {
        content: fs::read_to_string(path)?,
    })
}

fn policy_script_diff(file1: &Path, file2: &Path) -> Result<PolicyScriptComparison> {
    let output = Command::new("diff").arg(file1).arg(file2).output()?;

    match output.status.code() {
        Some(0) | Some(1) => Ok(PolicyScriptComparison {
            diff: String::from_utf8_lossy(&output.stdout).to_string(),
        }),
        _ => Err(FwcError::CmdExitStatusNotZero),
    }
}

#[get("/fwcloud_script/history")]
async fn history(cfg: web::Data<Arc<Config>>) -> Result<HttpResponse> {
    let backups;
    // Mutex scope start.
    {
        debug!("Locking script mutex (thread id: {})", thread_id::get());
        let mutex = Arc::clone(&cfg.mutex.fwcloud_script);
        let _mutex_data = mutex.lock().await;
        debug!("Script mutex locked (thread id: {})", thread_id::get());
        backups = policy_script_backups(&cfg.fwcloud_script_paths)?;
        debug!("Releasing script mutex (thread id: {})", thread_id::get());
    } // End of mutex scope.
    Ok(HttpResponse::Ok().json(backups))
}

#[post("/fwcloud_script/cleanup")]
async fn cleanup(
    request: web::Json<PolicyScriptCleanupRequest>,
    cfg: web::Data<Arc<Config>>,
) -> Result<HttpResponse> {
    let cutoff = NaiveDateTime::parse_from_str(&request.cutoff, "%Y-%m-%dT%H:%M:%SZ")
        .ok()
        .filter(|date| date.format("%Y-%m-%dT%H:%M:%SZ").to_string() == request.cutoff)
        .ok_or_else(|| FwcError::BadRequest(String::from("Invalid cleanup cutoff")))?;
    let deleted_count;
    // Mutex scope start.
    {
        debug!("Locking script mutex (thread id: {})", thread_id::get());
        let mutex = Arc::clone(&cfg.mutex.fwcloud_script);
        let _mutex_data = mutex.lock().await;
        debug!("Script mutex locked (thread id: {})", thread_id::get());
        deleted_count = cleanup_policy_script_backups(&cfg.fwcloud_script_paths, cutoff)?;
        debug!("Releasing script mutex (thread id: {})", thread_id::get());
    } // End of mutex scope.

    Ok(HttpResponse::Ok().json(PolicyScriptCleanupResponse { deleted_count }))
}

#[post("/fwcloud_script/content")]
async fn content(
    request: web::Json<PolicyScriptContentRequest>,
    cfg: web::Data<Arc<Config>>,
) -> Result<HttpResponse> {
    let script_content;
    // Mutex scope start.
    {
        debug!("Locking script mutex (thread id: {})", thread_id::get());
        let mutex = Arc::clone(&cfg.mutex.fwcloud_script);
        let _mutex_data = mutex.lock().await;
        debug!("Script mutex locked (thread id: {})", thread_id::get());
        let path = policy_script_path(&request.file, &cfg.fwcloud_script_paths)
            .ok_or_else(|| FwcError::BadRequest(String::from("Invalid policy script path")))?;
        script_content = policy_script_content(&path)?;
        debug!("Releasing script mutex (thread id: {})", thread_id::get());
    } // End of mutex scope.
    Ok(HttpResponse::Ok().json(script_content))
}

#[post("/fwcloud_script/diff")]
async fn diff(
    request: web::Json<PolicyScriptComparisonRequest>,
    cfg: web::Data<Arc<Config>>,
) -> Result<HttpResponse> {
    let comparison;
    // Mutex scope start.
    {
        debug!("Locking script mutex (thread id: {})", thread_id::get());
        let mutex = Arc::clone(&cfg.mutex.fwcloud_script);
        let _mutex_data = mutex.lock().await;
        debug!("Script mutex locked (thread id: {})", thread_id::get());
        let file1 = comparison_policy_path(&request.file1, &cfg.fwcloud_script_paths)
            .ok_or_else(|| FwcError::BadRequest(String::from("Invalid policy script path")))?;
        let file2 = comparison_policy_path(&request.file2, &cfg.fwcloud_script_paths)
            .ok_or_else(|| FwcError::BadRequest(String::from("Invalid policy script path")))?;
        comparison = policy_script_diff(&file1, &file2)?;
        debug!("Releasing script mutex (thread id: {})", thread_id::get());
    } // End of mutex scope.
    Ok(HttpResponse::Ok().json(comparison))
}

#[delete("/fwcloud_script/temporary")]
async fn delete_temporary(
    request: web::Json<PolicyScriptContentRequest>,
    cfg: web::Data<Arc<Config>>,
) -> Result<HttpResponse> {
    // Mutex scope start.
    {
        debug!("Locking script mutex (thread id: {})", thread_id::get());
        let mutex = Arc::clone(&cfg.mutex.fwcloud_script);
        let _mutex_data = mutex.lock().await;
        debug!("Script mutex locked (thread id: {})", thread_id::get());
        let path = temporary_policy_path(&request.file, &cfg.fwcloud_script_paths)
            .ok_or_else(|| FwcError::BadRequest(String::from("Invalid temporary policy path")))?;
        tokio::fs::remove_file(path).await?;
        debug!("Releasing script mutex (thread id: {})", thread_id::get());
    } // End of mutex scope.
    Ok(HttpResponse::Ok().finish())
}

#[post("/fwcloud_script/recover")]
async fn recover(
    request: web::Json<PolicyScriptRecoveryRequest>,
    cfg: web::Data<Arc<Config>>,
    http_request: HttpRequest,
) -> Result<HttpResponse> {
    let res;
    // Mutex scope start.
    {
        debug!("Locking script mutex (thread id: {})", thread_id::get());
        let mutex = Arc::clone(&cfg.mutex.fwcloud_script);
        let _mutex_data = mutex.lock().await;
        debug!("Script mutex locked (thread id: {})", thread_id::get());
        res = HttpFiles::restore_named_policy(
            cfg.as_ref(),
            &request.script_path,
            &request.backup_name,
            request.ws_id,
            structured_policy_progress(&http_request),
        )?;
        debug!("Releasing script mutex (thread id: {})", thread_id::get());
    } // End of mutex scope.
    Ok(res)
}

#[post("/fwcloud_script/upload")]
async fn upload_and_run(
    payload: Multipart,
    cfg: web::Data<Arc<Config>>,
    statistics: web::Data<CrowdSecFirewallBouncerStatisticsCollector>,
    request: HttpRequest,
) -> Result<HttpResponse> {
    let res: HttpResponse;

    // Mutex scope start.
    {
        debug!("Locking script mutex (thread id: {})", thread_id::get());
        let mutex = Arc::clone(&cfg.mutex.fwcloud_script);
        let _mutex_data = mutex.lock().await;
        debug!("Script mutex locked (thread id: {})", thread_id::get());

        res = HttpFiles::new(&cfg.tmp_dir, false)
            .with_structured_policy_progress(structured_policy_progress(&request))
            .fwcloud_script(payload, &cfg, &statistics)
            .await?;

        debug!("Releasing script mutex (thread id: {})", thread_id::get());
    } // End of mutex scope.

    Ok(res)
}

fn structured_policy_progress(request: &HttpRequest) -> bool {
    request
        .headers()
        .get("X-FWCloud-Policy-Progress")
        .and_then(|value| value.to_str().ok())
        == Some("structured")
}

#[cfg(test)]
mod tests {
    #[test]
    fn structured_progress_requires_the_capability_header() {
        use super::structured_policy_progress;
        use actix_web::test::TestRequest;

        let legacy = TestRequest::default().to_http_request();
        let structured = TestRequest::default()
            .insert_header(("X-FWCloud-Policy-Progress", "structured"))
            .to_http_request();
        let unknown = TestRequest::default()
            .insert_header(("X-FWCloud-Policy-Progress", "other"))
            .to_http_request();
        assert!(!structured_policy_progress(&legacy));
        assert!(structured_policy_progress(&structured));
        assert!(!structured_policy_progress(&unknown));
    }
    use super::*;
    use std::path::PathBuf;
    use uuid::Uuid;

    #[test]
    fn recovery_backup_name_must_be_a_timestamped_basename() {
        assert!(HttpFiles::valid_policy_backup_name(
            "fwcloud-20261116153045.sh"
        ));
        assert!(!HttpFiles::valid_policy_backup_name(
            "../fwcloud-20261116153045.sh"
        ));
        assert!(!HttpFiles::valid_policy_backup_name("fwcloud.sh"));
    }

    fn create_tmp_dir() -> PathBuf {
        let path =
            std::env::temp_dir().join(format!("fwcloud-agent-policy-history-{}", Uuid::new_v4()));
        fs::create_dir_all(&path).unwrap();
        path
    }

    fn write_policy(path: &Path, compilation_date: Option<&str>, installation_date: Option<&str>) {
        let mut script_content = String::from("#!/bin/sh\n");
        if let Some(compilation_date) = compilation_date {
            script_content.push_str(&format!(
                "FWCLOUD_COMPILATION_DATE=\"{compilation_date}\"\n"
            ));
        }
        if let Some(installation_date) = installation_date {
            script_content.push_str(&format!(
                "FWCLOUD_INSTALLATION_DATE=\"{installation_date}\"\n"
            ));
        }
        fs::write(path, script_content).unwrap();
    }

    #[actix_web::test]
    async fn temporary_upload_replaces_only_the_temporary_policy() {
        use actix_web::{http::StatusCode, test, App};

        let directory = create_tmp_dir();
        let active = directory.join("fwcloud.sh");
        let temporary = directory.join(TEMPORARY_POLICY_NAME);
        fs::write(&active, "installed").unwrap();
        fs::write(&temporary, "abandoned").unwrap();
        let cfg = Config::policy_test_config(vec![active.to_string_lossy().to_string()]);
        let app = test::init_service(
            App::new()
                .app_data(web::Data::new(Arc::new(cfg)))
                .service(upload_temporary),
        )
        .await;
        let request = test::TestRequest::post()
            .uri("/fwcloud_script/temporary")
            .set_payload("new compilation")
            .to_request();
        let response = test::call_service(&app, request).await;
        assert_eq!(response.status(), StatusCode::OK);
        let body: serde_json::Value = test::read_body_json(response).await;
        assert_eq!(body["path"], temporary.to_string_lossy().as_ref());
        assert_eq!(fs::read_to_string(&temporary).unwrap(), "new compilation");
        assert_eq!(fs::read_to_string(&active).unwrap(), "installed");
        assert_eq!(fs::read_dir(&directory).unwrap().count(), 2);
        fs::remove_dir_all(directory).unwrap();
    }

    #[actix_web::test]
    async fn temporary_upload_accepts_policies_larger_than_ten_mib() {
        use actix_web::{http::StatusCode, test, App};

        let directory = create_tmp_dir();
        let active = directory.join("fwcloud.sh");
        fs::write(&active, "installed").unwrap();
        let cfg = Config::policy_test_config(vec![active.to_string_lossy().to_string()]);
        let app = test::init_service(
            App::new()
                .app_data(web::Data::new(Arc::new(cfg)))
                .service(upload_temporary),
        )
        .await;
        let script = vec![b'x'; 10_485_761];
        let request = test::TestRequest::post()
            .uri("/fwcloud_script/temporary")
            .set_payload(script.clone())
            .to_request();
        let response = test::call_service(&app, request).await;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            fs::read(directory.join(TEMPORARY_POLICY_NAME)).unwrap(),
            script
        );
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn temporary_upload_rejects_missing_active_and_unsafe_destination() {
        use std::os::unix::fs::symlink;

        let directory = create_tmp_dir();
        let active = directory.join("fwcloud.sh");
        let temporary = directory.join(TEMPORARY_POLICY_NAME);
        let paths = vec![active.to_string_lossy().to_string()];
        assert!(write_temporary_policy(&paths, b"new").is_err());
        fs::write(&active, "installed").unwrap();
        symlink(&active, &temporary).unwrap();
        assert!(write_temporary_policy(&paths, b"new").is_err());
        assert_eq!(fs::read_to_string(&active).unwrap(), "installed");
        fs::remove_file(&temporary).unwrap();
        let active_with_temporary_name = vec![temporary.to_string_lossy().to_string()];
        fs::write(&temporary, "installed").unwrap();
        assert!(write_temporary_policy(&active_with_temporary_name, b"new").is_err());
        assert_eq!(fs::read_to_string(&temporary).unwrap(), "installed");
        fs::remove_dir_all(directory).unwrap();
    }

    #[actix_web::test]
    async fn temporary_policy_can_be_compared_and_removed_without_touching_history() {
        use actix_web::{http::StatusCode, test, App};
        use serde_json::json;

        let directory = create_tmp_dir();
        let active = directory.join("fwcloud.sh");
        let backup = directory.join("fwcloud-20261118120000.sh");
        let temporary = directory.join(TEMPORARY_POLICY_NAME);
        write_policy(&active, Some("date"), Some("date"));
        write_policy(&backup, Some("date"), Some("date"));
        fs::write(&temporary, "uninstalled compilation\n").unwrap();
        let cfg = Config::policy_test_config(vec![active.to_string_lossy().to_string()]);
        let app = test::init_service(
            App::new()
                .app_data(web::Data::new(Arc::new(cfg)))
                .service(diff)
                .service(content)
                .service(delete_temporary),
        )
        .await;
        let request = test::TestRequest::post()
            .uri("/fwcloud_script/diff")
            .set_json(json!({"file1": active, "file2": temporary}))
            .to_request();
        let response = test::call_service(&app, request).await;
        assert_eq!(response.status(), StatusCode::OK);
        let body: serde_json::Value = test::read_body_json(response).await;
        assert!(body["diff"]
            .as_str()
            .unwrap()
            .contains("uninstalled compilation"));

        for path in [&active, &backup] {
            let request = test::TestRequest::delete()
                .uri("/fwcloud_script/temporary")
                .set_json(json!({"file": path}))
                .to_request();
            assert_eq!(
                test::call_service(&app, request).await.status(),
                StatusCode::BAD_REQUEST
            );
        }
        let request = test::TestRequest::post()
            .uri("/fwcloud_script/content")
            .set_json(json!({"file": temporary}))
            .to_request();
        assert_eq!(
            test::call_service(&app, request).await.status(),
            StatusCode::BAD_REQUEST
        );
        let request = test::TestRequest::delete()
            .uri("/fwcloud_script/temporary")
            .set_json(json!({"file": temporary}))
            .to_request();
        assert_eq!(
            test::call_service(&app, request).await.status(),
            StatusCode::OK
        );
        assert!(!temporary.exists());
        assert!(active.is_file());
        assert!(backup.is_file());
        fs::remove_dir_all(directory).unwrap();
    }

    #[actix_web::test]
    async fn comparison_accepts_legacy_active_scripts_without_weakening_other_paths() {
        use actix_web::{http::StatusCode, test, App};
        use serde_json::json;

        let directory = create_tmp_dir();
        let active = directory.join("fwcloud.sh");
        let backup = directory.join("fwcloud-20261118120000.sh");
        let unrelated = directory.join("unrelated.sh");
        let temporary = directory.join(TEMPORARY_POLICY_NAME);
        fs::write(&backup, "old backup\n").unwrap();
        fs::write(&unrelated, "unrelated\n").unwrap();
        fs::write(
            &temporary,
            "FWCLOUD_COMPILATION_DATE=\"new\"\nFWCLOUD_INSTALLATION_DATE=\"new\"\n",
        )
        .unwrap();
        let cfg = Config::policy_test_config(vec![active.to_string_lossy().to_string()]);
        let app = test::init_service(
            App::new()
                .app_data(web::Data::new(Arc::new(cfg)))
                .service(diff)
                .service(content),
        )
        .await;

        for legacy in ["#!/bin/sh\n", "FWCLOUD_COMPILATION_DATE=\"old\"\n"] {
            fs::write(&active, legacy).unwrap();
            let request = test::TestRequest::post()
                .uri("/fwcloud_script/diff")
                .set_json(json!({"file1": active, "file2": temporary}))
                .to_request();
            let response = test::call_service(&app, request).await;
            assert_eq!(response.status(), StatusCode::OK);
            let body: serde_json::Value = test::read_body_json(response).await;
            let output = body["diff"].as_str().unwrap();
            assert!(output.contains("FWCLOUD_COMPILATION_DATE=\"new\""));
            assert!(output.contains("FWCLOUD_INSTALLATION_DATE=\"new\""));

            let request = test::TestRequest::post()
                .uri("/fwcloud_script/content")
                .set_json(json!({"file": active}))
                .to_request();
            assert_eq!(
                test::call_service(&app, request).await.status(),
                StatusCode::BAD_REQUEST
            );
        }

        for path in [&backup, &unrelated] {
            let request = test::TestRequest::post()
                .uri("/fwcloud_script/diff")
                .set_json(json!({"file1": path, "file2": temporary}))
                .to_request();
            assert_eq!(
                test::call_service(&app, request).await.status(),
                StatusCode::BAD_REQUEST
            );
        }
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn temporary_policy_path_rejects_symlinks_outside_directories_and_active_paths() {
        use std::os::unix::fs::symlink;

        let directory = create_tmp_dir();
        let other_directory = create_tmp_dir();
        let active = directory.join("fwcloud.sh");
        let temporary = directory.join(TEMPORARY_POLICY_NAME);
        let outside = other_directory.join(TEMPORARY_POLICY_NAME);
        fs::write(&active, "installed").unwrap();
        fs::write(&outside, "outside").unwrap();
        let paths = vec![active.to_string_lossy().to_string()];
        assert!(temporary_policy_path(&outside.to_string_lossy(), &paths).is_none());
        symlink(&outside, &temporary).unwrap();
        assert!(temporary_policy_path(&temporary.to_string_lossy(), &paths).is_none());
        fs::remove_file(&temporary).unwrap();
        fs::write(&temporary, "active").unwrap();
        let active_temporary = vec![temporary.to_string_lossy().to_string()];
        assert!(temporary_policy_path(&temporary.to_string_lossy(), &active_temporary).is_none());
        fs::remove_dir_all(directory).unwrap();
        fs::remove_dir_all(other_directory).unwrap();
    }

    #[actix_web::test]
    async fn cleanup_route_validates_cutoff_and_reports_deletion_counts() {
        use actix_web::{http::StatusCode, test, App};
        use serde_json::json;

        let tmp_dir = create_tmp_dir();
        let backup = tmp_dir.join("fwcloud-20250101120000.sh");
        fs::write(&backup, "script").unwrap();
        let cfg = Config::policy_test_config(vec![tmp_dir
            .join("fwcloud.sh")
            .to_string_lossy()
            .to_string()]);
        let app = test::init_service(
            App::new()
                .app_data(web::Data::new(Arc::new(cfg)))
                .service(cleanup),
        )
        .await;

        for body in [
            json!({}),
            json!({ "cutoff": "2026-02-30T12:00:00Z" }),
            json!({ "cutoff": "2026-01-01T12:00:00+00:00" }),
            json!({ "cutoff": "2026-01-01T12:00:00.000Z" }),
        ] {
            let request = test::TestRequest::post()
                .uri("/fwcloud_script/cleanup")
                .set_json(body)
                .to_request();
            let response = test::call_service(&app, request).await;
            assert_eq!(response.status(), StatusCode::BAD_REQUEST);
            assert!(backup.exists());
        }

        for expected in [1, 0] {
            let request = test::TestRequest::post()
                .uri("/fwcloud_script/cleanup")
                .set_json(json!({ "cutoff": "2026-01-01T12:00:00Z" }))
                .to_request();
            let response = test::call_service(&app, request).await;
            assert_eq!(response.status(), StatusCode::OK);
            let body: serde_json::Value = test::read_body_json(response).await;
            assert_eq!(body, json!({ "deleted_count": expected }));
        }
        fs::remove_dir_all(tmp_dir).unwrap();
    }

    #[actix_web::test]
    async fn cleanup_waits_for_policy_script_mutex() {
        use actix_web::{http::StatusCode, test, App};
        use serde_json::json;
        use std::time::Duration;

        let directory = create_tmp_dir();
        let backup = directory.join("fwcloud-20250101120000.sh");
        fs::write(&backup, "script").unwrap();
        let cfg = Arc::new(Config::policy_test_config(vec![directory
            .join("fwcloud.sh")
            .to_string_lossy()
            .to_string()]));
        let app = test::init_service(
            App::new()
                .app_data(web::Data::new(Arc::clone(&cfg)))
                .service(cleanup),
        )
        .await;
        let guard = cfg.mutex.fwcloud_script.lock().await;
        let request = test::TestRequest::post()
            .uri("/fwcloud_script/cleanup")
            .set_json(json!({ "cutoff": "2026-01-01T00:00:00Z" }))
            .to_request();
        let response = test::call_service(&app, request);
        tokio::pin!(response);
        assert!(
            tokio::time::timeout(Duration::from_millis(25), &mut response)
                .await
                .is_err()
        );
        assert!(backup.exists());
        drop(guard);
        assert_eq!(response.await.status(), StatusCode::OK);
        assert!(!backup.exists());
        fs::remove_dir_all(directory).unwrap();
    }

    #[actix_web::test]
    async fn policy_script_reads_wait_for_policy_script_mutex() {
        use actix_web::{http::StatusCode, test, App};
        use serde_json::json;
        use std::time::Duration;

        let directory = create_tmp_dir();
        let active = directory.join("fwcloud.sh");
        write_policy(&active, Some("date"), Some("date"));
        let cfg = Arc::new(Config::policy_test_config(vec![active
            .to_string_lossy()
            .to_string()]));
        let app = test::init_service(
            App::new()
                .app_data(web::Data::new(Arc::clone(&cfg)))
                .service(history)
                .service(content)
                .service(diff),
        )
        .await;
        let requests = [
            test::TestRequest::get()
                .uri("/fwcloud_script/history")
                .to_request(),
            test::TestRequest::post()
                .uri("/fwcloud_script/content")
                .set_json(json!({ "file": active }))
                .to_request(),
            test::TestRequest::post()
                .uri("/fwcloud_script/diff")
                .set_json(json!({ "file1": active, "file2": active }))
                .to_request(),
        ];
        for request in requests {
            let guard = cfg.mutex.fwcloud_script.lock().await;
            let response = test::call_service(&app, request);
            tokio::pin!(response);
            assert!(
                tokio::time::timeout(Duration::from_millis(25), &mut response)
                    .await
                    .is_err()
            );
            drop(guard);
            assert_eq!(response.await.status(), StatusCode::OK);
        }
        fs::remove_dir_all(directory).unwrap();
    }

    #[actix_web::test]
    async fn cleanup_route_reports_directory_errors() {
        use actix_web::{http::StatusCode, test, App};
        use serde_json::json;

        let tmp_dir = create_tmp_dir();
        let not_directory = tmp_dir.join("file");
        fs::write(&not_directory, "file").unwrap();
        let cfg = Config::policy_test_config(vec![not_directory
            .join("fwcloud.sh")
            .to_string_lossy()
            .to_string()]);
        let app = test::init_service(
            App::new()
                .app_data(web::Data::new(Arc::new(cfg)))
                .service(cleanup),
        )
        .await;
        let request = test::TestRequest::post()
            .uri("/fwcloud_script/cleanup")
            .set_json(json!({ "cutoff": "2026-01-01T12:00:00Z" }))
            .to_request();
        let response = test::call_service(&app, request).await;
        assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
        fs::remove_dir_all(tmp_dir).unwrap();
    }

    #[test]
    fn cleanup_preserves_active_scripts_and_only_deletes_older_valid_backups() {
        use std::os::unix::fs::symlink;

        let tmp_dir = create_tmp_dir();
        let second_dir = tmp_dir.join("second");
        fs::create_dir(&second_dir).unwrap();
        let old = tmp_dir.join("fwcloud-20250101120000.sh");
        let old_second = second_dir.join("fwcloud-20250101120000.sh");
        let active = tmp_dir.join("fwcloud-20240101120000.sh");
        let equal = tmp_dir.join("fwcloud-20260101120000.sh");
        let newer = tmp_dir.join("fwcloud-20270101120000.sh");
        let invalid = tmp_dir.join("fwcloud-20250230120000.sh");
        let unrelated = tmp_dir.join("fwcloud-20250101120000.sh.old");
        let target = tmp_dir.join("target.sh");
        let link = tmp_dir.join("fwcloud-20230101120000.sh");
        for path in [
            &old,
            &old_second,
            &active,
            &equal,
            &newer,
            &invalid,
            &unrelated,
            &target,
        ] {
            fs::write(path, "script without metadata").unwrap();
        }
        symlink(&target, &link).unwrap();
        let paths = vec![
            active.to_string_lossy().to_string(),
            tmp_dir.join("./fwcloud.sh").to_string_lossy().to_string(),
            second_dir.join("fwcloud.sh").to_string_lossy().to_string(),
            tmp_dir
                .join("missing/fwcloud.sh")
                .to_string_lossy()
                .to_string(),
        ];
        let cutoff = NaiveDateTime::parse_from_str("20260101120000", "%Y%m%d%H%M%S").unwrap();

        assert_eq!(cleanup_policy_script_backups(&paths, cutoff).unwrap(), 2);
        assert!(!old.exists());
        assert!(!old_second.exists());
        for path in [
            &active, &equal, &newer, &invalid, &unrelated, &target, &link,
        ] {
            assert!(path.exists(), "{}", path.display());
        }
        assert_eq!(cleanup_policy_script_backups(&paths, cutoff).unwrap(), 0);
        fs::remove_dir_all(tmp_dir).unwrap();
    }

    #[test]
    fn cleanup_continues_after_an_individual_deletion_failure() {
        let tmp_dir = create_tmp_dir();
        let failed = tmp_dir.join("fwcloud-20240101120000.sh");
        let removed = tmp_dir.join("fwcloud-20250101120000.sh");
        fs::write(&failed, "script").unwrap();
        fs::write(&removed, "script").unwrap();
        let paths = vec![tmp_dir.join("fwcloud.sh").to_string_lossy().to_string()];
        let cutoff = NaiveDateTime::parse_from_str("20260101120000", "%Y%m%d%H%M%S").unwrap();

        let count = cleanup_policy_script_backups_with(&paths, cutoff, |path| {
            if path == failed {
                Err(io::Error::new(io::ErrorKind::PermissionDenied, "denied"))
            } else {
                fs::remove_file(path)
            }
        })
        .unwrap();
        assert_eq!(count, 1);
        assert!(failed.exists());
        assert!(!removed.exists());
        fs::remove_dir_all(tmp_dir).unwrap();
    }

    #[test]
    fn policy_script_backups_include_active_script_and_metadata() {
        let tmp_dir = create_tmp_dir();
        let active_path = tmp_dir.join("fwcloud.sh");
        let backup_path = tmp_dir.join("fwcloud-20261118120000.sh");
        write_policy(
            &active_path,
            Some("2026-11-18 11:59:00"),
            Some("2026-11-18 12:00:00"),
        );
        write_policy(
            &backup_path,
            Some("2026-11-18 08:59:00"),
            Some("2026-11-18 09:00:00"),
        );
        fs::write(tmp_dir.join("unrelated.sh"), "#!/bin/sh\n").unwrap();

        let backups = policy_script_backups(&[active_path.to_string_lossy().to_string()]).unwrap();

        assert_eq!(backups.len(), 2);
        let active = backups
            .iter()
            .find(|backup| backup.path == active_path.to_string_lossy())
            .unwrap();
        assert_eq!(active.compilation_date.as_str(), "2026-11-18 11:59:00");
        assert_eq!(active.installation_date.as_str(), "2026-11-18 12:00:00");
        let backup = backups
            .iter()
            .find(|backup| backup.path == backup_path.to_string_lossy())
            .unwrap();
        assert_eq!(backup.compilation_date.as_str(), "2026-11-18 08:59:00");
        assert_eq!(backup.installation_date.as_str(), "2026-11-18 09:00:00");

        fs::remove_dir_all(tmp_dir).unwrap();
    }

    #[test]
    fn policy_script_backups_ignore_scripts_without_complete_metadata_in_the_header() {
        let tmp_dir = create_tmp_dir();
        let active_path = tmp_dir.join("fwcloud.sh");
        let backup_path = tmp_dir.join("fwcloud-20261118120000.sh");
        let late_metadata_path = tmp_dir.join("fwcloud-20261118130000.sh");
        let empty_metadata_path = tmp_dir.join("fwcloud-20261118140000.sh");
        write_policy(
            &active_path,
            Some("2026-11-18 11:59:00"),
            Some("2026-11-18 12:00:00"),
        );
        write_policy(&backup_path, Some("2026-11-18 11:00:00"), None);
        write_policy(&empty_metadata_path, Some("2026-11-18 11:00:00"), Some(""));
        fs::write(
            &late_metadata_path,
            format!(
                "{}FWCLOUD_COMPILATION_DATE=\"2026-11-18 12:59:00\"\nFWCLOUD_INSTALLATION_DATE=\"2026-11-18 13:00:00\"\n",
                "# header\n".repeat(25)
            ),
        )
        .unwrap();

        let backups = policy_script_backups(&[active_path.to_string_lossy().to_string()]).unwrap();

        assert_eq!(backups.len(), 1);
        assert_eq!(backups[0].path, active_path.to_string_lossy());
        assert!(policy_script_path(
            &backup_path.to_string_lossy(),
            &[active_path.to_string_lossy().to_string()]
        )
        .is_none());
        assert!(policy_script_path(
            &late_metadata_path.to_string_lossy(),
            &[active_path.to_string_lossy().to_string()]
        )
        .is_none());
        assert!(policy_script_path(
            &empty_metadata_path.to_string_lossy(),
            &[active_path.to_string_lossy().to_string()]
        )
        .is_none());

        fs::remove_dir_all(tmp_dir).unwrap();
    }

    #[test]
    fn policy_script_backups_ignore_missing_directories() {
        let tmp_dir = create_tmp_dir();
        let path = tmp_dir.join("missing/fwcloud.sh");

        assert!(policy_script_backups(&[path.to_string_lossy().to_string()])
            .unwrap()
            .is_empty());

        fs::remove_dir_all(tmp_dir).unwrap();
    }

    #[test]
    fn policy_script_path_only_allows_active_and_backup_scripts() {
        let tmp_dir = create_tmp_dir();
        let active_path = tmp_dir.join("fwcloud.sh");
        let backup_path = tmp_dir.join("fwcloud-20261118120000.sh");
        let other_path = tmp_dir.join("other.sh");
        write_policy(&active_path, Some("date"), Some("date"));
        write_policy(&backup_path, Some("date"), Some("date"));
        write_policy(&other_path, None, None);
        let script_paths = vec![active_path.to_string_lossy().to_string()];

        assert_eq!(
            policy_script_path(&active_path.to_string_lossy(), &script_paths),
            Some(active_path.canonicalize().unwrap())
        );
        assert_eq!(
            policy_script_path(&backup_path.to_string_lossy(), &script_paths),
            Some(backup_path.canonicalize().unwrap())
        );
        write_policy(&backup_path, Some("date"), Some(""));
        assert_eq!(
            policy_script_path(&backup_path.to_string_lossy(), &script_paths),
            None
        );
        assert_eq!(
            policy_script_path(&other_path.to_string_lossy(), &script_paths),
            None
        );

        fs::remove_dir_all(tmp_dir).unwrap();
    }

    #[test]
    fn policy_script_content_and_diff_preserve_read_only_behavior() {
        let tmp_dir = create_tmp_dir();
        let file1 = tmp_dir.join("fwcloud.sh");
        let file2 = tmp_dir.join("fwcloud-20261118120000.sh");
        fs::write(&file1, "same\n").unwrap();
        fs::write(&file2, "same\n").unwrap();

        assert_eq!(policy_script_content(&file1).unwrap().content, "same\n");
        assert!(policy_script_diff(&file1, &file2).unwrap().diff.is_empty());

        fs::write(&file2, "different\n").unwrap();
        assert!(policy_script_diff(&file1, &file2)
            .unwrap()
            .diff
            .contains("different"));

        fs::remove_dir_all(tmp_dir).unwrap();
    }
}
