/*
    Copyright 2026 SOLTECSIS SOLUCIONES TECNOLOGICAS, SLU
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

use super::*;
use crate::{
    crowdsec::{
        bouncers,
        errors::{TRANSITION_CONFLICT, TRANSITION_FAILED, TRANSITION_RECOVERY_REQUIRED},
        lapi,
    },
    errors::{FwcError, Result},
};
use serde::{Deserialize, Serialize};
use std::{
    os::unix::fs::{OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
};
use tokio::fs;
use uuid::Uuid;

#[derive(Deserialize, Serialize)]
pub struct LapiTransition {
    pub kind: TransitionKind,
    pub transition_id: Uuid,
    pub phase: TransitionPhase,
    pub expected: TransitionTarget,
    pub target: TransitionTarget,
    pub backend: Option<CrowdSecFirewallBackend>,
    pub changed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bouncer_configured: Option<bool>,
    pub central_machine_cleanup_required: bool,
    pub central_bouncer_cleanup_required: bool,
}

fn conflict() -> FwcError {
    FwcError::crowdsec(
        TRANSITION_CONFLICT,
        "CrowdSec LAPI transition conflicts with current configuration or transition state",
    )
}
fn failed() -> FwcError {
    FwcError::crowdsec(TRANSITION_FAILED, "CrowdSec LAPI transition failed")
}
fn recovery() -> FwcError {
    FwcError::crowdsec(
        TRANSITION_RECOVERY_REQUIRED,
        "CrowdSec LAPI transition requires manual recovery",
    )
}
fn directory(data: &str) -> PathBuf {
    Path::new(data).join("crowdsec/transitions")
}
fn state_path(data: &str, id: Uuid) -> PathBuf {
    directory(data).join(format!("{id}.json"))
}

fn save(data: &str, state: &LapiTransition) -> Result<()> {
    let path = state_path(data, state.transition_id);
    let temporary = path.with_extension(format!("{}.tmp", Uuid::new_v4()));
    let contents = serde_json::to_vec(state).map_err(|_| failed())?;
    let result = (|| {
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&temporary)?;
        std::io::Write::write_all(&mut file, &contents)?;
        file.sync_all()?;
        std::fs::rename(&temporary, &path)?;
        Ok(())
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(temporary);
    }
    result.map_err(|_: FwcError| failed())
}

pub async fn load(data: &str, id: Uuid) -> Result<LapiTransition> {
    let state: LapiTransition = serde_json::from_slice(
        &fs::read(state_path(data, id))
            .await
            .map_err(|_| conflict())?,
    )
    .map_err(|_| recovery())?;
    if state.kind != TransitionKind::Lapi {
        return Err(conflict());
    }
    Ok(state)
}

fn supported(request: &TransitionPrepareRequest) -> bool {
    request.authority_changed
        && request.expected.mode == TransitionMode::Machine
        && request.target.mode == TransitionMode::Lapi
}

pub async fn prepare(
    data: &str,
    request: &TransitionPrepareRequest,
    progress: &CrowdSecProgress,
) -> Result<LapiTransition> {
    validate(request)?;
    if !supported(request) {
        return Err(unsupported());
    }
    if state_path(data, request.transition_id).exists() {
        let state = load(data, request.transition_id).await?;
        if state.expected != request.expected
            || state.target != request.target
            || state.backend != request.backend
        {
            return Err(conflict());
        }
        return Ok(state);
    }
    address::ensure_idle(data).await?;
    let source_backend = if request.expected.local_remediation {
        let backend = bouncers::configured_backend().await?.ok_or_else(conflict)?;
        if Some(backend) != request.backend {
            return Err(conflict());
        }
        Some(backend)
    } else {
        None
    };
    if request.machine_connectivity_pending {
        remote::verify_pending_machine_source(&request.expected).await?;
    } else {
        remote::verify_source(&request.expected, source_backend).await?;
    }
    if request.machine_connectivity_pending {
        progress.typed_message(
            CrowdSecProgressMessageType::Info,
            "Restoring a pending CrowdSec Machine as a LAPI",
        );
    } else {
        progress.typed_message(
            CrowdSecProgressMessageType::Warning,
            "Active CrowdSec decisions are not migrated to the restored local Local API",
        );
    }
    if let Some(name) = request.managed_bouncer_name.as_deref() {
        bouncers::set_managed_bouncer_name(name).await?;
    }
    tokio::fs::create_dir_all(directory(data))
        .await
        .map_err(|_| failed())?;
    tokio::fs::set_permissions(directory(data), std::fs::Permissions::from_mode(0o700))
        .await
        .map_err(|_| failed())?;
    let state = LapiTransition {
        kind: TransitionKind::Lapi,
        transition_id: request.transition_id,
        phase: TransitionPhase::Prepared,
        expected: request.expected.clone(),
        target: request.target.clone(),
        backend: request.backend,
        changed: true,
        bouncer_configured: None,
        central_machine_cleanup_required: !request.machine_connectivity_pending,
        central_bouncer_cleanup_required: !request.machine_connectivity_pending
            && request.expected.local_remediation,
    };
    save(data, &state)?;
    progress.typed_message(
        CrowdSecProgressMessageType::Success,
        if request.machine_connectivity_pending {
            "CrowdSec LAPI restoration is prepared"
        } else {
            "CrowdSec LAPI restoration is prepared; remove central Machine and Bouncer registrations before activation"
        },
    );
    Ok(state)
}

pub async fn activate(
    data: &str,
    request: &TransitionActivateRequest,
    progress: &CrowdSecProgress,
) -> Result<LapiTransition> {
    if request.bouncer_api_key.is_some() {
        return Err(conflict());
    }
    let mut state = load(data, request.transition_id).await?;
    if matches!(
        state.phase,
        TransitionPhase::ActivePendingFinalize | TransitionPhase::Completed
    ) {
        return Ok(state);
    }
    if state.phase != TransitionPhase::Prepared {
        return Err(conflict());
    }
    let backup = capture_backup().await?;
    save_backup(data, state.transition_id, &backup)?;
    state.phase = TransitionPhase::Activating;
    save(data, &state)?;
    progress.typed_message(
        CrowdSecProgressMessageType::Info,
        "Restoring CrowdSec local Local API credentials",
    );
    let result: Result<bool> = async {
        if state.expected.local_remediation {
            bouncers::disable_local_remediation_with_progress(Some(progress)).await?;
        }
        lapi::restore_lapi().await?;
        let response = bouncers::install_with_backend_and_progress(
            state.backend.ok_or_else(conflict)?,
            Some(progress),
        )
        .await?;
        Ok(response.integration.state
            != bouncers::CrowdSecBouncerIntegrationState::PendingFirewallPolicy)
    }
    .await;
    state.bouncer_configured = Some(match result {
        Ok(configured) => configured,
        Err(error) => {
            state.phase = TransitionPhase::RecoveryRequired;
            save(data, &state)?;
            return Err(error);
        }
    });
    state.phase = TransitionPhase::ActivePendingFinalize;
    save(data, &state)?;
    progress.typed_message(
        CrowdSecProgressMessageType::Success,
        if state.bouncer_configured == Some(true) {
            "CrowdSec LAPI and local remediation are active"
        } else {
            "CrowdSec LAPI is active; local remediation awaits the firewall policy"
        },
    );
    Ok(state)
}

pub async fn finalize(data: &str, id: Uuid) -> Result<LapiTransition> {
    let mut state = load(data, id).await?;
    if !matches!(
        state.phase,
        TransitionPhase::ActivePendingFinalize | TransitionPhase::Completed
    ) {
        return Err(conflict());
    }
    state.phase = TransitionPhase::Completed;
    save(data, &state)?;
    remove_backup(data, id).await?;
    remove_state(data, id).await.map_err(|_| failed())?;
    Ok(state)
}

/// A prepared plan has not changed local configuration and can be cancelled.
/// Activated or interrupted plans restore the original Machine configuration
/// from the private backup; central registration compensation stays with API.
pub async fn recover(data: &str, id: Uuid) -> Result<LapiTransition> {
    let mut state = load(data, id).await?;
    if state.phase == TransitionPhase::RolledBack {
        return Ok(state);
    }
    if state.phase == TransitionPhase::Prepared {
        state.phase = TransitionPhase::RolledBack;
        save(data, &state)?;
        return Ok(state);
    }
    if !matches!(
        state.phase,
        TransitionPhase::Activating
            | TransitionPhase::ActivePendingFinalize
            | TransitionPhase::RecoveryRequired
    ) {
        return Err(recovery());
    }
    if restore_backup(data, id).await.is_err() {
        state.phase = TransitionPhase::RecoveryRequired;
        save(data, &state)?;
        return Err(recovery());
    }
    state.phase = TransitionPhase::RolledBack;
    save(data, &state)?;
    remove_backup(data, id).await?;
    Ok(state)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_only_machine_to_lapi_authority_changes() {
        let request = TransitionPrepareRequest {
            transition_id: Uuid::new_v4(),
            confirm: true,
            expected: TransitionTarget {
                mode: TransitionMode::Machine,
                local_remediation: false,
                machine_name: Some("fwcloud-node".into()),
                lapi_url: Some("http://192.0.2.10:8080".into()),
            },
            target: TransitionTarget {
                mode: TransitionMode::Lapi,
                local_remediation: true,
                machine_name: None,
                lapi_url: None,
            },
            authority_changed: true,
            backend: Some(CrowdSecFirewallBackend::Iptables),
            managed_bouncer_name: Some("cluster-primary".into()),
            machine_connectivity_pending: false,
            ws_id: None,
        };
        assert!(supported(&request));
    }

    #[tokio::test]
    async fn finalization_removes_completed_state_and_retains_failed_transition_state() {
        let root =
            std::env::temp_dir().join(format!("fwcloud-lapi-finalize-test-{}", Uuid::new_v4()));
        let data = root.to_str().unwrap();
        std::fs::create_dir_all(directory(data)).unwrap();
        let expected = TransitionTarget {
            mode: TransitionMode::Machine,
            local_remediation: false,
            machine_name: Some("fwcloud-node".into()),
            lapi_url: Some("http://192.0.2.10:8080".into()),
        };
        let target = TransitionTarget {
            mode: TransitionMode::Lapi,
            local_remediation: true,
            machine_name: None,
            lapi_url: None,
        };
        let completed_id = Uuid::new_v4();
        save(
            data,
            &LapiTransition {
                kind: TransitionKind::Lapi,
                transition_id: completed_id,
                phase: TransitionPhase::ActivePendingFinalize,
                expected: expected.clone(),
                target: target.clone(),
                backend: Some(CrowdSecFirewallBackend::Iptables),
                changed: true,
                bouncer_configured: None,
                central_machine_cleanup_required: false,
                central_bouncer_cleanup_required: false,
            },
        )
        .unwrap();
        assert_eq!(
            finalize(data, completed_id).await.unwrap().phase,
            TransitionPhase::Completed
        );
        assert!(!state_path(data, completed_id).exists());

        let failed_id = Uuid::new_v4();
        save(
            data,
            &LapiTransition {
                kind: TransitionKind::Lapi,
                transition_id: failed_id,
                phase: TransitionPhase::Prepared,
                expected,
                target,
                backend: Some(CrowdSecFirewallBackend::Iptables),
                changed: true,
                bouncer_configured: None,
                central_machine_cleanup_required: false,
                central_bouncer_cleanup_required: false,
            },
        )
        .unwrap();
        assert!(finalize(data, failed_id).await.is_err());
        assert_eq!(
            load(data, failed_id).await.unwrap().phase,
            TransitionPhase::Prepared
        );
        std::fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test]
    async fn cancels_a_prepared_plan_without_storing_machine_credentials() {
        let root = std::env::temp_dir().join(format!("fwcloud-lapi-test-{}", Uuid::new_v4()));
        let data = root.to_str().unwrap();
        std::fs::create_dir_all(directory(data)).unwrap();
        let id = Uuid::new_v4();
        let state = LapiTransition {
            kind: TransitionKind::Lapi,
            transition_id: id,
            phase: TransitionPhase::Prepared,
            expected: TransitionTarget {
                mode: TransitionMode::Machine,
                local_remediation: false,
                machine_name: Some("fwcloud-node".into()),
                lapi_url: Some("http://192.0.2.10:8080".into()),
            },
            target: TransitionTarget {
                mode: TransitionMode::Lapi,
                local_remediation: true,
                machine_name: None,
                lapi_url: None,
            },
            backend: Some(CrowdSecFirewallBackend::Iptables),
            changed: true,
            bouncer_configured: None,
            central_machine_cleanup_required: true,
            central_bouncer_cleanup_required: false,
        };
        save(data, &state).unwrap();
        assert!(!std::fs::read_to_string(state_path(data, id))
            .unwrap()
            .contains("password"));
        assert_eq!(
            recover(data, id).await.unwrap().phase,
            TransitionPhase::RolledBack
        );
        assert_eq!(
            recover(data, id).await.unwrap().phase,
            TransitionPhase::RolledBack
        );
        std::fs::remove_dir_all(root).unwrap();
    }
    #[tokio::test]
    async fn requires_manual_recovery_when_the_activated_backup_is_missing() {
        let root =
            std::env::temp_dir().join(format!("fwcloud-lapi-rollback-test-{}", Uuid::new_v4()));
        let data = root.to_str().unwrap();
        std::fs::create_dir_all(directory(data)).unwrap();
        let id = Uuid::new_v4();
        save(
            data,
            &LapiTransition {
                kind: TransitionKind::Lapi,
                transition_id: id,
                phase: TransitionPhase::ActivePendingFinalize,
                expected: TransitionTarget {
                    mode: TransitionMode::Machine,
                    local_remediation: false,
                    machine_name: Some("fwcloud-node".into()),
                    lapi_url: Some("http://192.0.2.10:8080".into()),
                },
                target: TransitionTarget {
                    mode: TransitionMode::Lapi,
                    local_remediation: true,
                    machine_name: None,
                    lapi_url: None,
                },
                backend: Some(CrowdSecFirewallBackend::Iptables),
                changed: true,
                bouncer_configured: None,
                central_machine_cleanup_required: true,
                central_bouncer_cleanup_required: false,
            },
        )
        .unwrap();
        let error = recover(data, id).await.err().unwrap();
        assert!(matches!(
            error,
            FwcError::CrowdSec {
                code: TRANSITION_RECOVERY_REQUIRED,
                ..
            }
        ));
        assert_eq!(
            load(data, id).await.unwrap().phase,
            TransitionPhase::RecoveryRequired
        );
        std::fs::remove_dir_all(root).unwrap();
    }
}
