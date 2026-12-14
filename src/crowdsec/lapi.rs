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

use std::{
    io::{self, ErrorKind},
    net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs},
    os::unix::fs::OpenOptionsExt,
    path::{Path, PathBuf},
    time::Duration,
};

use log::debug;
use serde_json::Value;
use tokio::{
    fs,
    process::Command,
    task,
    time::{sleep, timeout},
};
use url::{Host, Url};
use uuid::Uuid;

use crate::{
    crowdsec::{
        bouncers,
        command::{CrowdSecCommand, CrowdSecCommandOutput},
        errors::{
            COMMAND_FAILED, LAPI_CONNECTION_FAILED, LAPI_CONNECTION_REFUSED,
            LAPI_CONNECTION_TIMEOUT, LAPI_HOST_UNRESOLVABLE, LAPI_INVALID, LAPI_UNREACHABLE,
            MACHINE_INVALID, MACHINE_NOT_FOUND, MACHINE_PROTECTED,
            MACHINE_REAUTHENTICATION_REQUIRED, TRANSITION_RECOVERY_REQUIRED,
        },
        install,
        models::{
            CrowdSecCentralLapiConfigureResponse, CrowdSecFirewallBackend,
            CrowdSecLapiConnectivityCheckResponse, CrowdSecLapiReplicationReadinessResponse,
            CrowdSecMachine, CrowdSecMachineCredentialsExportResponse,
            CrowdSecMachineRemoveResponse, CrowdSecMachineReplicationAction,
            CrowdSecMachineReplicationResponse, CrowdSecMachineState,
            CrowdSecMachineValidationResponse, CrowdSecMachinesResponse,
            CrowdSecRemoteMachineActivationResponse, CrowdSecRemoteMachineInstallResponse,
            CrowdSecRemoteMachineInstallState,
        },
        packages,
        progress::{CrowdSecProgress, CrowdSecProgressMessageType},
        transitions::remote,
    },
    errors::{FwcError, Result},
};

const CROWDSEC_CONFIG_PATH: &str = "/etc/crowdsec/config.yaml";
const CROWDSEC_CONFIG_BACKUP_PATH: &str = "/etc/crowdsec/config.yaml.bak";
const CROWDSEC_SERVICE: &str = "crowdsec.service";
const SYSTEMCTL_COMMAND: &str = "/usr/bin/systemctl";
const SERVICE_COMMAND_TIMEOUT: Duration = Duration::from_secs(60);
const REMOTE_LAPI_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const MACHINE_REPLICATION_DELETE_DELAY: Duration = Duration::from_secs(1);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CrowdSecMachineReplicationPlan {
    Create,
    Validate,
    Replace,
}

fn listener_backup_exists() -> bool {
    listener_backup_exists_at(Path::new(CROWDSEC_CONFIG_BACKUP_PATH))
}

fn write_listener_backup(configuration: &str) -> Result<()> {
    write_listener_backup_at(Path::new(CROWDSEC_CONFIG_BACKUP_PATH), configuration)
}

fn restore_listener_backup() -> Result<()> {
    restore_listener_backup_at(
        Path::new(CROWDSEC_CONFIG_PATH),
        Path::new(CROWDSEC_CONFIG_BACKUP_PATH),
    )
}

fn remove_listener_backup() -> Result<()> {
    remove_listener_backup_at(Path::new(CROWDSEC_CONFIG_BACKUP_PATH))
}

fn listener_backup_exists_at(path: &Path) -> bool {
    path.exists()
}

fn write_listener_backup_at(path: &Path, configuration: &str) -> Result<()> {
    if listener_backup_exists_at(path) {
        return Err(FwcError::crowdsec(
            LAPI_UNREACHABLE,
            "CrowdSec Local API configuration recovery is required",
        ));
    }

    write_listener_configuration(
        path,
        configuration.as_bytes(),
        "Unable to create CrowdSec Local API configuration backup",
    )
}

fn restore_listener_backup_at(configuration_path: &Path, backup_path: &Path) -> Result<()> {
    let configuration = std::fs::read(backup_path).map_err(|_| {
        FwcError::crowdsec(
            LAPI_UNREACHABLE,
            "CrowdSec Local API configuration backup is not available",
        )
    })?;

    write_listener_configuration(
        configuration_path,
        &configuration,
        "Unable to restore CrowdSec Local API configuration backup",
    )
}

fn remove_listener_backup_at(path: &Path) -> Result<()> {
    match std::fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(()),
        Err(_) => Err(FwcError::crowdsec(
            LAPI_UNREACHABLE,
            "Unable to remove CrowdSec Local API configuration backup",
        )),
    }
}

fn write_listener_configuration(path: &Path, contents: &[u8], message: &'static str) -> Result<()> {
    let temporary = path.with_extension(format!("{}.tmp", Uuid::new_v4()));
    let result = (|| {
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&temporary)?;
        std::io::Write::write_all(&mut file, contents)?;
        file.sync_all()?;
        std::fs::rename(&temporary, path)?;
        std::fs::File::open(path.parent().ok_or_else(|| {
            std::io::Error::new(
                ErrorKind::NotFound,
                "CrowdSec configuration directory is missing",
            )
        })?)?
        .sync_all()?;
        Ok(())
    })();

    if result.is_err() {
        let _ = std::fs::remove_file(&temporary);
    }

    result.map_err(|_: std::io::Error| FwcError::crowdsec(LAPI_UNREACHABLE, message))
}

async fn recover_listener_backup() -> Result<()> {
    restore_listener_backup()?;
    restart_crowdsec_service().await?;
    ensure_local_api_reachable().await?;
    remove_listener_backup()
}

async fn listener_change_failure() -> FwcError {
    match recover_listener_backup().await {
        Ok(()) => FwcError::crowdsec(
            LAPI_UNREACHABLE,
            "CrowdSec Local API listener change failed and the previous configuration was restored",
        ),
        Err(_) => FwcError::crowdsec(
            TRANSITION_RECOVERY_REQUIRED,
            "CrowdSec Local API listener change failed and backup recovery is required",
        ),
    }
}

pub async fn configure_central(listen_uri: &str) -> Result<CrowdSecCentralLapiConfigureResponse> {
    validate_listen_uri(listen_uri)?;
    require_crowdsec_installed().await?;

    if listener_backup_exists() {
        debug!("Recovering previous CrowdSec Local API listener configuration");
        recover_listener_backup().await.map_err(|_| {
            FwcError::crowdsec(
                TRANSITION_RECOVERY_REQUIRED,
                "CrowdSec Local API configuration backup recovery failed",
            )
        })?;
    }

    let configuration = fs::read_to_string(CROWDSEC_CONFIG_PATH)
        .await
        .map_err(|_| {
            FwcError::crowdsec(
                LAPI_UNREACHABLE,
                "Unable to read CrowdSec Local API configuration",
            )
        })?;
    let previous_listen_uri =
        central_lapi_listen_uri(&configuration).unwrap_or_else(|| "127.0.0.1:8080".to_string());
    let updated_configuration = central_lapi_configuration(&configuration, listen_uri);

    if updated_configuration != configuration {
        debug!("Configuring CrowdSec Local API listener: {}", listen_uri);
        write_listener_backup(&configuration)?;
        write_listener_configuration(
            Path::new(CROWDSEC_CONFIG_PATH),
            updated_configuration.as_bytes(),
            "Unable to write CrowdSec Local API configuration",
        )?;
        if restart_crowdsec_service().await.is_err() || ensure_local_api_reachable().await.is_err()
        {
            return Err(listener_change_failure().await);
        }
        remove_listener_backup()?;
    } else {
        ensure_local_api_reachable().await?;
    }

    Ok(CrowdSecCentralLapiConfigureResponse {
        listen_uri: listen_uri.to_string(),
        previous_listen_uri,
        message: "CrowdSec Local API is configured for remote machines".to_string(),
    })
}

/// Restores an installed remote Machine as a LAPI CrowdSec node. Remote
/// credentials must never be reused against the local API: a new local client
/// credential is generated before the engine is started.
pub(crate) async fn restore_lapi() -> Result<()> {
    require_crowdsec_installed().await?;
    disable_crowdsec_service().await?;
    let configuration = fs::read_to_string(CROWDSEC_CONFIG_PATH)
        .await
        .map_err(|_| {
            FwcError::crowdsec(
                LAPI_UNREACHABLE,
                "Unable to read CrowdSec Local API configuration",
            )
        })?;
    let updated_configuration = central_lapi_configuration(&configuration, "127.0.0.1:8080");
    if updated_configuration != configuration {
        fs::write(CROWDSEC_CONFIG_PATH, updated_configuration)
            .await
            .map_err(|_| {
                FwcError::crowdsec(
                    LAPI_UNREACHABLE,
                    "Unable to restore CrowdSec local Local API configuration",
                )
            })?;
    }
    remove_machine_credentials().await?;
    CrowdSecCommand::cscli(&["machines", "add", "--auto"])?
        .execute()
        .await?;
    restrict_machine_credentials_permissions().await?;
    enable_crowdsec_service().await?;
    ensure_local_api_reachable().await
}

pub async fn machines() -> Result<CrowdSecMachinesResponse> {
    ensure_central_ready().await?;

    let output = CrowdSecCommand::cscli(&["machines", "list", "-o", "json"])?
        .execute()
        .await?;
    let value = serde_json::from_str::<Value>(output.stdout())
        .map_err(|_| FwcError::crowdsec(COMMAND_FAILED, "Unable to read CrowdSec machine list"))?;

    Ok(CrowdSecMachinesResponse {
        machines: machines_from_json(&value),
    })
}

pub async fn ensure_central_ready() -> Result<()> {
    require_crowdsec_installed().await?;
    ensure_local_api_reachable().await
}

pub async fn replication_readiness() -> Result<CrowdSecLapiReplicationReadinessResponse> {
    ensure_central_ready().await?;

    Ok(CrowdSecLapiReplicationReadinessResponse {
        ready: true,
        message: "CrowdSec Local API is ready for credential replication".to_string(),
    })
}

pub async fn export_machine_credentials(
    name: &str,
) -> Result<CrowdSecMachineCredentialsExportResponse> {
    validate_machine_name(name)?;
    require_crowdsec_installed().await?;
    let credentials = fs::read_to_string("/etc/crowdsec/local_api_credentials.yaml")
        .await
        .map_err(|_| {
            FwcError::crowdsec(
                MACHINE_NOT_FOUND,
                "CrowdSec machine credentials are not available",
            )
        })?;

    machine_credentials_from_contents(name, &credentials)
}

pub async fn replicate_machine(
    name: &str,
    password: &str,
) -> Result<CrowdSecMachineReplicationResponse> {
    validate_machine_name(name)?;
    validate_machine_password(password)?;
    ensure_central_ready().await?;

    let machine = machines()
        .await?
        .machines
        .into_iter()
        .find(|machine| machine.name == name);
    let replacing = match machine_replication_plan(machine.as_ref()) {
        CrowdSecMachineReplicationPlan::Replace => {
            debug!("Replacing existing CrowdSec machine replica: {}", name);
            CrowdSecCommand::cscli(&["machines", "delete", name])?
                .execute()
                .await?;
            sleep(MACHINE_REPLICATION_DELETE_DELAY).await;
            true
        }
        CrowdSecMachineReplicationPlan::Validate => {
            let validated = validate_machine(name).await?;
            return Ok(CrowdSecMachineReplicationResponse {
                name: validated.name,
                state: validated.state,
                action: CrowdSecMachineReplicationAction::Validated,
                message: "CrowdSec machine is replicated and validated".to_string(),
            });
        }
        CrowdSecMachineReplicationPlan::Create => false,
    };

    let credentials_file = temporary_replication_credentials_file()?;
    let add_result = async {
        let credentials_file_argument = credentials_file.to_str().ok_or_else(|| {
            FwcError::crowdsec(
                COMMAND_FAILED,
                "Unable to create temporary CrowdSec machine credentials file",
            )
        })?;
        CrowdSecCommand::cscli(&[
            "machines",
            "add",
            name,
            "--password",
            password,
            "--file",
            credentials_file_argument,
        ])?
        .execute()
        .await
    }
    .await;
    finish_machine_replication_command(add_result, &credentials_file).await?;

    let validated = validate_machine(name).await?;
    Ok(CrowdSecMachineReplicationResponse {
        name: validated.name,
        state: validated.state,
        action: if replacing {
            CrowdSecMachineReplicationAction::ReplacedAndValidated
        } else {
            CrowdSecMachineReplicationAction::CreatedAndValidated
        },
        message: if replacing {
            "CrowdSec machine credentials are replaced and validated".to_string()
        } else {
            "CrowdSec machine credentials are replicated and validated".to_string()
        },
    })
}

fn machine_replication_plan(machine: Option<&CrowdSecMachine>) -> CrowdSecMachineReplicationPlan {
    match machine.map(|machine| &machine.state) {
        None => CrowdSecMachineReplicationPlan::Create,
        Some(CrowdSecMachineState::Validated) => CrowdSecMachineReplicationPlan::Replace,
        Some(CrowdSecMachineState::Pending | CrowdSecMachineState::Unknown) => {
            CrowdSecMachineReplicationPlan::Validate
        }
    }
}

pub async fn validate_machine(name: &str) -> Result<CrowdSecMachineValidationResponse> {
    validate_machine_name(name)?;
    let machine = machine_by_name(name).await?;

    if machine.state == CrowdSecMachineState::Validated {
        return Ok(CrowdSecMachineValidationResponse {
            name: machine.name,
            state: CrowdSecMachineState::Validated,
            message: "CrowdSec machine is already validated".to_string(),
        });
    }

    debug!("Validating CrowdSec machine: {}", name);
    CrowdSecCommand::cscli(&["machines", "validate", name])?
        .execute()
        .await?;

    Ok(CrowdSecMachineValidationResponse {
        name: name.to_string(),
        state: CrowdSecMachineState::Validated,
        message: "CrowdSec machine is validated".to_string(),
    })
}

pub async fn remove_machine(name: &str) -> Result<CrowdSecMachineRemoveResponse> {
    validate_machine_name(name)?;
    let machine = machine_by_name(name).await?;
    if machine_has_loopback_address(&machine) {
        return Err(FwcError::crowdsec(
            MACHINE_PROTECTED,
            "The local CrowdSec LAPI Machine cannot be removed",
        ));
    }

    debug!("Removing CrowdSec machine: {}", name);
    CrowdSecCommand::cscli(&["machines", "delete", name])?
        .execute()
        .await?;

    Ok(CrowdSecMachineRemoveResponse {
        name: name.to_string(),
        message: "CrowdSec machine is removed".to_string(),
    })
}

pub async fn install_remote_machine(
    machine_name: &str,
    lapi_url: &str,
    local_remediation: bool,
    backend: CrowdSecFirewallBackend,
    bouncer_api_key: Option<&str>,
    continue_without_lapi_connectivity: bool,
    progress: Option<&CrowdSecProgress>,
) -> Result<CrowdSecRemoteMachineInstallResponse> {
    validate_machine_name(machine_name)?;
    let lapi_url = remote_lapi_url(lapi_url)?;
    let bouncer_api_key = if local_remediation {
        let api_key = bouncer_api_key
            .filter(|api_key| !api_key.is_empty())
            .ok_or_else(|| {
                FwcError::crowdsec(
                    crate::crowdsec::errors::BOUNCER_INVALID,
                    "CrowdSec Firewall Bouncer API key is required for local remediation",
                )
            })?;
        bouncers::validate_api_key(api_key)?;
        Some(api_key)
    } else {
        None
    };

    emit_progress(progress, "Checking central CrowdSec Local API connectivity");
    let connectivity_error_code = match ensure_remote_lapi_reachable(&lapi_url).await {
        Ok(()) => {
            emit_success(progress, "Central CrowdSec Local API is reachable");
            None
        }
        Err(error) => {
            let Some(error_code) = remote_lapi_connectivity_error_code(&error) else {
                return Err(error);
            };
            if !continue_without_lapi_connectivity {
                let message = "Central CrowdSec Local API is unavailable. Review and deploy the firewall policy, then continue to install the Machine with registration pending";
                emit_warning(progress, message);
                return Ok(CrowdSecRemoteMachineInstallResponse {
                    machine_name: machine_name.to_string(),
                    lapi_url: lapi_url.to_string(),
                    state: CrowdSecMachineState::Pending,
                    installation_state:
                        CrowdSecRemoteMachineInstallState::ConnectivityConfirmationRequired,
                    connectivity_error_code: Some(error_code.to_string()),
                    local_remediation,
                    bouncer_configured: false,
                    message: message.to_string(),
                });
            }
            emit_warning(
                progress,
                "Central CrowdSec Local API is unavailable; continuing with Machine registration pending",
            );
            Some(error_code)
        }
    };

    if bouncers::local_api_is_enabled().await? {
        emit_progress(
            progress,
            "Ensuring the existing CrowdSec Local API is running before Firewall Bouncer cleanup",
        );
        enable_crowdsec_service().await?;
        emit_success(
            progress,
            "Existing CrowdSec Local API is running before Firewall Bouncer cleanup",
        );
    }

    emit_progress(
        progress,
        "Removing existing local CrowdSec Firewall Bouncer before machine configuration",
    );
    bouncers::uninstall_for_crowdsec_with_progress(progress).await?;
    emit_success(
        progress,
        "Existing local CrowdSec Firewall Bouncer is removed before machine configuration",
    );

    emit_progress(
        progress,
        "Stopping existing CrowdSec service before machine configuration",
    );
    disable_crowdsec_service_if_present().await?;
    emit_success(
        progress,
        "CrowdSec service is stopped before machine configuration",
    );

    emit_progress(progress, "Installing CrowdSec packages and dependencies");
    packages::install_packages_with_progress(progress).await?;
    emit_success(progress, "CrowdSec packages and dependencies are ready");

    emit_progress(progress, "Updating CrowdSec Hub index");
    install::update_hub().await?;
    emit_success(progress, "CrowdSec Hub index is up to date");

    install::install_default_collections(progress).await?;

    emit_progress(
        progress,
        "Stopping CrowdSec until central machine validation",
    );
    disable_crowdsec_service().await?;
    emit_success(
        progress,
        "CrowdSec service is stopped pending central validation",
    );
    configure_remote_machine().await?;
    remove_machine_credentials().await?;

    if let Some(error_code) = connectivity_error_code {
        let message = "CrowdSec Machine is configured with registration pending. Review and deploy the firewall policy before retrying registration";
        emit_warning(progress, message);
        return Ok(CrowdSecRemoteMachineInstallResponse {
            machine_name: machine_name.to_string(),
            lapi_url: lapi_url.to_string(),
            state: CrowdSecMachineState::Pending,
            installation_state: CrowdSecRemoteMachineInstallState::PendingConnectivity,
            connectivity_error_code: Some(error_code.to_string()),
            local_remediation,
            bouncer_configured: false,
            message: message.to_string(),
        });
    }

    emit_progress(
        progress,
        "Registering CrowdSec machine with the central Local API",
    );
    CrowdSecCommand::cscli(&[
        "lapi",
        "register",
        "--machine",
        machine_name,
        "--url",
        lapi_url.as_str(),
    ])?
    .execute()
    .await?;
    restrict_machine_credentials_permissions().await?;
    emit_success(
        progress,
        "CrowdSec machine is registered and pending central validation",
    );

    let bouncer_configured = if let Some(bouncer_api_key) = bouncer_api_key {
        emit_progress(progress, "Configuring local CrowdSec Firewall Bouncer");
        let bouncer = bouncers::install_with_remote_lapi_and_progress(
            backend,
            lapi_url.as_str(),
            bouncer_api_key,
            progress,
        )
        .await?;
        let configured = bouncer.integration.state
            != bouncers::CrowdSecBouncerIntegrationState::PendingFirewallPolicy;
        if configured {
            emit_success(progress, "Local CrowdSec Firewall Bouncer is configured");
        }
        configured
    } else {
        false
    };

    Ok(CrowdSecRemoteMachineInstallResponse {
        machine_name: machine_name.to_string(),
        lapi_url: lapi_url.to_string(),
        state: CrowdSecMachineState::Pending,
        installation_state: CrowdSecRemoteMachineInstallState::PendingValidation,
        connectivity_error_code: None,
        local_remediation,
        bouncer_configured,
        message: if bouncer_configured {
            "CrowdSec machine is registered and awaits central validation; local Firewall Bouncer is configured"
                .to_string()
        } else {
            "CrowdSec machine is registered and awaits central validation".to_string()
        },
    })
}

pub async fn check_remote_lapi_connectivity(
    lapi_url: &str,
) -> CrowdSecLapiConnectivityCheckResponse {
    let lapi_url = match remote_lapi_url(lapi_url) {
        Ok(lapi_url) => lapi_url,
        Err(error) => return remote_lapi_connectivity_check_error(None, &error),
    };
    let normalized_lapi_url = lapi_url.to_string();

    match ensure_remote_lapi_reachable(&lapi_url).await {
        Ok(()) => CrowdSecLapiConnectivityCheckResponse {
            lapi_url: Some(normalized_lapi_url),
            reachable: true,
            error_code: None,
            message: "CrowdSec Local API is reachable".to_string(),
        },
        Err(error) => remote_lapi_connectivity_check_error(Some(normalized_lapi_url), &error),
    }
}

pub async fn activate_remote_machine(
    machine_name: &str,
    local_remediation: bool,
    backend: CrowdSecFirewallBackend,
    bouncer_api_key: Option<&str>,
    progress: Option<&CrowdSecProgress>,
) -> Result<CrowdSecRemoteMachineActivationResponse> {
    validate_machine_name(machine_name)?;
    require_crowdsec_installed().await?;

    emit_progress(
        progress,
        "Checking central validation of the CrowdSec machine",
    );
    ensure_remote_machine_is_validated().await?;
    emit_success(
        progress,
        "CrowdSec machine is validated by the central Local API",
    );

    let bouncer_configured = if local_remediation {
        let bouncer_api_key = bouncer_api_key
            .filter(|api_key| !api_key.is_empty())
            .ok_or_else(|| {
                FwcError::crowdsec(
                    crate::crowdsec::errors::BOUNCER_INVALID,
                    "CrowdSec Firewall Bouncer API key is required for local remediation",
                )
            })?;
        let lapi_url = configured_remote_lapi_url().await?;

        emit_progress(progress, "Configuring local CrowdSec Firewall Bouncer");
        let bouncer = bouncers::install_with_remote_lapi_and_progress(
            backend,
            &lapi_url,
            bouncer_api_key,
            progress,
        )
        .await?;
        Some(
            bouncer.integration.state
                != bouncers::CrowdSecBouncerIntegrationState::PendingFirewallPolicy,
        )
    } else {
        None
    };

    emit_progress(progress, "Starting CrowdSec machine service");
    enable_crowdsec_service().await?;
    emit_success(progress, "CrowdSec machine service is enabled and running");

    Ok(CrowdSecRemoteMachineActivationResponse {
        machine_name: machine_name.to_string(),
        state: CrowdSecMachineState::Validated,
        local_remediation,
        bouncer_configured,
        message: if bouncer_configured == Some(false) {
            "CrowdSec machine is validated and running; Firewall Bouncer awaits the firewall policy"
                .to_string()
        } else if local_remediation {
            "CrowdSec machine is validated, running and configured for local remediation"
                .to_string()
        } else {
            "CrowdSec machine is validated and running".to_string()
        },
    })
}

pub async fn reauthenticate_remote_machine(
    machine_name: &str,
    lapi_url: &str,
    progress: Option<&CrowdSecProgress>,
) -> Result<CrowdSecRemoteMachineInstallResponse> {
    validate_machine_name(machine_name)?;
    require_crowdsec_installed().await?;
    let lapi_url = remote_lapi_url(lapi_url)?;

    emit_progress(progress, "Checking central CrowdSec Local API connectivity");
    ensure_remote_lapi_reachable(&lapi_url).await?;
    emit_success(progress, "Central CrowdSec Local API is reachable");

    emit_progress(
        progress,
        "Stopping CrowdSec machine service before reauthentication",
    );
    disable_crowdsec_service().await?;
    emit_success(
        progress,
        "CrowdSec machine service is stopped before reauthentication",
    );
    configure_remote_machine().await?;

    emit_progress(
        progress,
        "Registering CrowdSec machine with the central Local API",
    );
    remove_machine_credentials().await?;
    CrowdSecCommand::cscli(&[
        "lapi",
        "register",
        "--machine",
        machine_name,
        "--url",
        lapi_url.as_str(),
    ])?
    .execute()
    .await?;
    restrict_machine_credentials_permissions().await?;
    emit_success(
        progress,
        "CrowdSec machine is registered and pending central validation",
    );

    Ok(CrowdSecRemoteMachineInstallResponse {
        machine_name: machine_name.to_string(),
        lapi_url: lapi_url.to_string(),
        state: CrowdSecMachineState::Pending,
        installation_state: CrowdSecRemoteMachineInstallState::PendingValidation,
        connectivity_error_code: None,
        local_remediation: false,
        bouncer_configured: false,
        message: "CrowdSec machine is registered and awaits central validation".to_string(),
    })
}

pub async fn resume_remote_machine(
    machine_name: &str,
    local_remediation: bool,
    progress: Option<&CrowdSecProgress>,
) -> Result<CrowdSecRemoteMachineActivationResponse> {
    validate_machine_name(machine_name)?;
    require_crowdsec_installed().await?;

    emit_progress(
        progress,
        "Checking central validation of the CrowdSec machine",
    );
    ensure_remote_machine_is_validated().await?;
    emit_success(
        progress,
        "CrowdSec machine is validated by the central Local API",
    );

    emit_progress(progress, "Starting CrowdSec machine service");
    enable_crowdsec_service().await?;
    emit_success(progress, "CrowdSec machine service is enabled and running");

    Ok(CrowdSecRemoteMachineActivationResponse {
        machine_name: machine_name.to_string(),
        state: CrowdSecMachineState::Validated,
        local_remediation,
        bouncer_configured: None,
        message: "CrowdSec machine is validated and running".to_string(),
    })
}

async fn machine_by_name(name: &str) -> Result<CrowdSecMachine> {
    machines()
        .await?
        .machines
        .into_iter()
        .find(|machine| machine.name == name)
        .ok_or_else(|| FwcError::crowdsec(MACHINE_NOT_FOUND, "CrowdSec machine is not registered"))
}

fn machine_has_loopback_address(machine: &CrowdSecMachine) -> bool {
    let Some(address) = machine.ip_address.as_deref() else {
        return false;
    };
    let normalized = address
        .trim()
        .trim_matches(|character| character == '[' || character == ']')
        .to_ascii_lowercase();

    normalized
        .parse::<IpAddr>()
        .map(|address| address.is_loopback())
        .unwrap_or(false)
        || matches!(
            normalized.as_str(),
            "localhost" | "localhost.localdomain" | "lo" | "loopback"
        )
}

async fn require_crowdsec_installed() -> Result<()> {
    if packages::package_status().await?.crowdsec_installed {
        Ok(())
    } else {
        Err(FwcError::crowdsec(
            crate::crowdsec::errors::NOT_INSTALLED,
            "CrowdSec is not installed",
        ))
    }
}

async fn ensure_local_api_reachable() -> Result<()> {
    let output = CrowdSecCommand::cscli(&["lapi", "status"])?
        .execute_allow_failure()
        .await?;

    if output.succeeded() {
        Ok(())
    } else {
        Err(FwcError::crowdsec(
            LAPI_UNREACHABLE,
            "CrowdSec Local API is unavailable",
        ))
    }
}

async fn ensure_remote_machine_is_validated() -> Result<()> {
    let output = CrowdSecCommand::cscli(&["lapi", "status"])?
        .execute_allow_failure()
        .await?;

    if output.succeeded() {
        Ok(())
    } else if requires_machine_reauthentication(&output) {
        Err(FwcError::crowdsec(
            MACHINE_REAUTHENTICATION_REQUIRED,
            "CrowdSec machine is no longer registered in the central Local API. Register and validate it again.",
        ))
    } else {
        Err(FwcError::crowdsec(
            LAPI_UNREACHABLE,
            "CrowdSec machine is not validated by the central Local API",
        ))
    }
}

pub(crate) fn requires_machine_reauthentication(output: &CrowdSecCommandOutput) -> bool {
    machine_reauthentication_required_message(output.stdout())
        || machine_reauthentication_required_message(output.stderr())
}

fn machine_reauthentication_required_message(value: &str) -> bool {
    value.to_ascii_lowercase().contains("machine not found")
}

async fn restart_crowdsec_service() -> Result<()> {
    let output = timeout(
        SERVICE_COMMAND_TIMEOUT,
        Command::new(SYSTEMCTL_COMMAND)
            .args(["restart", CROWDSEC_SERVICE])
            .output(),
    )
    .await
    .map_err(|_| FwcError::crowdsec(COMMAND_FAILED, "CrowdSec service restart timed out"))??;

    if output.status.success() {
        Ok(())
    } else {
        Err(FwcError::crowdsec(
            COMMAND_FAILED,
            "Unable to restart CrowdSec service",
        ))
    }
}

async fn enable_crowdsec_service() -> Result<()> {
    let output = timeout(
        SERVICE_COMMAND_TIMEOUT,
        Command::new(SYSTEMCTL_COMMAND)
            .args(["enable", "--now", CROWDSEC_SERVICE])
            .output(),
    )
    .await
    .map_err(|_| FwcError::crowdsec(COMMAND_FAILED, "CrowdSec service command timed out"))??;

    if output.status.success() {
        Ok(())
    } else {
        Err(FwcError::crowdsec(
            COMMAND_FAILED,
            "Unable to start CrowdSec machine service",
        ))
    }
}

async fn disable_crowdsec_service() -> Result<()> {
    let output = timeout(
        SERVICE_COMMAND_TIMEOUT,
        Command::new(SYSTEMCTL_COMMAND)
            .args(["disable", "--now", CROWDSEC_SERVICE])
            .output(),
    )
    .await
    .map_err(|_| FwcError::crowdsec(COMMAND_FAILED, "CrowdSec service command timed out"))??;

    if output.status.success() {
        Ok(())
    } else {
        Err(FwcError::crowdsec(
            COMMAND_FAILED,
            "Unable to stop CrowdSec service pending central validation",
        ))
    }
}

async fn disable_crowdsec_service_if_present() -> Result<()> {
    let output = timeout(
        SERVICE_COMMAND_TIMEOUT,
        Command::new(SYSTEMCTL_COMMAND)
            .args(["show", "--property=LoadState", "--value", CROWDSEC_SERVICE])
            .output(),
    )
    .await
    .map_err(|_| FwcError::crowdsec(COMMAND_FAILED, "CrowdSec service command timed out"))??;

    if !output.status.success() || String::from_utf8_lossy(&output.stdout).trim() == "not-found" {
        return Ok(());
    }

    disable_crowdsec_service().await
}

pub(crate) async fn restrict_machine_credentials_permissions() -> Result<()> {
    let output = Command::new("/usr/bin/chmod")
        .args(["0600", "/etc/crowdsec/local_api_credentials.yaml"])
        .output()
        .await
        .map_err(|_| {
            FwcError::crowdsec(
                COMMAND_FAILED,
                "Unable to protect CrowdSec machine credentials",
            )
        })?;

    if output.status.success() {
        Ok(())
    } else {
        Err(FwcError::crowdsec(
            COMMAND_FAILED,
            "Unable to protect CrowdSec machine credentials",
        ))
    }
}

pub(crate) async fn remove_machine_credentials() -> Result<()> {
    match fs::remove_file("/etc/crowdsec/local_api_credentials.yaml").await {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(_) => Err(FwcError::crowdsec(
            COMMAND_FAILED,
            "Unable to remove existing CrowdSec machine credentials",
        )),
    }
}

pub(crate) async fn configure_remote_machine() -> Result<()> {
    let configuration = fs::read_to_string(CROWDSEC_CONFIG_PATH)
        .await
        .map_err(|_| {
            FwcError::crowdsec(
                LAPI_UNREACHABLE,
                "Unable to read CrowdSec Local API configuration",
            )
        })?;
    let updated_configuration = remote_machine_configuration(&configuration);

    if updated_configuration != configuration {
        fs::write(CROWDSEC_CONFIG_PATH, updated_configuration)
            .await
            .map_err(|_| {
                FwcError::crowdsec(
                    LAPI_UNREACHABLE,
                    "Unable to configure CrowdSec as a remote machine",
                )
            })?;
    }

    Ok(())
}

pub(crate) async fn configured_remote_lapi_url() -> Result<String> {
    let credentials = fs::read_to_string("/etc/crowdsec/local_api_credentials.yaml")
        .await
        .map_err(|_| {
            FwcError::crowdsec(
                LAPI_UNREACHABLE,
                "Unable to read CrowdSec machine credentials",
            )
        })?;
    let lapi_url = credentials
        .lines()
        .find_map(|line| line.trim().strip_prefix("url:").map(str::trim))
        .ok_or_else(|| {
            FwcError::crowdsec(
                LAPI_UNREACHABLE,
                "CrowdSec machine credentials do not define a Local API URL",
            )
        })?;

    Ok(remote_lapi_url(lapi_url)?.to_string())
}

fn validate_listen_uri(listen_uri: &str) -> Result<()> {
    if listen_uri.parse::<SocketAddr>().is_ok() {
        Ok(())
    } else {
        Err(FwcError::crowdsec(
            LAPI_INVALID,
            "CrowdSec Local API listener must be a valid IP address and port",
        ))
    }
}

pub(crate) fn lapi_url(value: &str) -> Result<Url> {
    let url = Url::parse(value).map_err(|_| invalid_remote_lapi_error())?;
    if !matches!(url.scheme(), "http" | "https")
        || url.port().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
        || !matches!(url.path(), "" | "/")
        || url.host().is_none()
    {
        return Err(invalid_remote_lapi_error());
    }

    Ok(url)
}

pub(crate) fn remote_lapi_url(value: &str) -> Result<Url> {
    let url = lapi_url(value)?;

    if remote_lapi_host_is_loopback(url.host().expect("validated host")) {
        return Err(invalid_remote_lapi_error());
    }

    Ok(url)
}

fn remote_lapi_host_is_loopback(host: Host<&str>) -> bool {
    match host {
        Host::Domain(host) => matches!(
            host.trim_end_matches('.').to_ascii_lowercase().as_str(),
            "localhost"
                | "localhost.localdomain"
                | "ip6-localhost"
                | "ip6-loopback"
                | "loopback"
                | "lo"
        ),
        Host::Ipv4(address) => address.is_loopback(),
        Host::Ipv6(address) => {
            address.is_loopback()
                || address
                    .to_ipv4_mapped()
                    .is_some_and(|mapped| mapped.is_loopback())
        }
    }
}

pub(crate) async fn ensure_remote_lapi_reachable(url: &Url) -> Result<()> {
    let host = url
        .host_str()
        .ok_or_else(invalid_remote_lapi_error)?
        .to_string();
    let port = url.port().ok_or_else(invalid_remote_lapi_error)?;
    let address = task::spawn_blocking(move || remote_lapi_socket_address(&host, port))
        .await
        .map_err(|_| {
            FwcError::crowdsec(
                LAPI_CONNECTION_FAILED,
                "CrowdSec Local API connection failed",
            )
        })?
        .map_err(|_| remote_lapi_resolution_error())?;

    task::spawn_blocking(move || TcpStream::connect_timeout(&address, REMOTE_LAPI_CONNECT_TIMEOUT))
        .await
        .map_err(|_| {
            FwcError::crowdsec(
                LAPI_CONNECTION_FAILED,
                "CrowdSec Local API connection failed",
            )
        })?
        .map(|_| ())
        .map_err(|error| remote_lapi_connection_error(error.kind()))
}

fn remote_lapi_socket_address(host: &str, port: u16) -> io::Result<SocketAddr> {
    (host, port).to_socket_addrs()?.next().ok_or_else(|| {
        io::Error::new(
            ErrorKind::NotFound,
            "CrowdSec Local API host has no address",
        )
    })
}

fn remote_lapi_resolution_error() -> FwcError {
    FwcError::crowdsec(
        LAPI_HOST_UNRESOLVABLE,
        "CrowdSec Local API host cannot be resolved",
    )
}

fn remote_lapi_connection_error(kind: ErrorKind) -> FwcError {
    match kind {
        ErrorKind::ConnectionRefused => FwcError::crowdsec(
            LAPI_CONNECTION_REFUSED,
            "CrowdSec Local API connection was refused",
        ),
        ErrorKind::TimedOut => FwcError::crowdsec(
            LAPI_CONNECTION_TIMEOUT,
            "CrowdSec Local API connection timed out",
        ),
        _ => FwcError::crowdsec(
            LAPI_CONNECTION_FAILED,
            "CrowdSec Local API connection failed",
        ),
    }
}

fn remote_lapi_connectivity_error_code(error: &FwcError) -> Option<&'static str> {
    match error {
        FwcError::CrowdSec { code, .. }
            if matches!(
                *code,
                LAPI_HOST_UNRESOLVABLE
                    | LAPI_CONNECTION_REFUSED
                    | LAPI_CONNECTION_TIMEOUT
                    | LAPI_CONNECTION_FAILED
            ) =>
        {
            Some(*code)
        }
        _ => None,
    }
}

fn remote_lapi_connectivity_check_error(
    lapi_url: Option<String>,
    error: &FwcError,
) -> CrowdSecLapiConnectivityCheckResponse {
    let error_code = match error {
        FwcError::CrowdSec { code, .. }
            if matches!(
                *code,
                LAPI_INVALID
                    | LAPI_HOST_UNRESOLVABLE
                    | LAPI_CONNECTION_REFUSED
                    | LAPI_CONNECTION_TIMEOUT
                    | LAPI_CONNECTION_FAILED
            ) =>
        {
            *code
        }
        _ => LAPI_UNREACHABLE,
    };
    let message = match error_code {
        LAPI_INVALID => "CrowdSec Local API URL is invalid",
        LAPI_HOST_UNRESOLVABLE => "CrowdSec Local API host cannot be resolved",
        LAPI_CONNECTION_REFUSED => "CrowdSec Local API connection was refused",
        LAPI_CONNECTION_TIMEOUT => "CrowdSec Local API connection timed out",
        _ => "CrowdSec Local API is unreachable",
    };

    CrowdSecLapiConnectivityCheckResponse {
        lapi_url,
        reachable: false,
        error_code: Some(error_code.to_string()),
        message: message.to_string(),
    }
}

fn invalid_remote_lapi_error() -> FwcError {
    FwcError::crowdsec(
        LAPI_INVALID,
        "CrowdSec Local API URL must use an HTTP or HTTPS host and explicit port",
    )
}

fn emit_progress(progress: Option<&CrowdSecProgress>, message: &str) {
    if let Some(progress) = progress {
        progress.typed_message(CrowdSecProgressMessageType::Info, message);
    }
}

fn emit_success(progress: Option<&CrowdSecProgress>, message: &str) {
    if let Some(progress) = progress {
        progress.typed_message(CrowdSecProgressMessageType::Success, message);
    }
}

fn emit_warning(progress: Option<&CrowdSecProgress>, message: &str) {
    if let Some(progress) = progress {
        progress.typed_message(CrowdSecProgressMessageType::Warning, message);
    }
}

fn machine_credentials_from_contents(
    name: &str,
    contents: &str,
) -> Result<CrowdSecMachineCredentialsExportResponse> {
    let login = remote::root_scalar(contents, "login").map_err(|_| {
        FwcError::crowdsec(
            MACHINE_NOT_FOUND,
            "CrowdSec machine credentials are not available",
        )
    })?;
    if login != name {
        return Err(FwcError::crowdsec(
            MACHINE_NOT_FOUND,
            "CrowdSec machine credentials do not match the requested machine",
        ));
    }
    let password = remote::root_scalar(contents, "password").map_err(|_| {
        FwcError::crowdsec(
            MACHINE_NOT_FOUND,
            "CrowdSec machine credentials are not available",
        )
    })?;
    validate_machine_password(&password)?;
    let lapi_url = remote::root_scalar(contents, "url").map_err(|_| {
        FwcError::crowdsec(
            MACHINE_NOT_FOUND,
            "CrowdSec machine credentials are not available",
        )
    })?;
    remote_lapi_url(&lapi_url)?;

    Ok(CrowdSecMachineCredentialsExportResponse { login, password })
}

fn temporary_replication_credentials_file() -> Result<PathBuf> {
    let path = std::env::temp_dir().join(format!(
        "fwcloud-crowdsec-machine-replication-{}.yaml",
        Uuid::new_v4()
    ));
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&path)
        .map_err(|_| {
            FwcError::crowdsec(
                COMMAND_FAILED,
                "Unable to create temporary CrowdSec machine credentials file",
            )
        })?;
    Ok(path)
}

async fn finish_machine_replication_command<T>(result: Result<T>, path: &Path) -> Result<T> {
    let cleanup_result = remove_temporary_replication_credentials_file(path).await;
    let value = result?;
    cleanup_result?;
    Ok(value)
}

async fn remove_temporary_replication_credentials_file(path: &Path) -> Result<()> {
    match fs::remove_file(path).await {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(_) => Err(FwcError::crowdsec(
            COMMAND_FAILED,
            "Unable to remove temporary CrowdSec machine credentials file",
        )),
    }
}

fn validate_machine_password(password: &str) -> Result<()> {
    if password.is_empty() || password.len() > 256 || password.chars().any(char::is_control) {
        return Err(FwcError::crowdsec(
            MACHINE_INVALID,
            "Invalid CrowdSec machine credentials",
        ));
    }

    Ok(())
}

pub(crate) fn validate_machine_name(name: &str) -> Result<()> {
    if name.is_empty()
        || name.len() > 128
        || !name.chars().all(|character| {
            character.is_ascii_alphanumeric() || matches!(character, '-' | '_' | '.')
        })
    {
        return Err(FwcError::crowdsec(
            MACHINE_INVALID,
            "Invalid CrowdSec machine name",
        ));
    }

    Ok(())
}

fn machines_from_json(value: &Value) -> Vec<CrowdSecMachine> {
    let Some(machines) = value.as_array() else {
        return Vec::new();
    };

    let mut normalized_machines = machines
        .iter()
        .filter_map(machine_from_json)
        .collect::<Vec<_>>();
    normalized_machines.sort_by(|left, right| left.name.cmp(&right.name));
    normalized_machines
}

fn machine_from_json(value: &Value) -> Option<CrowdSecMachine> {
    let values = value.as_object()?;
    let name = values
        .get("machineId")
        .or_else(|| values.get("machine_id"))
        .or_else(|| values.get("name"))
        .and_then(Value::as_str)?;
    if validate_machine_name(name).is_err() {
        return None;
    }

    let validated = values
        .get("isValidated")
        .or_else(|| values.get("is_validated"))
        .and_then(Value::as_bool);
    let state = match validated {
        Some(true) => CrowdSecMachineState::Validated,
        Some(false) => CrowdSecMachineState::Pending,
        None => CrowdSecMachineState::Unknown,
    };
    let ip_address = values
        .get("ipAddress")
        .or_else(|| values.get("ip_address"))
        .and_then(value_as_string);
    let os = values.get("os").and_then(value_as_string);
    let last_heartbeat = values.get("last_heartbeat").and_then(value_as_string);

    Some(CrowdSecMachine {
        name: name.to_string(),
        state,
        ip_address,
        os,
        last_heartbeat,
    })
}

fn value_as_string(value: &Value) -> Option<String> {
    match value {
        Value::String(value) if !value.is_empty() => Some(value.to_string()),
        Value::Number(value) => Some(value.to_string()),
        _ => None,
    }
}

fn central_lapi_listen_uri(configuration: &str) -> Option<String> {
    configuration.lines().find_map(|line| {
        let value = line.trim_start().strip_prefix("listen_uri:")?.trim();
        (!value.is_empty()).then(|| value.trim_matches('"').to_string())
    })
}

fn central_lapi_configuration(configuration: &str, listen_uri: &str) -> String {
    let mut lines = configuration
        .lines()
        .map(str::to_string)
        .collect::<Vec<_>>();
    let trailing_newline = configuration.ends_with('\n');
    let api_index = lines.iter().position(|line| line.trim() == "api:");

    let Some(api_index) = api_index else {
        if !lines.is_empty() && !lines.last().is_some_and(String::is_empty) {
            lines.push(String::new());
        }
        lines.extend([
            "api:".to_string(),
            "  server:".to_string(),
            "    enable: true".to_string(),
            format!("    listen_uri: {listen_uri}"),
        ]);
        return with_trailing_newline(lines, trailing_newline);
    };

    let api_indent = indentation(&lines[api_index]);
    let api_end = block_end(&lines, api_index, api_indent);
    let server_index = (api_index + 1..api_end).find(|index| {
        indentation(&lines[*index]) == api_indent + 2 && lines[*index].trim() == "server:"
    });

    let Some(server_index) = server_index else {
        lines.splice(
            api_index + 1..api_index + 1,
            [
                format!("{}  server:", " ".repeat(api_indent)),
                format!("{}    enable: true", " ".repeat(api_indent)),
                format!("{}    listen_uri: {listen_uri}", " ".repeat(api_indent)),
            ],
        );
        return with_trailing_newline(lines, trailing_newline);
    };

    let server_indent = indentation(&lines[server_index]);
    let server_end = block_end(&lines, server_index, server_indent);
    let mut has_enable = false;
    let mut has_listen_uri = false;

    for line in lines.iter_mut().take(server_end).skip(server_index + 1) {
        if indentation(line) != server_indent + 2 {
            continue;
        }
        if line.trim_start().starts_with("enable:") {
            *line = format!("{}enable: true", " ".repeat(server_indent + 2));
            has_enable = true;
        } else if line.trim_start().starts_with("listen_uri:") {
            *line = format!("{}listen_uri: {listen_uri}", " ".repeat(server_indent + 2));
            has_listen_uri = true;
        }
    }

    let mut additions = Vec::new();
    if !has_enable {
        additions.push(format!("{}enable: true", " ".repeat(server_indent + 2)));
    }
    if !has_listen_uri {
        additions.push(format!(
            "{}listen_uri: {listen_uri}",
            " ".repeat(server_indent + 2)
        ));
    }
    if !additions.is_empty() {
        lines.splice(server_index + 1..server_index + 1, additions);
    }

    with_trailing_newline(lines, trailing_newline)
}

fn remote_machine_configuration(configuration: &str) -> String {
    let mut lines = configuration
        .lines()
        .map(str::to_string)
        .collect::<Vec<_>>();
    let trailing_newline = configuration.ends_with('\n');
    let api_index = lines.iter().position(|line| line.trim() == "api:");

    let Some(api_index) = api_index else {
        if !lines.is_empty() && !lines.last().is_some_and(String::is_empty) {
            lines.push(String::new());
        }
        lines.extend([
            "api:".to_string(),
            "  server:".to_string(),
            "    enable: false".to_string(),
        ]);
        return with_trailing_newline(lines, trailing_newline);
    };

    let api_indent = indentation(&lines[api_index]);
    let api_end = block_end(&lines, api_index, api_indent);
    let server_index = (api_index + 1..api_end).find(|index| {
        indentation(&lines[*index]) == api_indent + 2 && lines[*index].trim() == "server:"
    });

    let Some(server_index) = server_index else {
        lines.splice(
            api_index + 1..api_index + 1,
            [
                format!("{}  server:", " ".repeat(api_indent)),
                format!("{}    enable: false", " ".repeat(api_indent)),
            ],
        );
        return with_trailing_newline(lines, trailing_newline);
    };

    let server_indent = indentation(&lines[server_index]);
    let server_end = block_end(&lines, server_index, server_indent);
    let mut has_enable = false;

    for line in lines.iter_mut().take(server_end).skip(server_index + 1) {
        if indentation(line) == server_indent + 2 && line.trim_start().starts_with("enable:") {
            *line = format!("{}enable: false", " ".repeat(server_indent + 2));
            has_enable = true;
        }
    }

    if !has_enable {
        lines.insert(
            server_index + 1,
            format!("{}enable: false", " ".repeat(server_indent + 2)),
        );
    }

    with_trailing_newline(lines, trailing_newline)
}

fn block_end(lines: &[String], start: usize, indentation_level: usize) -> usize {
    lines
        .iter()
        .enumerate()
        .skip(start + 1)
        .find_map(|(index, line)| {
            (!line.trim().is_empty()
                && !line.trim_start().starts_with('#')
                && indentation(line) <= indentation_level)
                .then_some(index)
        })
        .unwrap_or(lines.len())
}

fn indentation(line: &str) -> usize {
    line.len() - line.trim_start().len()
}

fn with_trailing_newline(lines: Vec<String>, trailing_newline: bool) -> String {
    let mut configuration = lines.join("\n");
    if trailing_newline {
        configuration.push('\n');
    }
    configuration
}

#[cfg(test)]
mod tests {
    use std::{io::ErrorKind, os::unix::fs::PermissionsExt};

    use super::{
        central_lapi_configuration, central_lapi_listen_uri, check_remote_lapi_connectivity,
        finish_machine_replication_command, lapi_url, machine_credentials_from_contents,
        machine_from_json, machine_has_loopback_address, machine_reauthentication_required_message,
        machine_replication_plan, machines_from_json, remote_lapi_connection_error,
        remote_lapi_connectivity_check_error, remote_lapi_connectivity_error_code,
        remote_lapi_socket_address, remote_lapi_url, remote_machine_configuration,
        remove_listener_backup_at, remove_temporary_replication_credentials_file,
        restore_listener_backup_at, temporary_replication_credentials_file, validate_listen_uri,
        validate_machine_name, validate_machine_password, write_listener_backup_at,
        CrowdSecMachineReplicationPlan,
    };
    use crate::{
        crowdsec::{
            errors::{
                COMMAND_FAILED, LAPI_CONNECTION_FAILED, LAPI_CONNECTION_REFUSED,
                LAPI_CONNECTION_TIMEOUT, LAPI_INVALID,
            },
            models::{CrowdSecMachine, CrowdSecMachineState},
        },
        errors::FwcError,
    };
    use serde_json::json;
    use uuid::Uuid;

    #[test]
    fn restores_listener_configuration_backup_with_restrictive_permissions() {
        let root =
            std::env::temp_dir().join(format!("fwcloud-lapi-backup-test-{}", Uuid::new_v4()));
        let configuration_path = root.join("config.yaml");
        let backup_path = root.join("config.yaml.bak");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(
            &configuration_path,
            "api:\n  server:\n    listen_uri: 127.0.0.1:8080\n",
        )
        .unwrap();

        write_listener_backup_at(
            &backup_path,
            &std::fs::read_to_string(&configuration_path).unwrap(),
        )
        .unwrap();
        assert_eq!(
            std::fs::metadata(&backup_path)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );

        std::fs::write(
            &configuration_path,
            "api:\n  server:\n    listen_uri: 192.0.2.10:8080\n",
        )
        .unwrap();
        restore_listener_backup_at(&configuration_path, &backup_path).unwrap();

        assert_eq!(
            std::fs::read_to_string(&configuration_path).unwrap(),
            "api:\n  server:\n    listen_uri: 127.0.0.1:8080\n"
        );
        remove_listener_backup_at(&backup_path).unwrap();
        assert!(!backup_path.exists());
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn preserves_an_existing_listener_configuration_backup() {
        let root =
            std::env::temp_dir().join(format!("fwcloud-lapi-backup-test-{}", Uuid::new_v4()));
        let backup_path = root.join("config.yaml.bak");
        std::fs::create_dir_all(&root).unwrap();

        write_listener_backup_at(&backup_path, "previous configuration").unwrap();
        assert!(write_listener_backup_at(&backup_path, "replacement configuration").is_err());
        assert_eq!(
            std::fs::read_to_string(&backup_path).unwrap(),
            "previous configuration"
        );

        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn rejects_listener_backup_recovery_when_the_backup_is_missing() {
        let root =
            std::env::temp_dir().join(format!("fwcloud-lapi-backup-test-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&root).unwrap();

        assert!(restore_listener_backup_at(
            &root.join("config.yaml"),
            &root.join("config.yaml.bak")
        )
        .is_err());

        std::fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test]
    async fn creates_and_removes_restricted_temporary_replication_credentials() {
        let path = temporary_replication_credentials_file().unwrap();

        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        remove_temporary_replication_credentials_file(&path)
            .await
            .unwrap();
        assert!(!path.exists());
    }

    #[tokio::test]
    async fn removes_temporary_replication_credentials_when_the_command_fails() {
        let path = temporary_replication_credentials_file().unwrap();

        assert!(finish_machine_replication_command::<()>(
            Err(FwcError::crowdsec(
                COMMAND_FAILED,
                "CrowdSec command failed"
            )),
            &path,
        )
        .await
        .is_err());
        assert!(!path.exists());
    }

    #[test]
    fn chooses_machine_replication_plans_from_the_current_machine_state() {
        let machine = |state| CrowdSecMachine {
            name: "fwcloud-machine-01".to_string(),
            state,
            ip_address: None,
            os: None,
            last_heartbeat: None,
        };

        assert_eq!(
            machine_replication_plan(None),
            CrowdSecMachineReplicationPlan::Create
        );
        assert_eq!(
            machine_replication_plan(Some(&machine(CrowdSecMachineState::Pending))),
            CrowdSecMachineReplicationPlan::Validate
        );
        assert_eq!(
            machine_replication_plan(Some(&machine(CrowdSecMachineState::Unknown))),
            CrowdSecMachineReplicationPlan::Validate
        );
        assert_eq!(
            machine_replication_plan(Some(&machine(CrowdSecMachineState::Validated))),
            CrowdSecMachineReplicationPlan::Replace
        );
    }

    #[test]
    fn updates_the_existing_local_api_listener() {
        let configuration = "api:\n  client:\n    credentials_path: /etc/crowdsec/local_api_credentials.yaml\n  server:\n    enable: false\n    listen_uri: 127.0.0.1:8080\ncommon:\n  log_media: stdout\n";

        let updated = central_lapi_configuration(configuration, "192.0.2.10:8080");

        assert!(updated.contains("    enable: true\n"));
        assert!(updated.contains("    listen_uri: 192.0.2.10:8080\n"));
        assert!(updated.contains("common:\n  log_media: stdout\n"));
    }

    #[test]
    fn reads_the_existing_local_api_listener() {
        let configuration = "api:\n  server:\n    enable: true\n    listen_uri: 192.0.2.10:8080\n";

        assert_eq!(
            central_lapi_listen_uri(configuration),
            Some("192.0.2.10:8080".to_string())
        );
    }

    #[test]
    fn adds_a_server_section_when_it_is_absent() {
        let updated = central_lapi_configuration("api:\n  client: {}\n", "0.0.0.0:8080");

        assert!(updated.contains("  server:\n    enable: true\n    listen_uri: 0.0.0.0:8080\n"));
    }

    #[test]
    fn validates_ip_address_and_port_listener() {
        assert!(validate_listen_uri("192.0.2.10:8080").is_ok());
        assert!(validate_listen_uri("[2001:db8::10]:8080").is_ok());
        assert!(validate_listen_uri("lapi.example.test:8080").is_err());
    }

    #[test]
    fn configures_a_remote_machine_without_a_local_api_server() {
        let configuration = "api:\n  client:\n    credentials_path: /etc/crowdsec/local_api_credentials.yaml\n  server:\n    enable: true\n    listen_uri: 127.0.0.1:8080\n";

        let updated = remote_machine_configuration(configuration);

        assert!(updated.contains("  server:\n    enable: false\n"));
        assert!(updated.contains("    listen_uri: 127.0.0.1:8080\n"));
    }

    #[test]
    fn validates_a_remote_lapi_url_with_a_host_and_port() {
        assert!(remote_lapi_url("http://192.0.2.10:8080").is_ok());
        assert!(remote_lapi_url("https://[2001:db8::10]:8443").is_ok());
        assert!(remote_lapi_url("http://lapi.example.test:8080").is_ok());
        assert!(remote_lapi_url("http://192.0.2.10").is_err());
        assert!(remote_lapi_url("http://192.0.2.10:8080/api").is_err());
    }

    #[test]
    fn validates_a_local_lapi_url_with_a_host_and_port() {
        assert!(lapi_url("http://127.0.0.1:8080").is_ok());
        assert!(lapi_url("https://[::1]:8443").is_ok());
        assert!(lapi_url("http://127.0.0.1").is_err());
        assert!(lapi_url("http://127.0.0.1:8080/api").is_err());
    }

    #[test]
    fn rejects_loopback_remote_lapi_urls() {
        for lapi_url in [
            "http://127.0.0.1:8080",
            "https://[::1]:8443",
            "https://[::ffff:127.0.0.1]:8443",
            "http://localhost:8080",
            "http://localhost.localdomain.:8080",
            "http://ip6-localhost:8080",
        ] {
            assert!(remote_lapi_url(lapi_url).is_err(), "{}", lapi_url);
        }
    }

    #[tokio::test]
    async fn does_not_echo_an_invalid_remote_lapi_url() {
        let response = check_remote_lapi_connectivity("http://user:secret@127.0.0.1:8080").await;

        assert!(!response.reachable);
        assert_eq!(response.lapi_url, None);
        assert_eq!(response.error_code.as_deref(), Some(LAPI_INVALID));
        assert_eq!(response.message, "CrowdSec Local API URL is invalid");
    }

    #[test]
    fn resolves_a_remote_lapi_ip_address_without_connecting() {
        let address = remote_lapi_socket_address("192.0.2.10", 8080).unwrap();

        assert_eq!(address.to_string(), "192.0.2.10:8080");
    }

    #[test]
    fn normalizes_remote_lapi_connection_errors() {
        assert_eq!(
            crowdsec_error_code(remote_lapi_connection_error(ErrorKind::ConnectionRefused)),
            LAPI_CONNECTION_REFUSED,
        );
        assert_eq!(
            crowdsec_error_code(remote_lapi_connection_error(ErrorKind::TimedOut)),
            LAPI_CONNECTION_TIMEOUT,
        );
        assert_eq!(
            crowdsec_error_code(remote_lapi_connection_error(ErrorKind::ConnectionReset)),
            LAPI_CONNECTION_FAILED,
        );
    }

    #[test]
    fn returns_safe_connectivity_check_responses_for_connection_failures() {
        let lapi_url = Some("http://192.0.2.10:8080".to_string());
        let refused = remote_lapi_connectivity_check_error(
            lapi_url.clone(),
            &remote_lapi_connection_error(ErrorKind::ConnectionRefused),
        );
        let timed_out = remote_lapi_connectivity_check_error(
            lapi_url,
            &remote_lapi_connection_error(ErrorKind::TimedOut),
        );

        assert!(!refused.reachable);
        assert_eq!(refused.error_code.as_deref(), Some(LAPI_CONNECTION_REFUSED));
        assert_eq!(refused.message, "CrowdSec Local API connection was refused");
        assert!(!timed_out.reachable);
        assert_eq!(
            timed_out.error_code.as_deref(),
            Some(LAPI_CONNECTION_TIMEOUT)
        );
        assert_eq!(timed_out.message, "CrowdSec Local API connection timed out");
    }

    #[test]
    fn identifies_deferred_machine_connectivity_errors() {
        let refused = remote_lapi_connection_error(ErrorKind::ConnectionRefused);
        assert_eq!(
            remote_lapi_connectivity_error_code(&refused),
            Some(LAPI_CONNECTION_REFUSED),
        );
        assert!(remote_lapi_connectivity_error_code(&FwcError::crowdsec(
            crate::crowdsec::errors::MACHINE_INVALID,
            "Invalid CrowdSec machine name",
        ))
        .is_none());
    }

    #[test]
    fn exports_only_matching_machine_credentials() {
        let credentials = machine_credentials_from_contents(
            "fwcloud-web-01",
            "url: http://192.0.2.10:8080\nlogin: fwcloud-web-01\npassword: machine-password\n",
        )
        .unwrap();

        assert_eq!(credentials.login, "fwcloud-web-01");
        assert_eq!(credentials.password, "machine-password");
        assert!(machine_credentials_from_contents(
            "fwcloud-web-02",
            "url: http://192.0.2.10:8080\nlogin: fwcloud-web-01\npassword: machine-password\n",
        )
        .is_err());
    }

    #[test]
    fn validates_machine_replication_passwords() {
        assert!(validate_machine_password("machine-password").is_ok());
        assert!(validate_machine_password("").is_err());
        assert!(validate_machine_password("invalid\npassword").is_err());
    }

    #[test]
    fn validates_machine_names_for_registration_and_removal() {
        assert!(validate_machine_name("fwcloud-machine-01").is_ok());
        assert!(validate_machine_name("fwcloud.machine_01").is_ok());
        assert!(validate_machine_name("invalid machine name").is_err());
        assert!(validate_machine_name("../../machine").is_err());
    }

    #[test]
    fn recognizes_a_removed_machine_in_lapi_diagnostics() {
        assert!(machine_reauthentication_required_message(
            "API error: ent: machine not found"
        ));
        assert!(!machine_reauthentication_required_message(
            "connection refused"
        ));
    }

    #[test]
    fn identifies_local_loopback_machine_addresses() {
        let machine = |ip_address: Option<&str>| CrowdSecMachine {
            name: "local".to_string(),
            state: CrowdSecMachineState::Validated,
            ip_address: ip_address.map(str::to_string),
            os: None,
            last_heartbeat: None,
        };

        for address in [
            "127.0.0.1",
            "127.255.255.255",
            "::1",
            "[::1]",
            "localhost",
            "LOCALHOST",
            "lo",
            "loopback",
        ] {
            assert!(machine_has_loopback_address(&machine(Some(address))));
        }
        for address in ["192.0.2.10", "::2"] {
            assert!(!machine_has_loopback_address(&machine(Some(address))));
        }
        assert!(!machine_has_loopback_address(&machine(None)));
    }

    #[test]
    fn normalizes_machine_metadata_and_last_heartbeat() {
        let machine = machine_from_json(&json!({
            "machineId": "fwcloud-machine-1",
            "isValidated": false,
            "ipAddress": "192.0.2.10",
            "os": "linux",
            "last_push": "2026-09-01T09:00:00Z",
            "last_heartbeat": "2026-09-01T10:00:00Z"
        }))
        .unwrap();

        assert_eq!(machine.name, "fwcloud-machine-1");
        assert_eq!(machine.state, CrowdSecMachineState::Pending);
        assert_eq!(machine.ip_address.as_deref(), Some("192.0.2.10"));
        assert_eq!(machine.os.as_deref(), Some("linux"));
        assert_eq!(
            machine.last_heartbeat.as_deref(),
            Some("2026-09-01T10:00:00Z")
        );
    }

    #[test]
    fn omits_invalid_machine_entries_and_credentials_from_inventory() {
        let machines = machines_from_json(&json!([
            {
                "machineId": "fwcloud-machine-2",
                "isValidated": true,
                "api_key": "must-not-be-exposed"
            },
            {
                "machineId": "invalid machine name",
                "isValidated": false
            },
            {
                "machineId": "fwcloud-machine-1",
                "isValidated": false
            }
        ]));

        let serialized = serde_json::to_value(&machines).unwrap();
        assert_eq!(machines.len(), 2);
        assert_eq!(machines[0].name, "fwcloud-machine-1");
        assert_eq!(machines[1].name, "fwcloud-machine-2");
        assert!(serialized[1].get("api_key").is_none());
    }

    fn crowdsec_error_code(error: FwcError) -> &'static str {
        match error {
            FwcError::CrowdSec { code, .. } => code,
            _ => panic!("Expected a CrowdSec error"),
        }
    }

    mod coverage_cases {
        use super::super::*;
        use serde_json::json;

        #[test]
        fn listener_backup_round_trip_and_failure_paths_are_isolated() {
            let dir = tempfile::tempdir().unwrap();
            let configuration = dir.path().join("config.yaml");
            let backup = dir.path().join("config.backup");
            assert!(!listener_backup_exists_at(&backup));
            assert!(restore_listener_backup_at(&configuration, &backup).is_err());
            remove_listener_backup_at(&backup).unwrap();
            write_listener_backup_at(&backup, "api: original\n").unwrap();
            assert!(listener_backup_exists_at(&backup));
            assert!(write_listener_backup_at(&backup, "should not overwrite").is_err());
            restore_listener_backup_at(&configuration, &backup).unwrap();
            assert_eq!(
                std::fs::read_to_string(&configuration).unwrap(),
                "api: original\n"
            );
            remove_listener_backup_at(&backup).unwrap();
            remove_listener_backup_at(&backup).unwrap();
            assert!(write_listener_backup_at(&dir.path().join("missing/backup"), "data").is_err());
            assert!(remove_listener_backup_at(dir.path()).is_err());
        }

        #[test]
        fn listener_and_machine_configuration_preserve_unrelated_sections() {
            for input in ["", "logging: info\n", "api:\n  client:\n    credentials_path: /tmp/example\nother: value\n", "api:\n  server:\n    listen_uri: 127.0.0.1:8080\n    enable: false\nother: value\n"] {
                let central = central_lapi_configuration(input, "0.0.0.0:8080");
                assert!(central.contains("enable: true"));
                assert!(central.contains("listen_uri: 0.0.0.0:8080"));
                if input.contains("other: value") { assert!(central.contains("other: value")); }
                let machine = remote_machine_configuration(&central);
                assert!(machine.contains("enable: false"));
                assert!(!machine.contains("enable: true"));
                assert_eq!(machine.ends_with('\n'), input.ends_with('\n'));
            }
        }

        #[test]
        fn machine_credentials_and_names_reject_invalid_values() {
            for name in ["", "bad/name", "white space", "nonascii-é"] {
                assert!(validate_machine_name(name).is_err());
            }
            assert!(validate_machine_name(&"a".repeat(129)).is_err());
            assert!(validate_machine_name("node-1.example_ok").is_ok());
            for password in ["", "line\nbreak", "tab\tvalue"] {
                assert!(validate_machine_password(password).is_err());
            }
            assert!(validate_machine_password(&"x".repeat(257)).is_err());
            assert!(machine_credentials_from_contents(
                "node",
                "login: other\npassword: abc\nurl: http://192.0.2.1:8080\n"
            )
            .is_err());
            assert!(machine_credentials_from_contents(
                "node",
                "login: node\npassword: ''\nurl: http://192.0.2.1:8080\n"
            )
            .is_err());
            assert!(machine_credentials_from_contents(
                "node",
                "login: node\npassword: abc\nurl: invalid\n"
            )
            .is_err());
            assert!(machine_credentials_from_contents("node", "login: node\n").is_err());
        }

        #[test]
        fn machine_json_filters_invalid_entries_and_sorts_names() {
            let machines = machines_from_json(&json!([
                {"machineId":"z-node", "isValidated":false, "ipAddress":"192.0.2.2"},
                {"machine_id":"a-node", "is_validated":true, "os":42},
                {"name":"bad/name"}, null, {"name":"m-node"}
            ]));
            assert_eq!(
                machines.iter().map(|m| m.name.as_str()).collect::<Vec<_>>(),
                vec!["a-node", "m-node", "z-node"]
            );
            assert!(matches!(machines[0].state, CrowdSecMachineState::Validated));
            assert!(matches!(machines[1].state, CrowdSecMachineState::Unknown));
            assert!(matches!(machines[2].state, CrowdSecMachineState::Pending));
            assert_eq!(machines[0].os.as_deref(), Some("42"));
            assert!(machines_from_json(&json!({})).is_empty());
        }

        #[tokio::test]
        async fn replication_cleanup_preserves_success_and_failure_results() {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("credentials.yaml");
            std::fs::write(&path, "temporary").unwrap();
            assert_eq!(
                finish_machine_replication_command(Ok(7), &path)
                    .await
                    .unwrap(),
                7
            );
            assert!(!path.exists());
            std::fs::write(&path, "temporary").unwrap();
            let error = FwcError::crowdsec(COMMAND_FAILED, "command failed");
            assert!(finish_machine_replication_command::<()>(Err(error), &path)
                .await
                .is_err());
            assert!(!path.exists());
            remove_temporary_replication_credentials_file(&path)
                .await
                .unwrap();
            assert!(remove_temporary_replication_credentials_file(dir.path())
                .await
                .is_err());
        }
    }
}
