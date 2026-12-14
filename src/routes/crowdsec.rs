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

use std::sync::Arc;

use actix_web::{delete, get, post, put, web, HttpResponse};
use log::debug;

use crate::{
    config::Config,
    crowdsec::{
        alerts, bouncers, collections, console, decisions, install, lapi,
        models::{
            CrowdSecAlertsQuery, CrowdSecBouncerInstallRequest, CrowdSecBouncerRegisterRequest,
            CrowdSecBouncerReplicationRequest, CrowdSecBouncerUninstallRequest,
            CrowdSecCentralLapiConfigureRequest,
            CrowdSecCollectionAcquisitionParserSelectionRequest,
            CrowdSecCollectionAcquisitionQuery, CrowdSecCollectionAcquisitionUpdateRequest,
            CrowdSecCollectionInstallRequest, CrowdSecCollectionRemoveRequest,
            CrowdSecCollectionUpdateRequest, CrowdSecCollectionsQuery,
            CrowdSecConsoleEnrollRequest, CrowdSecDecisionsFlushRequest, CrowdSecDecisionsQuery,
            CrowdSecInstallMode, CrowdSecInstallRequest, CrowdSecLapiConnectivityCheckRequest,
            CrowdSecLapiReplicationReadinessResponse, CrowdSecMachineReplicationRequest,
            CrowdSecRemoteMachineActivationRequest, CrowdSecRemoteMachineReauthenticationRequest,
            CrowdSecRemoteMachineResumeRequest, CrowdSecUninstallRequest,
        },
        packages,
        progress::{CrowdSecProgress, CrowdSecProgressMessageType},
        statistics::{
            clear_cached_samples, CrowdSecFirewallBouncerStatisticsConfig,
            CrowdSecFirewallBouncerStatisticsConfigStore,
        },
        status, uninstall,
    },
    errors::Result,
    workers::crowdsec_firewall_bouncer_statistics::CrowdSecFirewallBouncerStatisticsCollector,
};

#[post("/crowdsec/bouncer/enable-restart")]
async fn enable_restart_crowdsec_bouncer(cfg: web::Data<Arc<Config>>) -> Result<HttpResponse> {
    let _guard = cfg.mutex.crowdsec.lock().await;
    bouncers::enable_and_restart_after_policy().await?;
    Ok(HttpResponse::Ok()
        .json(serde_json::json!({"message": "CrowdSec Firewall Bouncer enabled and restarted"})))
}

#[get("/crowdsec/bouncer/statistics")]
async fn crowdsec_bouncer_statistics(
    collector: web::Data<CrowdSecFirewallBouncerStatisticsCollector>,
) -> Result<HttpResponse> {
    Ok(HttpResponse::Ok().json(collector.samples()))
}

#[put("/crowdsec/bouncer/statistics/samples")]
async fn take_crowdsec_bouncer_statistics_samples(
    cfg: web::Data<Arc<Config>>,
    collector: web::Data<CrowdSecFirewallBouncerStatisticsCollector>,
) -> Result<HttpResponse> {
    let _guard = cfg.mutex.crowdsec.lock().await;
    Ok(HttpResponse::Ok().json(collector.take_samples()?))
}

#[get("/crowdsec/bouncer/statistics/sampling")]
async fn crowdsec_bouncer_statistics_sampling(
    cfg: web::Data<Arc<Config>>,
    store: web::Data<CrowdSecFirewallBouncerStatisticsConfigStore>,
) -> Result<HttpResponse> {
    let configuration = crowdsec_bouncer_statistics_configuration(&cfg, &store).await?;
    Ok(HttpResponse::Ok().json(configuration))
}

#[put("/crowdsec/bouncer/statistics/sampling")]
async fn update_crowdsec_bouncer_statistics_sampling(
    cfg: web::Data<Arc<Config>>,
    store: web::Data<CrowdSecFirewallBouncerStatisticsConfigStore>,
    configuration: web::Json<CrowdSecFirewallBouncerStatisticsConfig>,
) -> Result<HttpResponse> {
    configuration
        .validate()
        .map_err(|error| crate::errors::FwcError::BadRequest(error.to_string()))?;
    ensure_crowdsec_statistics_available().await?;

    let _guard = cfg.mutex.crowdsec.lock().await;
    configuration.save(&cfg.etc_dir)?;
    store.replace(configuration.into_inner())?;

    Ok(HttpResponse::Ok().finish())
}

async fn crowdsec_bouncer_statistics_configuration(
    cfg: &web::Data<Arc<Config>>,
    store: &web::Data<CrowdSecFirewallBouncerStatisticsConfigStore>,
) -> Result<CrowdSecFirewallBouncerStatisticsConfig> {
    ensure_crowdsec_statistics_available().await?;

    if let Some(configuration) = store.configuration()? {
        return Ok(configuration);
    }

    let _guard = cfg.mutex.crowdsec.lock().await;
    let configuration = CrowdSecFirewallBouncerStatisticsConfig::load_or_create(&cfg.etc_dir)?;
    store.replace(configuration.clone())?;

    Ok(configuration)
}

async fn ensure_crowdsec_statistics_available() -> Result<()> {
    if !packages::crowdsec_package_is_installed().await? {
        Err(crate::errors::FwcError::crowdsec(
            crate::crowdsec::errors::NOT_INSTALLED,
            "CrowdSec is not installed",
        ))?;
    }

    if bouncers::configured_backend().await?.is_none() {
        return Err(crate::errors::FwcError::crowdsec(
            crate::crowdsec::errors::FIREWALL_INTEGRATION_INVALID,
            "CrowdSec Firewall Bouncer is not configured",
        ));
    }

    Ok(())
}

#[post("/crowdsec/transitions/preflight")]
async fn preflight_crowdsec_transition(
    cfg: web::Data<Arc<Config>>,
    request: web::Json<crate::crowdsec::transitions::TransitionPrepareRequest>,
) -> Result<HttpResponse> {
    let progress = CrowdSecProgress::from_request(&cfg, request.ws_id)?;
    let _guard = cfg.mutex.crowdsec.lock().await;
    match crate::crowdsec::transitions::preflight(&request, &progress).await {
        Ok(response) => Ok(HttpResponse::Ok().json(response)),
        Err(error) => {
            progress.typed_message(
                CrowdSecProgressMessageType::Error,
                "CrowdSec transition validation failed",
            );
            Err(error)
        }
    }
}

#[post("/crowdsec/transitions/prepare")]
async fn prepare_crowdsec_transition(
    cfg: web::Data<Arc<Config>>,
    request: web::Json<crate::crowdsec::transitions::TransitionPrepareRequest>,
) -> Result<HttpResponse> {
    let progress = CrowdSecProgress::from_request(&cfg, request.ws_id)?;
    let _guard = cfg.mutex.crowdsec.lock().await;
    if !request.authority_changed
        && request.expected.mode == crate::crowdsec::transitions::TransitionMode::Machine
        && request.target.mode == crate::crowdsec::transitions::TransitionMode::Machine
        && request.expected.local_remediation != request.target.local_remediation
    {
        Ok(HttpResponse::Ok().json(
            crate::crowdsec::transitions::remediation::prepare(&cfg.data_dir, &request, &progress)
                .await?,
        ))
    } else if request.authority_changed
        && request.target.mode == crate::crowdsec::transitions::TransitionMode::Machine
    {
        Ok(HttpResponse::Ok().json(
            crate::crowdsec::transitions::remote::prepare(&cfg.data_dir, &request, &progress)
                .await?,
        ))
    } else if request.authority_changed
        && request.target.mode == crate::crowdsec::transitions::TransitionMode::Lapi
    {
        Ok(HttpResponse::Ok().json(
            crate::crowdsec::transitions::local_lapi::prepare(&cfg.data_dir, &request, &progress)
                .await?,
        ))
    } else {
        Ok(HttpResponse::Ok().json(
            crate::crowdsec::transitions::address::prepare(&cfg.data_dir, &request, &progress)
                .await?,
        ))
    }
}

#[post("/crowdsec/transitions/activate")]
async fn activate_crowdsec_transition(
    cfg: web::Data<Arc<Config>>,
    request: web::Json<crate::crowdsec::transitions::TransitionActivateRequest>,
) -> Result<HttpResponse> {
    let progress = CrowdSecProgress::from_request(&cfg, request.ws_id)?;
    let _guard = cfg.mutex.crowdsec.lock().await;
    if request.transition_id.is_nil() {
        return Err(crate::errors::FwcError::crowdsec(
            crate::crowdsec::errors::TRANSITION_INVALID,
            "A transition identifier is required",
        ));
    }
    match crate::crowdsec::transitions::kind(&cfg.data_dir, request.transition_id).await? {
        crate::crowdsec::transitions::TransitionKind::Address => Ok(HttpResponse::Ok().json(
            crate::crowdsec::transitions::address::activate(&cfg.data_dir, &request, &progress)
                .await?,
        )),
        crate::crowdsec::transitions::TransitionKind::Remote => Ok(HttpResponse::Ok().json(
            crate::crowdsec::transitions::remote::activate(&cfg.data_dir, &request, &progress)
                .await?,
        )),
        crate::crowdsec::transitions::TransitionKind::Remediation => Ok(HttpResponse::Ok().json(
            crate::crowdsec::transitions::remediation::activate(&cfg.data_dir, &request, &progress)
                .await?,
        )),
        crate::crowdsec::transitions::TransitionKind::Lapi => Ok(HttpResponse::Ok().json(
            crate::crowdsec::transitions::local_lapi::activate(&cfg.data_dir, &request, &progress)
                .await?,
        )),
    }
}

#[get("/crowdsec/transitions/{id}")]
async fn crowdsec_transition(
    cfg: web::Data<Arc<Config>>,
    id: web::Path<uuid::Uuid>,
) -> Result<HttpResponse> {
    let _guard = cfg.mutex.crowdsec.lock().await;
    match crate::crowdsec::transitions::kind(&cfg.data_dir, *id).await? {
        crate::crowdsec::transitions::TransitionKind::Address => Ok(HttpResponse::Ok()
            .json(crate::crowdsec::transitions::address::load(&cfg.data_dir, *id).await?)),
        crate::crowdsec::transitions::TransitionKind::Remote => Ok(HttpResponse::Ok()
            .json(crate::crowdsec::transitions::remote::load(&cfg.data_dir, *id).await?)),
        crate::crowdsec::transitions::TransitionKind::Remediation => Ok(HttpResponse::Ok()
            .json(crate::crowdsec::transitions::remediation::load(&cfg.data_dir, *id).await?)),
        crate::crowdsec::transitions::TransitionKind::Lapi => Ok(HttpResponse::Ok()
            .json(crate::crowdsec::transitions::local_lapi::load(&cfg.data_dir, *id).await?)),
    }
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct TransitionConfirmation {
    transition_id: uuid::Uuid,
    confirm: bool,
}

#[post("/crowdsec/transitions/recover")]
async fn recover_crowdsec_transition(
    cfg: web::Data<Arc<Config>>,
    request: web::Json<TransitionConfirmation>,
) -> Result<HttpResponse> {
    let _guard = cfg.mutex.crowdsec.lock().await;
    if !request.confirm {
        return Err(crate::errors::FwcError::crowdsec(
            crate::crowdsec::errors::TRANSITION_INVALID,
            "Explicit confirmation is required",
        ));
    }
    let kind = crate::crowdsec::transitions::kind(&cfg.data_dir, request.transition_id).await?;
    let already_restored = match kind {
        crate::crowdsec::transitions::TransitionKind::Address => {
            crate::crowdsec::transitions::address::load(&cfg.data_dir, request.transition_id)
                .await?
                .phase
                == crate::crowdsec::transitions::TransitionPhase::RolledBack
        }
        crate::crowdsec::transitions::TransitionKind::Remote => {
            crate::crowdsec::transitions::remote::load(&cfg.data_dir, request.transition_id)
                .await?
                .phase
                == crate::crowdsec::transitions::TransitionPhase::RolledBack
        }
        crate::crowdsec::transitions::TransitionKind::Remediation => {
            crate::crowdsec::transitions::remediation::load(&cfg.data_dir, request.transition_id)
                .await?
                .phase
                == crate::crowdsec::transitions::TransitionPhase::RolledBack
        }
        crate::crowdsec::transitions::TransitionKind::Lapi => {
            crate::crowdsec::transitions::local_lapi::load(&cfg.data_dir, request.transition_id)
                .await?
                .phase
                == crate::crowdsec::transitions::TransitionPhase::RolledBack
        }
    };
    match kind {
        crate::crowdsec::transitions::TransitionKind::Address => {
            crate::crowdsec::transitions::address::recover(&cfg.data_dir, request.transition_id)
                .await?;
        }
        crate::crowdsec::transitions::TransitionKind::Remote => {
            crate::crowdsec::transitions::remote::recover(&cfg.data_dir, request.transition_id)
                .await?;
        }
        crate::crowdsec::transitions::TransitionKind::Remediation => {
            crate::crowdsec::transitions::remediation::recover(
                &cfg.data_dir,
                request.transition_id,
            )
            .await?;
        }
        crate::crowdsec::transitions::TransitionKind::Lapi => {
            crate::crowdsec::transitions::local_lapi::recover(&cfg.data_dir, request.transition_id)
                .await?;
        }
    }
    Ok(
        HttpResponse::Ok().json(crate::crowdsec::transitions::TransitionRecoveryResponse {
            transition_id: request.transition_id,
            outcome: if already_restored {
                crate::crowdsec::transitions::TransitionRecoveryOutcome::AlreadyRestored
            } else {
                crate::crowdsec::transitions::TransitionRecoveryOutcome::Restored
            },
        }),
    )
}

#[post("/crowdsec/transitions/finalize")]
async fn finalize_crowdsec_transition(
    cfg: web::Data<Arc<Config>>,
    store: web::Data<CrowdSecFirewallBouncerStatisticsConfigStore>,
    request: web::Json<TransitionConfirmation>,
) -> Result<HttpResponse> {
    let _guard = cfg.mutex.crowdsec.lock().await;
    if !request.confirm {
        return Err(crate::errors::FwcError::crowdsec(
            crate::crowdsec::errors::TRANSITION_INVALID,
            "Explicit confirmation is required",
        ));
    }
    match crate::crowdsec::transitions::kind(&cfg.data_dir, request.transition_id).await? {
        crate::crowdsec::transitions::TransitionKind::Address => {
            let transition =
                crate::crowdsec::transitions::address::load(&cfg.data_dir, request.transition_id)
                    .await?;
            let response = crate::crowdsec::transitions::address::finalize(
                &cfg.data_dir,
                request.transition_id,
            )
            .await?;
            synchronize_crowdsec_bouncer_statistics_configuration(
                &cfg,
                &store,
                transition.target.local_remediation,
            )
            .await?;
            Ok(HttpResponse::Ok().json(response))
        }
        crate::crowdsec::transitions::TransitionKind::Remote => {
            let transition =
                crate::crowdsec::transitions::remote::load(&cfg.data_dir, request.transition_id)
                    .await?;
            let response = crate::crowdsec::transitions::remote::finalize(
                &cfg.data_dir,
                request.transition_id,
            )
            .await?;
            synchronize_crowdsec_bouncer_statistics_configuration(
                &cfg,
                &store,
                transition.target.local_remediation,
            )
            .await?;
            Ok(HttpResponse::Ok().json(response))
        }
        crate::crowdsec::transitions::TransitionKind::Remediation => {
            let transition = crate::crowdsec::transitions::remediation::load(
                &cfg.data_dir,
                request.transition_id,
            )
            .await?;
            let response = crate::crowdsec::transitions::remediation::finalize(
                &cfg.data_dir,
                request.transition_id,
            )
            .await?;
            synchronize_crowdsec_bouncer_statistics_configuration(
                &cfg,
                &store,
                transition.target.local_remediation,
            )
            .await?;
            Ok(HttpResponse::Ok().json(response))
        }
        crate::crowdsec::transitions::TransitionKind::Lapi => {
            let transition = crate::crowdsec::transitions::local_lapi::load(
                &cfg.data_dir,
                request.transition_id,
            )
            .await?;
            let response = crate::crowdsec::transitions::local_lapi::finalize(
                &cfg.data_dir,
                request.transition_id,
            )
            .await?;
            synchronize_crowdsec_bouncer_statistics_configuration(
                &cfg,
                &store,
                transition.target.local_remediation,
            )
            .await?;
            Ok(HttpResponse::Ok().json(response))
        }
    }
}

#[get("/crowdsec/status")]
async fn crowdsec_status(cfg: web::Data<Arc<Config>>) -> Result<HttpResponse> {
    let response = {
        debug!("Locking CrowdSec mutex (thread id: {})", thread_id::get());
        let mutex = Arc::clone(&cfg.mutex.crowdsec);
        let _mutex_data = mutex.lock().await;
        debug!("CrowdSec mutex locked (thread id: {})", thread_id::get());

        let status_result = status::status().await;

        debug!("Releasing CrowdSec mutex (thread id: {})", thread_id::get());
        status_result?
    };

    Ok(HttpResponse::Ok().json(response))
}

#[get("/crowdsec/collections")]
async fn crowdsec_collections(
    cfg: web::Data<Arc<Config>>,
    query: web::Query<CrowdSecCollectionsQuery>,
) -> Result<HttpResponse> {
    let response = {
        debug!("Locking CrowdSec mutex (thread id: {})", thread_id::get());
        let mutex = Arc::clone(&cfg.mutex.crowdsec);
        let _mutex_data = mutex.lock().await;
        debug!("CrowdSec mutex locked (thread id: {})", thread_id::get());

        let collections_result = collections::list(query.installed.unwrap_or(false)).await;

        debug!("Releasing CrowdSec mutex (thread id: {})", thread_id::get());
        collections_result?
    };

    Ok(HttpResponse::Ok().json(response))
}

#[get("/crowdsec/collections/acquisition")]
async fn crowdsec_collection_acquisition(
    cfg: web::Data<Arc<Config>>,
    query: web::Query<CrowdSecCollectionAcquisitionQuery>,
) -> Result<HttpResponse> {
    let response = {
        let _guard = cfg.mutex.crowdsec.lock().await;
        collections::managed_acquisition(&query.name).await?
    };

    Ok(HttpResponse::Ok().json(response))
}

#[put("/crowdsec/collections/acquisition")]
async fn update_crowdsec_collection_acquisition(
    cfg: web::Data<Arc<Config>>,
    request: web::Json<CrowdSecCollectionAcquisitionUpdateRequest>,
) -> Result<HttpResponse> {
    let response = {
        let _guard = cfg.mutex.crowdsec.lock().await;
        crate::crowdsec::transitions::address::ensure_idle(&cfg.data_dir).await?;
        collections::update_managed_acquisition(&request.name, &request.log_paths).await?
    };

    Ok(HttpResponse::Ok().json(response))
}

#[put("/crowdsec/collections/acquisition/parser")]
async fn select_crowdsec_collection_acquisition_parser(
    cfg: web::Data<Arc<Config>>,
    request: web::Json<CrowdSecCollectionAcquisitionParserSelectionRequest>,
) -> Result<HttpResponse> {
    let response = {
        let _guard = cfg.mutex.crowdsec.lock().await;
        crate::crowdsec::transitions::address::ensure_idle(&cfg.data_dir).await?;
        collections::select_managed_acquisition_parser(&request.name, &request.label_type).await?
    };

    Ok(HttpResponse::Ok().json(response))
}

#[post("/crowdsec/collections/install")]
async fn install_crowdsec_collection(
    cfg: web::Data<Arc<Config>>,
    request: web::Json<CrowdSecCollectionInstallRequest>,
) -> Result<HttpResponse> {
    let response = {
        debug!("Locking CrowdSec mutex (thread id: {})", thread_id::get());
        let mutex = Arc::clone(&cfg.mutex.crowdsec);
        let _mutex_data = mutex.lock().await;
        crate::crowdsec::transitions::address::ensure_idle(&cfg.data_dir).await?;
        debug!("CrowdSec mutex locked (thread id: {})", thread_id::get());

        let install_result = collections::install(&request.name).await;

        debug!("Releasing CrowdSec mutex (thread id: {})", thread_id::get());
        install_result?
    };

    Ok(HttpResponse::Ok().json(response))
}

#[post("/crowdsec/collections/remove")]
async fn remove_crowdsec_collection(
    cfg: web::Data<Arc<Config>>,
    request: web::Json<CrowdSecCollectionRemoveRequest>,
) -> Result<HttpResponse> {
    let response = {
        debug!("Locking CrowdSec mutex (thread id: {})", thread_id::get());
        let mutex = Arc::clone(&cfg.mutex.crowdsec);
        let _mutex_data = mutex.lock().await;
        crate::crowdsec::transitions::address::ensure_idle(&cfg.data_dir).await?;
        debug!("CrowdSec mutex locked (thread id: {})", thread_id::get());

        let remove_result = collections::remove(&request.name).await;

        debug!("Releasing CrowdSec mutex (thread id: {})", thread_id::get());
        remove_result?
    };

    Ok(HttpResponse::Ok().json(response))
}

#[post("/crowdsec/collections/update")]
async fn update_crowdsec_collections(
    cfg: web::Data<Arc<Config>>,
    _request: web::Json<CrowdSecCollectionUpdateRequest>,
) -> Result<HttpResponse> {
    let response = {
        debug!("Locking CrowdSec mutex (thread id: {})", thread_id::get());
        let mutex = Arc::clone(&cfg.mutex.crowdsec);
        let _mutex_data = mutex.lock().await;
        crate::crowdsec::transitions::address::ensure_idle(&cfg.data_dir).await?;
        debug!("CrowdSec mutex locked (thread id: {})", thread_id::get());

        let update_result = collections::update().await;

        debug!("Releasing CrowdSec mutex (thread id: {})", thread_id::get());
        update_result?
    };

    Ok(HttpResponse::Ok().json(response))
}

#[get("/crowdsec/console/status")]
async fn crowdsec_console_status(cfg: web::Data<Arc<Config>>) -> Result<HttpResponse> {
    let response = {
        debug!("Locking CrowdSec mutex (thread id: {})", thread_id::get());
        let mutex = Arc::clone(&cfg.mutex.crowdsec);
        let _mutex_data = mutex.lock().await;
        debug!("CrowdSec mutex locked (thread id: {})", thread_id::get());

        let status_result = console::status().await;

        debug!("Releasing CrowdSec mutex (thread id: {})", thread_id::get());
        status_result?
    };

    Ok(HttpResponse::Ok().json(response))
}

#[post("/crowdsec/console/enroll")]
async fn enroll_crowdsec_console(
    cfg: web::Data<Arc<Config>>,
    request: web::Json<CrowdSecConsoleEnrollRequest>,
) -> Result<HttpResponse> {
    let response = {
        debug!("Locking CrowdSec mutex (thread id: {})", thread_id::get());
        let mutex = Arc::clone(&cfg.mutex.crowdsec);
        let _mutex_data = mutex.lock().await;
        crate::crowdsec::transitions::address::ensure_idle(&cfg.data_dir).await?;
        debug!("CrowdSec mutex locked (thread id: {})", thread_id::get());

        let enroll_result = console::enroll(
            &request.enrollment_key,
            request.name.as_deref(),
            request.tags.as_deref(),
        )
        .await;

        debug!("Releasing CrowdSec mutex (thread id: {})", thread_id::get());
        enroll_result?
    };

    Ok(HttpResponse::Ok()
        .json(crate::crowdsec::models::CrowdSecConsoleEnrollResponse { status: response }))
}

#[get("/crowdsec/decisions")]
async fn crowdsec_decisions(
    cfg: web::Data<Arc<Config>>,
    query: web::Query<CrowdSecDecisionsQuery>,
) -> Result<HttpResponse> {
    let response = {
        debug!("Locking CrowdSec mutex (thread id: {})", thread_id::get());
        let mutex = Arc::clone(&cfg.mutex.crowdsec);
        let _mutex_data = mutex.lock().await;
        debug!("CrowdSec mutex locked (thread id: {})", thread_id::get());

        let decisions_result = decisions::list(&query).await;

        debug!("Releasing CrowdSec mutex (thread id: {})", thread_id::get());
        decisions_result?
    };

    Ok(HttpResponse::Ok().json(response))
}

#[delete("/crowdsec/decisions/{id}")]
async fn delete_crowdsec_decision(
    cfg: web::Data<Arc<Config>>,
    id: web::Path<String>,
) -> Result<HttpResponse> {
    let response = {
        debug!("Locking CrowdSec mutex (thread id: {})", thread_id::get());
        let mutex = Arc::clone(&cfg.mutex.crowdsec);
        let _mutex_data = mutex.lock().await;
        crate::crowdsec::transitions::address::ensure_idle(&cfg.data_dir).await?;
        debug!("CrowdSec mutex locked (thread id: {})", thread_id::get());

        let delete_result = decisions::delete(&id).await;

        debug!("Releasing CrowdSec mutex (thread id: {})", thread_id::get());
        delete_result?
    };

    Ok(HttpResponse::Ok().json(response))
}

#[post("/crowdsec/decisions/flush")]
async fn flush_crowdsec_decisions(
    cfg: web::Data<Arc<Config>>,
    request: web::Json<CrowdSecDecisionsFlushRequest>,
) -> Result<HttpResponse> {
    decisions::require_flush_confirmation(request.confirm)?;

    let response = {
        debug!("Locking CrowdSec mutex (thread id: {})", thread_id::get());
        let mutex = Arc::clone(&cfg.mutex.crowdsec);
        let _mutex_data = mutex.lock().await;
        crate::crowdsec::transitions::address::ensure_idle(&cfg.data_dir).await?;
        debug!("CrowdSec mutex locked (thread id: {})", thread_id::get());

        let flush_result = decisions::flush().await;

        debug!("Releasing CrowdSec mutex (thread id: {})", thread_id::get());
        flush_result?
    };

    Ok(HttpResponse::Ok().json(response))
}

#[get("/crowdsec/alerts")]
async fn crowdsec_alerts(
    cfg: web::Data<Arc<Config>>,
    query: web::Query<CrowdSecAlertsQuery>,
) -> Result<HttpResponse> {
    let response = {
        debug!("Locking CrowdSec mutex (thread id: {})", thread_id::get());
        let mutex = Arc::clone(&cfg.mutex.crowdsec);
        let _mutex_data = mutex.lock().await;
        debug!("CrowdSec mutex locked (thread id: {})", thread_id::get());

        let alerts_result = alerts::list(&query).await;

        debug!("Releasing CrowdSec mutex (thread id: {})", thread_id::get());
        alerts_result?
    };

    Ok(HttpResponse::Ok().json(response))
}

#[get("/crowdsec/bouncers")]
async fn crowdsec_bouncers(cfg: web::Data<Arc<Config>>) -> Result<HttpResponse> {
    let response = {
        debug!("Locking CrowdSec mutex (thread id: {})", thread_id::get());
        let mutex = Arc::clone(&cfg.mutex.crowdsec);
        let _mutex_data = mutex.lock().await;
        debug!("CrowdSec mutex locked (thread id: {})", thread_id::get());

        let bouncers_result = bouncers::list().await;

        debug!("Releasing CrowdSec mutex (thread id: {})", thread_id::get());
        bouncers_result?
    };

    Ok(HttpResponse::Ok().json(response))
}

#[post("/crowdsec/lapi/central/configure")]
async fn configure_crowdsec_central_lapi(
    cfg: web::Data<Arc<Config>>,
    request: web::Json<CrowdSecCentralLapiConfigureRequest>,
) -> Result<HttpResponse> {
    let response = {
        debug!("Locking CrowdSec mutex (thread id: {})", thread_id::get());
        let mutex = Arc::clone(&cfg.mutex.crowdsec);
        let _mutex_data = mutex.lock().await;
        crate::crowdsec::transitions::address::ensure_idle(&cfg.data_dir).await?;
        debug!("CrowdSec mutex locked (thread id: {})", thread_id::get());

        let configure_result = lapi::configure_central(&request.listen_uri).await;

        debug!("Releasing CrowdSec mutex (thread id: {})", thread_id::get());
        configure_result?
    };

    Ok(HttpResponse::Ok().json(response))
}

#[get("/crowdsec/lapi/replication/readiness")]
async fn crowdsec_lapi_replication_readiness(cfg: web::Data<Arc<Config>>) -> Result<HttpResponse> {
    let response: CrowdSecLapiReplicationReadinessResponse = {
        debug!("Locking CrowdSec mutex (thread id: {})", thread_id::get());
        let mutex = Arc::clone(&cfg.mutex.crowdsec);
        let _mutex_data = mutex.lock().await;
        debug!("CrowdSec mutex locked (thread id: {})", thread_id::get());

        let readiness_result = lapi::replication_readiness().await;

        debug!("Releasing CrowdSec mutex (thread id: {})", thread_id::get());
        readiness_result?
    };

    Ok(HttpResponse::Ok().json(response))
}

#[get("/crowdsec/lapi/machines")]
async fn crowdsec_lapi_machines(cfg: web::Data<Arc<Config>>) -> Result<HttpResponse> {
    let response = {
        debug!("Locking CrowdSec mutex (thread id: {})", thread_id::get());
        let mutex = Arc::clone(&cfg.mutex.crowdsec);
        let _mutex_data = mutex.lock().await;
        debug!("CrowdSec mutex locked (thread id: {})", thread_id::get());

        let machines_result = lapi::machines().await;

        debug!("Releasing CrowdSec mutex (thread id: {})", thread_id::get());
        machines_result?
    };

    Ok(HttpResponse::Ok().json(response))
}

#[post("/crowdsec/lapi/connectivity")]
async fn check_crowdsec_lapi_connectivity(
    request: web::Json<CrowdSecLapiConnectivityCheckRequest>,
) -> Result<HttpResponse> {
    Ok(HttpResponse::Ok().json(lapi::check_remote_lapi_connectivity(&request.lapi_url).await))
}

#[post("/crowdsec/machines/{name}/credentials/export")]
async fn export_crowdsec_machine_credentials(
    cfg: web::Data<Arc<Config>>,
    name: web::Path<String>,
) -> Result<HttpResponse> {
    let response = {
        debug!("Locking CrowdSec mutex (thread id: {})", thread_id::get());
        let mutex = Arc::clone(&cfg.mutex.crowdsec);
        let _mutex_data = mutex.lock().await;
        // A remote-role transition registers the Machine before it can be replicated.
        // Its generated credentials must therefore remain exportable while that
        // transition waits for central LAPI validation.
        debug!("CrowdSec mutex locked (thread id: {})", thread_id::get());

        let credentials_result = lapi::export_machine_credentials(&name).await;

        debug!("Releasing CrowdSec mutex (thread id: {})", thread_id::get());
        credentials_result?
    };

    Ok(HttpResponse::Ok().json(response))
}

#[post("/crowdsec/lapi/machines/replicate")]
async fn replicate_crowdsec_lapi_machine(
    cfg: web::Data<Arc<Config>>,
    request: web::Json<CrowdSecMachineReplicationRequest>,
) -> Result<HttpResponse> {
    let response = {
        debug!("Locking CrowdSec mutex (thread id: {})", thread_id::get());
        let mutex = Arc::clone(&cfg.mutex.crowdsec);
        let _mutex_data = mutex.lock().await;
        crate::crowdsec::transitions::address::ensure_idle(&cfg.data_dir).await?;
        debug!("CrowdSec mutex locked (thread id: {})", thread_id::get());

        let replication_result = lapi::replicate_machine(&request.name, &request.password).await;

        debug!("Releasing CrowdSec mutex (thread id: {})", thread_id::get());
        replication_result?
    };

    Ok(HttpResponse::Ok().json(response))
}

#[post("/crowdsec/lapi/machines/{name}/validate")]
async fn validate_crowdsec_lapi_machine(
    cfg: web::Data<Arc<Config>>,
    name: web::Path<String>,
) -> Result<HttpResponse> {
    let response = {
        debug!("Locking CrowdSec mutex (thread id: {})", thread_id::get());
        let mutex = Arc::clone(&cfg.mutex.crowdsec);
        let _mutex_data = mutex.lock().await;
        crate::crowdsec::transitions::address::ensure_idle(&cfg.data_dir).await?;
        debug!("CrowdSec mutex locked (thread id: {})", thread_id::get());

        let validate_result = lapi::validate_machine(&name).await;

        debug!("Releasing CrowdSec mutex (thread id: {})", thread_id::get());
        validate_result?
    };

    Ok(HttpResponse::Ok().json(response))
}

#[post("/crowdsec/lapi/machines/activate")]
async fn activate_crowdsec_remote_machine(
    cfg: web::Data<Arc<Config>>,
    request: web::Json<CrowdSecRemoteMachineActivationRequest>,
) -> Result<HttpResponse> {
    let progress = CrowdSecProgress::from_request(&cfg, request.ws_id)?;
    let response = {
        debug!("Locking CrowdSec mutex (thread id: {})", thread_id::get());
        let mutex = Arc::clone(&cfg.mutex.crowdsec);
        let _mutex_data = mutex.lock().await;
        crate::crowdsec::transitions::address::ensure_idle(&cfg.data_dir).await?;
        debug!("CrowdSec mutex locked (thread id: {})", thread_id::get());

        let activation_result = lapi::activate_remote_machine(
            &request.machine_name,
            request.local_remediation,
            request.backend,
            request.bouncer_api_key.as_deref(),
            Some(&progress),
        )
        .await;

        debug!("Releasing CrowdSec mutex (thread id: {})", thread_id::get());
        match activation_result {
            Ok(response) => response,
            Err(error) => {
                emit_progress_error(&progress, "CrowdSec machine activation failed");
                return Err(error);
            }
        }
    };

    Ok(HttpResponse::Ok().json(response))
}

#[post("/crowdsec/lapi/machines/reauthenticate")]
async fn reauthenticate_crowdsec_remote_machine(
    cfg: web::Data<Arc<Config>>,
    request: web::Json<CrowdSecRemoteMachineReauthenticationRequest>,
) -> Result<HttpResponse> {
    let progress = CrowdSecProgress::from_request(&cfg, request.ws_id)?;
    let response = {
        let mutex = Arc::clone(&cfg.mutex.crowdsec);
        let _mutex_data = mutex.lock().await;
        crate::crowdsec::transitions::address::ensure_idle(&cfg.data_dir).await?;
        lapi::reauthenticate_remote_machine(
            &request.machine_name,
            &request.lapi_url,
            Some(&progress),
        )
        .await?
    };

    Ok(HttpResponse::Ok().json(response))
}

#[post("/crowdsec/lapi/machines/resume")]
async fn resume_crowdsec_remote_machine(
    cfg: web::Data<Arc<Config>>,
    request: web::Json<CrowdSecRemoteMachineResumeRequest>,
) -> Result<HttpResponse> {
    let progress = CrowdSecProgress::from_request(&cfg, request.ws_id)?;
    let response = {
        let mutex = Arc::clone(&cfg.mutex.crowdsec);
        let _mutex_data = mutex.lock().await;
        crate::crowdsec::transitions::address::ensure_idle(&cfg.data_dir).await?;
        lapi::resume_remote_machine(
            &request.machine_name,
            request.local_remediation,
            Some(&progress),
        )
        .await?
    };

    Ok(HttpResponse::Ok().json(response))
}

#[delete("/crowdsec/lapi/machines/{name}")]
async fn remove_crowdsec_lapi_machine(
    cfg: web::Data<Arc<Config>>,
    name: web::Path<String>,
) -> Result<HttpResponse> {
    let response = {
        debug!("Locking CrowdSec mutex (thread id: {})", thread_id::get());
        let mutex = Arc::clone(&cfg.mutex.crowdsec);
        let _mutex_data = mutex.lock().await;
        crate::crowdsec::transitions::address::ensure_idle(&cfg.data_dir).await?;
        debug!("CrowdSec mutex locked (thread id: {})", thread_id::get());

        let remove_result = lapi::remove_machine(&name).await;

        debug!("Releasing CrowdSec mutex (thread id: {})", thread_id::get());
        remove_result?
    };

    Ok(HttpResponse::Ok().json(response))
}

#[post("/crowdsec/bouncers/register")]
async fn register_crowdsec_bouncer(
    cfg: web::Data<Arc<Config>>,
    request: web::Json<CrowdSecBouncerRegisterRequest>,
) -> Result<HttpResponse> {
    let response = {
        debug!("Locking CrowdSec mutex (thread id: {})", thread_id::get());
        let mutex = Arc::clone(&cfg.mutex.crowdsec);
        let _mutex_data = mutex.lock().await;
        crate::crowdsec::transitions::address::ensure_idle(&cfg.data_dir).await?;
        debug!("CrowdSec mutex locked (thread id: {})", thread_id::get());

        let register_result = bouncers::register(&request.name).await;

        debug!("Releasing CrowdSec mutex (thread id: {})", thread_id::get());
        register_result?
    };

    Ok(HttpResponse::Ok().json(response))
}

#[post("/crowdsec/lapi/bouncers/replicate")]
async fn replicate_crowdsec_lapi_bouncer(
    cfg: web::Data<Arc<Config>>,
    request: web::Json<CrowdSecBouncerReplicationRequest>,
) -> Result<HttpResponse> {
    let response = {
        debug!("Locking CrowdSec mutex (thread id: {})", thread_id::get());
        let mutex = Arc::clone(&cfg.mutex.crowdsec);
        let _mutex_data = mutex.lock().await;
        crate::crowdsec::transitions::address::ensure_idle(&cfg.data_dir).await?;
        debug!("CrowdSec mutex locked (thread id: {})", thread_id::get());

        let replication_result = bouncers::replicate(&request.name, &request.api_key).await;

        debug!("Releasing CrowdSec mutex (thread id: {})", thread_id::get());
        replication_result?
    };

    Ok(HttpResponse::Ok().json(response))
}

#[delete("/crowdsec/bouncers/{name}")]
async fn remove_crowdsec_bouncer(
    cfg: web::Data<Arc<Config>>,
    name: web::Path<String>,
) -> Result<HttpResponse> {
    let response = {
        debug!("Locking CrowdSec mutex (thread id: {})", thread_id::get());
        let mutex = Arc::clone(&cfg.mutex.crowdsec);
        let _mutex_data = mutex.lock().await;
        crate::crowdsec::transitions::address::ensure_idle(&cfg.data_dir).await?;
        debug!("CrowdSec mutex locked (thread id: {})", thread_id::get());

        let remove_result = bouncers::remove(&name).await;

        debug!("Releasing CrowdSec mutex (thread id: {})", thread_id::get());
        remove_result?
    };

    Ok(HttpResponse::Ok().json(response))
}

#[post("/crowdsec/install")]
async fn install_crowdsec(
    cfg: web::Data<Arc<Config>>,
    store: web::Data<CrowdSecFirewallBouncerStatisticsConfigStore>,
    request: web::Json<CrowdSecInstallRequest>,
) -> Result<HttpResponse> {
    let progress = CrowdSecProgress::from_request(&cfg, request.ws_id)?;
    let response = {
        debug!("Locking CrowdSec mutex (thread id: {})", thread_id::get());
        let mutex = Arc::clone(&cfg.mutex.crowdsec);
        let _mutex_data = mutex.lock().await;
        crate::crowdsec::transitions::address::ensure_idle(&cfg.data_dir).await?;
        debug!("CrowdSec mutex locked (thread id: {})", thread_id::get());

        let (response, bouncer_statistics_available) = match request.mode {
            CrowdSecInstallMode::Lapi => {
                persist_managed_bouncer_name(request.managed_bouncer_name.as_deref()).await?;
                let install_result =
                    install::install_with_backend_and_progress(request.backend, Some(&progress))
                        .await;
                match install_result {
                    Ok(response) => (HttpResponse::Ok().json(response), true),
                    Err(error) => {
                        emit_progress_error(
                            &progress,
                            &format!("CrowdSec installation failed: {error}"),
                        );
                        return Err(error);
                    }
                }
            }
            CrowdSecInstallMode::Machine => {
                let install_result = lapi::install_remote_machine(
                    required_machine_install_value(&request.machine_name, "machine_name")?,
                    required_machine_install_value(&request.lapi_url, "lapi_url")?,
                    request.local_remediation,
                    request.backend,
                    request.bouncer_api_key.as_deref(),
                    request.continue_without_lapi_connectivity,
                    Some(&progress),
                )
                .await;
                match install_result {
                    Ok(response) => {
                        // A pending nftables Bouncer is already configured even if it is
                        // stopped until the policy creates its sets.
                        let bouncer_statistics_available = response.local_remediation;
                        (
                            HttpResponse::Ok().json(response),
                            bouncer_statistics_available,
                        )
                    }
                    Err(error) => {
                        emit_progress_error(&progress, "CrowdSec machine installation failed");
                        return Err(error);
                    }
                }
            }
        };

        synchronize_crowdsec_bouncer_statistics_configuration(
            &cfg,
            &store,
            bouncer_statistics_available,
        )
        .await?;

        debug!("Releasing CrowdSec mutex (thread id: {})", thread_id::get());
        response
    };

    Ok(response)
}

async fn synchronize_crowdsec_bouncer_statistics_configuration(
    cfg: &web::Data<Arc<Config>>,
    store: &web::Data<CrowdSecFirewallBouncerStatisticsConfigStore>,
    bouncer_statistics_available: bool,
) -> Result<()> {
    if bouncer_statistics_available && bouncers::configured_backend().await?.is_some() {
        let configuration = CrowdSecFirewallBouncerStatisticsConfig::load_or_create(&cfg.etc_dir)?;
        store.replace(configuration)?;
    } else {
        CrowdSecFirewallBouncerStatisticsConfig::remove(&cfg.etc_dir)?;
        clear_cached_samples(&cfg.data_dir)?;
        store.clear()?;
    }

    Ok(())
}

fn required_machine_install_value<'a>(value: &'a Option<String>, field: &str) -> Result<&'a str> {
    value
        .as_deref()
        .filter(|value| !value.is_empty())
        .ok_or_else(|| {
            crate::errors::FwcError::crowdsec(
                crate::crowdsec::errors::MACHINE_INVALID,
                match field {
                    "machine_name" => "CrowdSec machine name is required",
                    "lapi_url" => "CrowdSec Local API URL is required",
                    _ => "Invalid CrowdSec machine installation request",
                },
            )
        })
}

#[post("/crowdsec/uninstall")]
async fn uninstall_crowdsec(
    cfg: web::Data<Arc<Config>>,
    store: web::Data<CrowdSecFirewallBouncerStatisticsConfigStore>,
    request: web::Json<CrowdSecUninstallRequest>,
) -> Result<HttpResponse> {
    uninstall::require_confirmation(request.confirm)?;
    let progress = CrowdSecProgress::from_request(&cfg, request.ws_id)?;

    let response = {
        debug!("Locking CrowdSec mutex (thread id: {})", thread_id::get());
        let mutex = Arc::clone(&cfg.mutex.crowdsec);
        let _mutex_data = mutex.lock().await;
        crate::crowdsec::transitions::address::ensure_idle(&cfg.data_dir).await?;
        debug!("CrowdSec mutex locked (thread id: {})", thread_id::get());

        let uninstall_result = uninstall::uninstall_with_progress(Some(&progress)).await;

        debug!("Releasing CrowdSec mutex (thread id: {})", thread_id::get());
        match uninstall_result {
            Ok(response) => {
                synchronize_crowdsec_bouncer_statistics_configuration(&cfg, &store, false).await?;
                response
            }
            Err(error) => {
                emit_progress_error(&progress, "CrowdSec uninstall failed");
                return Err(error);
            }
        }
    };

    Ok(HttpResponse::Ok().json(response))
}

#[post("/crowdsec/bouncer/install")]
async fn install_crowdsec_bouncer(
    cfg: web::Data<Arc<Config>>,
    store: web::Data<CrowdSecFirewallBouncerStatisticsConfigStore>,
    body: web::Bytes,
) -> Result<HttpResponse> {
    let request = bouncer_install_request(&body)?;
    let progress = CrowdSecProgress::from_request(&cfg, request.ws_id)?;
    let response = {
        debug!("Locking CrowdSec mutex (thread id: {})", thread_id::get());
        let mutex = Arc::clone(&cfg.mutex.crowdsec);
        let _mutex_data = mutex.lock().await;
        crate::crowdsec::transitions::address::ensure_idle(&cfg.data_dir).await?;
        debug!("CrowdSec mutex locked (thread id: {})", thread_id::get());

        persist_managed_bouncer_name(request.managed_bouncer_name.as_deref()).await?;

        let install_result =
            bouncers::install_with_backend_and_progress(request.backend, Some(&progress)).await;

        debug!("Releasing CrowdSec mutex (thread id: {})", thread_id::get());
        match install_result {
            Ok(response) => {
                synchronize_crowdsec_bouncer_statistics_configuration(&cfg, &store, true).await?;
                response
            }
            Err(error) => {
                emit_progress_error(&progress, "CrowdSec Firewall Bouncer installation failed");
                return Err(error);
            }
        }
    };

    Ok(HttpResponse::Ok().json(response))
}

fn bouncer_install_request(body: &[u8]) -> Result<CrowdSecBouncerInstallRequest> {
    if body.iter().all(u8::is_ascii_whitespace) {
        return Ok(CrowdSecBouncerInstallRequest::default());
    }

    serde_json::from_slice(body).map_err(|_| {
        crate::errors::FwcError::crowdsec(
            crate::crowdsec::errors::BOUNCER_INVALID,
            "Invalid CrowdSec Firewall Bouncer installation request",
        )
    })
}

async fn persist_managed_bouncer_name(name: Option<&str>) -> Result<()> {
    if let Some(name) = name {
        bouncers::set_managed_bouncer_name(name).await?;
    }

    Ok(())
}

#[post("/crowdsec/bouncer/uninstall")]
async fn uninstall_crowdsec_bouncer(
    cfg: web::Data<Arc<Config>>,
    store: web::Data<CrowdSecFirewallBouncerStatisticsConfigStore>,
    request: web::Json<CrowdSecBouncerUninstallRequest>,
) -> Result<HttpResponse> {
    uninstall::require_confirmation(request.confirm)?;
    let progress = CrowdSecProgress::from_request(&cfg, request.ws_id)?;

    let response = {
        debug!("Locking CrowdSec mutex (thread id: {})", thread_id::get());
        let mutex = Arc::clone(&cfg.mutex.crowdsec);
        let _mutex_data = mutex.lock().await;
        crate::crowdsec::transitions::address::ensure_idle(&cfg.data_dir).await?;
        debug!("CrowdSec mutex locked (thread id: {})", thread_id::get());

        let uninstall_result = bouncers::uninstall_with_progress(Some(&progress)).await;

        debug!("Releasing CrowdSec mutex (thread id: {})", thread_id::get());
        match uninstall_result {
            Ok(response) => {
                synchronize_crowdsec_bouncer_statistics_configuration(&cfg, &store, false).await?;
                response
            }
            Err(error) => {
                emit_progress_error(&progress, "CrowdSec Firewall Bouncer uninstall failed");
                return Err(error);
            }
        }
    };

    Ok(HttpResponse::Ok().json(response))
}

fn emit_progress_error(progress: &CrowdSecProgress, message: &str) {
    progress.typed_message(CrowdSecProgressMessageType::Error, message);
}

#[cfg(test)]
mod tests {
    use super::bouncer_install_request;
    use crate::crowdsec::models::CrowdSecFirewallBackend;
    use actix_web::{http::StatusCode, test as awtest, web, App};
    use serde_json::json;
    use std::sync::Arc;

    #[test]
    fn bouncer_install_request_defaults_to_iptables_when_empty() {
        let request = bouncer_install_request(b"").unwrap();

        assert_eq!(request.backend, CrowdSecFirewallBackend::Iptables);
    }

    #[test]
    fn bouncer_install_request_rejects_invalid_json() {
        assert!(bouncer_install_request(b"{").is_err());
    }

    #[test]
    fn bouncer_install_request_accepts_explicit_backend_and_rejects_unknown_fields() {
        let request = bouncer_install_request(
            br#"{"backend":"nftables","managed_bouncer_name":"test-bouncer"}"#,
        )
        .unwrap();
        assert_eq!(request.backend, CrowdSecFirewallBackend::Nftables);
        assert_eq!(
            request.managed_bouncer_name.as_deref(),
            Some("test-bouncer")
        );
        assert!(request.ws_id.is_none());
        assert_eq!(
            bouncer_install_request(b" \n\t").unwrap().backend,
            CrowdSecFirewallBackend::Iptables
        );
        assert!(bouncer_install_request(br#"{"backend":"unknown"}"#).is_err());
        assert!(bouncer_install_request(br#"{"unexpected":true}"#).is_err());
    }

    #[test]
    fn machine_install_requires_nonempty_name_and_lapi_url() {
        for field in ["machine_name", "lapi_url", "other"] {
            assert!(super::required_machine_install_value(&None, field).is_err());
            assert!(super::required_machine_install_value(&Some(String::new()), field).is_err());
            let value = Some("example".to_owned());
            assert_eq!(
                super::required_machine_install_value(&value, field).unwrap(),
                "example"
            );
        }
    }

    #[actix_web::test]
    async fn destructive_actions_require_confirmation_before_any_system_operation() {
        let config = Arc::new(crate::config::Config::policy_test_config(vec![]));
        let store =
            crate::crowdsec::statistics::CrowdSecFirewallBouncerStatisticsConfigStore::default();
        let app = awtest::init_service(
            App::new()
                .app_data(web::Data::new(config))
                .app_data(web::Data::new(store))
                .service(super::uninstall_crowdsec)
                .service(super::uninstall_crowdsec_bouncer)
                .service(super::flush_crowdsec_decisions),
        )
        .await;

        // A negative confirmation is rejected before any system operation.
        for (path, code, status) in [
            (
                "/crowdsec/uninstall",
                crate::crowdsec::errors::UNINSTALL_CONFIRMATION_REQUIRED,
                StatusCode::BAD_REQUEST,
            ),
            (
                "/crowdsec/bouncer/uninstall",
                crate::crowdsec::errors::UNINSTALL_CONFIRMATION_REQUIRED,
                StatusCode::BAD_REQUEST,
            ),
            (
                "/crowdsec/decisions/flush",
                crate::crowdsec::errors::DECISIONS_CONFIRMATION_REQUIRED,
                StatusCode::INTERNAL_SERVER_ERROR,
            ),
        ] {
            let request = awtest::TestRequest::post()
                .uri(path)
                .set_json(json!({ "confirm": false }))
                .to_request();
            let response = awtest::call_service(&app, request).await;
            assert_eq!(response.status(), status);
            let body: serde_json::Value = awtest::read_body_json(response).await;
            assert_eq!(body["code"], code);
        }
    }

    #[actix_web::test]
    async fn install_rejects_unknown_websocket_before_any_system_operation() {
        let config = Arc::new(crate::config::Config::policy_test_config(vec![]));
        let store =
            crate::crowdsec::statistics::CrowdSecFirewallBouncerStatisticsConfigStore::default();
        let app = awtest::init_service(
            App::new()
                .app_data(web::Data::new(config))
                .app_data(web::Data::new(store))
                .service(super::install_crowdsec),
        )
        .await;
        let request = awtest::TestRequest::post()
            .uri("/crowdsec/install")
            .set_json(json!({ "ws_id": uuid::Uuid::new_v4() }))
            .to_request();
        let response = awtest::call_service(&app, request).await;
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
        let body: serde_json::Value = awtest::read_body_json(response).await;
        assert_eq!(body["message"], "WebSocket id not found");
    }

    #[actix_web::test]
    async fn malformed_requests_are_rejected_before_system_operations() {
        let config = Arc::new(crate::config::Config::policy_test_config(vec![]));
        let store =
            crate::crowdsec::statistics::CrowdSecFirewallBouncerStatisticsConfigStore::default();
        let app = awtest::init_service(
            App::new()
                .app_data(web::Data::new(config))
                .app_data(web::Data::new(store))
                .service(super::install_crowdsec)
                .service(super::uninstall_crowdsec)
                .service(super::flush_crowdsec_decisions)
                .service(super::install_crowdsec_bouncer),
        )
        .await;

        for (path, body) in [
            ("/crowdsec/install", json!({ "mode": "unknown" })),
            ("/crowdsec/install", json!({ "unexpected": true })),
            ("/crowdsec/uninstall", json!({})),
            ("/crowdsec/decisions/flush", json!({ "confirm": "yes" })),
        ] {
            let request = awtest::TestRequest::post()
                .uri(path)
                .set_json(body)
                .to_request();
            let response = awtest::call_service(&app, request).await;
            assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{path}");
        }

        let request = awtest::TestRequest::post()
            .uri("/crowdsec/bouncer/install")
            .set_payload("{")
            .to_request();
        let response = awtest::call_service(&app, request).await;
        assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
        let body: serde_json::Value = awtest::read_body_json(response).await;
        assert_eq!(body["code"], crate::crowdsec::errors::BOUNCER_INVALID);
    }

    #[actix_web::test]
    async fn invalid_lapi_url_is_reported_without_connecting() {
        let app =
            awtest::init_service(App::new().service(super::check_crowdsec_lapi_connectivity)).await;
        let request = awtest::TestRequest::post()
            .uri("/crowdsec/lapi/connectivity")
            .set_json(json!({ "lapi_url": "not a url" }))
            .to_request();
        let response = awtest::call_service(&app, request).await;
        assert_eq!(response.status(), StatusCode::OK);
        let body: serde_json::Value = awtest::read_body_json(response).await;
        assert_eq!(body["reachable"], false);
        assert_eq!(body["error_code"], crate::crowdsec::errors::LAPI_INVALID);
        assert!(body.get("lapi_url").is_none());
    }

    #[actix_web::test]
    async fn transition_actions_reject_missing_confirmation_or_identifier() {
        let config = Arc::new(crate::config::Config::policy_test_config(vec![]));
        let store =
            crate::crowdsec::statistics::CrowdSecFirewallBouncerStatisticsConfigStore::default();
        let app = awtest::init_service(
            App::new()
                .app_data(web::Data::new(config))
                .app_data(web::Data::new(store))
                .service(super::activate_crowdsec_transition)
                .service(super::recover_crowdsec_transition)
                .service(super::finalize_crowdsec_transition),
        )
        .await;

        let id = uuid::Uuid::nil();
        for (path, body, message) in [
            (
                "/crowdsec/transitions/activate",
                json!({ "transition_id": id }),
                "A transition identifier is required",
            ),
            (
                "/crowdsec/transitions/recover",
                json!({ "transition_id": id, "confirm": false }),
                "Explicit confirmation is required",
            ),
            (
                "/crowdsec/transitions/finalize",
                json!({ "transition_id": id, "confirm": false }),
                "Explicit confirmation is required",
            ),
        ] {
            let request = awtest::TestRequest::post()
                .uri(path)
                .set_json(body)
                .to_request();
            let response = awtest::call_service(&app, request).await;
            assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{path}");
            let body: serde_json::Value = awtest::read_body_json(response).await;
            assert_eq!(
                body["code"],
                crate::crowdsec::errors::TRANSITION_INVALID,
                "{path}"
            );
            assert_eq!(body["message"], message, "{path}");
        }
    }

    #[actix_web::test]
    async fn transition_activation_rejects_unknown_websocket_before_loading_transition() {
        let config = Arc::new(crate::config::Config::policy_test_config(vec![]));
        let app = awtest::init_service(
            App::new()
                .app_data(web::Data::new(config))
                .service(super::activate_crowdsec_transition),
        )
        .await;
        let request = awtest::TestRequest::post()
            .uri("/crowdsec/transitions/activate")
            .set_json(
                json!({ "transition_id": uuid::Uuid::new_v4(), "ws_id": uuid::Uuid::new_v4() }),
            )
            .to_request();
        let response = awtest::call_service(&app, request).await;
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
        let body: serde_json::Value = awtest::read_body_json(response).await;
        assert_eq!(body["message"], "WebSocket id not found");
    }

    #[actix_web::test]
    async fn missing_transition_is_reported_without_system_operations() {
        let directory = tempfile::tempdir().unwrap();
        let mut config = crate::config::Config::policy_test_config(vec![]);
        config.data_dir = directory.path().to_str().unwrap().to_owned();
        let store =
            crate::crowdsec::statistics::CrowdSecFirewallBouncerStatisticsConfigStore::default();
        let app = awtest::init_service(
            App::new()
                .app_data(web::Data::new(Arc::new(config)))
                .app_data(web::Data::new(store))
                .service(super::crowdsec_transition)
                .service(super::activate_crowdsec_transition)
                .service(super::recover_crowdsec_transition)
                .service(super::finalize_crowdsec_transition),
        )
        .await;
        let id = uuid::Uuid::new_v4();
        let request = awtest::TestRequest::get()
            .uri(&format!("/crowdsec/transitions/{id}"))
            .to_request();
        let response = awtest::call_service(&app, request).await;
        assert_eq!(response.status(), StatusCode::NOT_IMPLEMENTED);
        let body: serde_json::Value = awtest::read_body_json(response).await;
        assert_eq!(
            body["code"],
            crate::crowdsec::errors::TRANSITION_UNSUPPORTED
        );

        for path in [
            "/crowdsec/transitions/activate",
            "/crowdsec/transitions/recover",
            "/crowdsec/transitions/finalize",
        ] {
            let body = if path.ends_with("activate") {
                json!({ "transition_id": id })
            } else {
                json!({ "transition_id": id, "confirm": true })
            };
            let request = awtest::TestRequest::post()
                .uri(path)
                .set_json(body)
                .to_request();
            let response = awtest::call_service(&app, request).await;
            assert_eq!(response.status(), StatusCode::NOT_IMPLEMENTED, "{path}");
            let body: serde_json::Value = awtest::read_body_json(response).await;
            assert_eq!(
                body["code"],
                crate::crowdsec::errors::TRANSITION_UNSUPPORTED,
                "{path}"
            );
            assert_eq!(
                body["message"], "CrowdSec transition is not found",
                "{path}"
            );
        }
    }

    #[actix_web::test]
    async fn invalid_statistics_sampling_is_rejected_before_checking_services() {
        let config = Arc::new(crate::config::Config::policy_test_config(vec![]));
        let store =
            crate::crowdsec::statistics::CrowdSecFirewallBouncerStatisticsConfigStore::default();
        let app = awtest::init_service(
            App::new()
                .app_data(web::Data::new(config))
                .app_data(web::Data::new(store))
                .service(super::update_crowdsec_bouncer_statistics_sampling),
        )
        .await;
        for (interval, samples, cache) in [(0, 1, 1), (1, 0, 1), (1, 1, 0)] {
            let request = awtest::TestRequest::put()
                .uri("/crowdsec/bouncer/statistics/sampling")
                .set_json(json!({ "enabled": true, "sampling_interval": interval, "request_max_samples": samples, "cache_max_size": cache }))
                .to_request();
            let response = awtest::call_service(&app, request).await;
            assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        }
    }

    #[actix_web::test]
    async fn statistics_routes_return_unavailable_without_configuration() {
        let directory = tempfile::tempdir().unwrap();
        let store =
            crate::crowdsec::statistics::CrowdSecFirewallBouncerStatisticsConfigStore::default();
        let collector = crate::workers::crowdsec_firewall_bouncer_statistics::CrowdSecFirewallBouncerStatisticsCollector::new(
            directory.path().to_str().unwrap(), store,
        );
        let app = awtest::init_service(
            App::new()
                .app_data(web::Data::new(Arc::new(
                    crate::config::Config::policy_test_config(vec![]),
                )))
                .app_data(web::Data::new(collector))
                .service(super::crowdsec_bouncer_statistics)
                .service(super::take_crowdsec_bouncer_statistics_samples),
        )
        .await;

        let response = awtest::call_service(
            &app,
            awtest::TestRequest::get()
                .uri("/crowdsec/bouncer/statistics")
                .to_request(),
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        let body: serde_json::Value = awtest::read_body_json(response).await;
        assert_eq!(body, json!({ "state": "unavailable", "samples": [] }));

        let response = awtest::call_service(
            &app,
            awtest::TestRequest::put()
                .uri("/crowdsec/bouncer/statistics/samples")
                .to_request(),
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        let body: serde_json::Value = awtest::read_body_json(response).await;
        assert_eq!(body, json!({ "state": "unavailable", "samples": [] }));
    }

    #[actix_web::test]
    async fn statistics_routes_read_and_consume_cached_samples_in_batches() {
        use crate::crowdsec::statistics::{
            append_cached_sample, CrowdSecFirewallBouncerCounter,
            CrowdSecFirewallBouncerStatisticsConfig, CrowdSecFirewallBouncerStatisticsConfigStore,
            CrowdSecFirewallBouncerStatisticsSample,
        };

        let directory = tempfile::tempdir().unwrap();
        let data_dir = directory.path().to_str().unwrap();
        let store = CrowdSecFirewallBouncerStatisticsConfigStore::default();
        let configuration = CrowdSecFirewallBouncerStatisticsConfig {
            request_max_samples: 1,
            ..Default::default()
        };
        store.replace(configuration.clone()).unwrap();
        for generation in [1, 2] {
            append_cached_sample(
                data_dir,
                CrowdSecFirewallBouncerStatisticsSample {
                    collected_at: "2026-01-01T00:00:00Z".to_owned(),
                    policy_generation: generation,
                    ipv4_input: CrowdSecFirewallBouncerCounter::default(),
                    ipv4_forward: CrowdSecFirewallBouncerCounter::default(),
                    ipv6_input: CrowdSecFirewallBouncerCounter::default(),
                    ipv6_forward: CrowdSecFirewallBouncerCounter::default(),
                    addresses: vec![],
                },
                configuration.cache_max_size,
            )
            .unwrap();
        }
        let collector = crate::workers::crowdsec_firewall_bouncer_statistics::CrowdSecFirewallBouncerStatisticsCollector::new(data_dir, store);
        let app = awtest::init_service(
            App::new()
                .app_data(web::Data::new(Arc::new(
                    crate::config::Config::policy_test_config(vec![]),
                )))
                .app_data(web::Data::new(collector))
                .service(super::crowdsec_bouncer_statistics)
                .service(super::take_crowdsec_bouncer_statistics_samples),
        )
        .await;

        let response = awtest::call_service(
            &app,
            awtest::TestRequest::get()
                .uri("/crowdsec/bouncer/statistics")
                .to_request(),
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        let body: serde_json::Value = awtest::read_body_json(response).await;
        assert_eq!(body["samples"].as_array().unwrap().len(), 2);

        for generation in [1, 2] {
            let response = awtest::call_service(
                &app,
                awtest::TestRequest::put()
                    .uri("/crowdsec/bouncer/statistics/samples")
                    .to_request(),
            )
            .await;
            assert_eq!(response.status(), StatusCode::OK);
            let body: serde_json::Value = awtest::read_body_json(response).await;
            assert_eq!(body["samples"].as_array().unwrap().len(), 1);
            assert_eq!(body["samples"][0]["policy_generation"], generation);
        }
        let response = awtest::call_service(
            &app,
            awtest::TestRequest::get()
                .uri("/crowdsec/bouncer/statistics")
                .to_request(),
        )
        .await;
        let body: serde_json::Value = awtest::read_body_json(response).await;
        assert_eq!(body["samples"], json!([]));
    }

    #[actix_web::test]
    async fn transition_route_rejects_invalid_persisted_state() {
        let directory = tempfile::tempdir().unwrap();
        let transition_dir = directory.path().join("crowdsec/transitions");
        std::fs::create_dir_all(&transition_dir).unwrap();
        let id = uuid::Uuid::new_v4();
        let state_path = transition_dir.join(format!("{id}.json"));
        let mut config = crate::config::Config::policy_test_config(vec![]);
        config.data_dir = directory.path().to_str().unwrap().to_owned();
        let app = awtest::init_service(
            App::new()
                .app_data(web::Data::new(Arc::new(config)))
                .service(super::crowdsec_transition),
        )
        .await;

        for state in ["{", "{}", r#"{"kind":"unknown"}"#] {
            std::fs::write(&state_path, state).unwrap();
            let request = awtest::TestRequest::get()
                .uri(&format!("/crowdsec/transitions/{id}"))
                .to_request();
            let response = awtest::call_service(&app, request).await;
            assert_eq!(response.status(), StatusCode::BAD_REQUEST);
            let body: serde_json::Value = awtest::read_body_json(response).await;
            assert_eq!(body["code"], crate::crowdsec::errors::TRANSITION_INVALID);
            assert_eq!(body["message"], "CrowdSec transition state is invalid");
        }
    }
}
