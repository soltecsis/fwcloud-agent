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

#[macro_use]
extern crate lazy_static;

mod auth;
pub mod config;
pub mod crowdsec;
mod errors;
pub mod routes;
mod utils;
mod workers;
pub use errors::FwcError;
pub use utils::cmd::{CommandExecutor, SystemCommands};
pub use utils::ws::WsData;

use actix_web::{dev::Server, middleware, web, App, HttpServer};
use env_logger::Env;
use log::{info, warn};
use openssl::ssl::{SslAcceptor, SslFiletype, SslMethod};
use std::net::TcpListener;
use std::sync::Arc;

use crate::workers::{
    crowdsec_firewall_bouncer_statistics::CrowdSecFirewallBouncerStatisticsCollector,
    openvpn_status_collector::{OpenVPNStCollector, OpenVPNStatusSamplingConfig},
    WorkersChannels,
};
use config::Config;
use crowdsec::statistics::CrowdSecFirewallBouncerStatisticsConfigStore;

pub fn run(config: Config, listener: TcpListener) -> Result<Server, std::io::Error> {
    if config.enable_env_logger {
        env_logger::Builder::from_env(Env::default().default_filter_or("info")).init();
    }

    info!(
        "Starting fwcloud-agent application (version: {})",
        env!("CARGO_PKG_VERSION")
    );

    for warning in &config.startup_warnings {
        info!("{}", warning);
    }

    info!("Listening on: {}:{}", config.bind_ip, config.bind_port);

    OpenVPNStatusSamplingConfig::load_or_create(&config.etc_dir)?;
    let crowdsec_statistics_config = CrowdSecFirewallBouncerStatisticsConfigStore::default();

    let cfg = Arc::new(config);
    let cfg_main_thread = cfg.clone();

    // Start workers threads.
    let openvpn_st_collector = OpenVPNStCollector::new(&cfg);
    let crowdsec_statistics_collector =
        CrowdSecFirewallBouncerStatisticsCollector::new(
            &cfg.data_dir,
            crowdsec_statistics_config.clone(),
        );
    crowdsec_statistics_collector.start(cfg.clone());
    let (openvpn_st_collector_channel, collector_worker) = openvpn_st_collector.start(cfg.clone());
    let workers_channels = WorkersChannels {
        openvpn_st_collector: openvpn_st_collector_channel,
        _collector_worker: collector_worker,
    };

    let server = HttpServer::new(move || {
        App::new()
            .app_data(web::Data::new(cfg.clone()))
            .app_data(web::Data::new(crowdsec_statistics_config.clone()))
            .app_data(web::Data::new(crowdsec_statistics_collector.clone()))
            .app_data(web::Data::new(openvpn_st_collector.clone()))
            .app_data(web::Data::new(workers_channels.clone()))
            .wrap(middleware::Logger::default())
            .wrap(auth::Authorize)
            .configure(routes::routes_setup)
    })
    .workers(cfg_main_thread.workers);

    if cfg_main_thread.enable_tls {
        info!("Using secure communications (https)");
        let mut builder = SslAcceptor::mozilla_intermediate(SslMethod::tls()).unwrap();
        builder
            .set_private_key_file(
                format!("{}/key.pem", cfg_main_thread.etc_dir),
                SslFiletype::PEM,
            )
            .unwrap();
        builder
            .set_certificate_chain_file(format!("{}/cert.pem", cfg_main_thread.etc_dir))
            .unwrap();

        Ok(server.listen_openssl(listener, builder)?.run())
    } else {
        warn!("Insecure communications (http) not recommended in production");
        Ok(server.listen(listener)?.run())
    }
}
