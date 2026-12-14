/*
    Copyright 2023 SOLTECSIS SOLUCIONES TECNOLOGICAS, SLU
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

use actix_web::{post, web, HttpResponse};
use serde::{Deserialize, Serialize};
use validator::Validate;

use crate::errors::Result;

#[derive(Deserialize, Serialize, Validate)]
pub struct Systemctl {
    #[validate(regex(
        path = "crate::utils::myregex::SYSTEMCTL_COMMANDS",
        message = "Invalid systemctl command"
    ))]
    pub command: String,
    #[validate(regex(
        path = "crate::utils::myregex::SYSTEMCTL_SERVICES",
        message = "Invalid systemctl service"
    ))]
    pub service: String,
}

/*
  curl -k -i -X POST -H 'X-API-Key: **************************' \
    -H "Content-Type: application/json" \
    -d '{"action":"status", "service":"openvpn"}' \
    https://localhost:33033/api/v1/systemctl
*/
#[post("/systemctl")]
async fn systemctl(
    systemctl: web::Json<Systemctl>,
    cfg: web::Data<std::sync::Arc<crate::config::Config>>,
) -> Result<HttpResponse> {
    systemctl.validate()?; // Validate input.

    cfg.command_executor.run(
        "systemctl",
        &[systemctl.command.as_ref(), systemctl.service.as_ref()],
    )
}

#[cfg(test)]
mod tests {
    use super::Systemctl;
    use validator::Validate;

    #[test]
    fn validates_crowdsec_firewall_bouncer_service() {
        for service in ["crowdsec", "crowdsec-firewall-bouncer"] {
            let request = Systemctl {
                command: "restart".to_string(),
                service: service.to_string(),
            };
            assert!(request.validate().is_ok(), "{}", service);
        }

        for service in [
            "crowdsec-firewall-bouncer-extra",
            "crowdsec-firewall-bouncer;id",
        ] {
            let request = Systemctl {
                command: "restart".to_string(),
                service: service.to_string(),
            };
            assert!(request.validate().is_err(), "{}", service);
        }
    }

    #[test]
    fn validates_openvpn_service_names() {
        for service in [
            "openvpn@firewall1",
            "openvpn-server@firewall1",
            "openvpn@firewall.example.com-01",
            "openvpn-server@firewall.example.com-01",
        ] {
            let request = Systemctl {
                command: "status".to_string(),
                service: service.to_string(),
            };
            assert!(request.validate().is_ok(), "{}", service);
        }

        for service in [
            "openvpn-server",
            "openvpn@firewall;id",
            "openvpn-server@firewall$(id)",
        ] {
            let request = Systemctl {
                command: "status".to_string(),
                service: service.to_string(),
            };
            assert!(request.validate().is_err(), "{}", service);
        }
    }
}
