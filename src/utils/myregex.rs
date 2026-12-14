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

use regex::Regex;
use std::borrow::Cow;
use validator::AsRegex;

lazy_static! {
  pub static ref IPV4: Regex = Regex::new("^(25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[0-9]{1,2})(\\.(25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[0-9]{1,2})){3}$").unwrap();
  pub static ref IPV4_LIST: Regex = Regex::new("^(((25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[0-9]{1,2})(\\.(25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[0-9]{1,2})){3})( ?))*$").unwrap();

  pub static ref IPV6: Regex = Regex::new("(^\\d{20}$)|(^((:[a-fA-F0-9]{1,4}){6}|::)ffff:(25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[0-9]{1,2})(\\.(25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[0-9]{1,2})){3}$)|(^((:[a-fA-F0-9]{1,4}){6}|::)ffff(:[a-fA-F0-9]{1,4}){2}$)|(^([a-fA-F0-9]{1,4}) (:[a-fA-F0-9]{1,4}){7}$)|(^:(:[a-fA-F0-9]{1,4}(::)?){1,6}$)|(^((::)?[a-fA-F0-9]{1,4}:){1,6}:$)|(^::$)").unwrap();
  pub static ref IPV6_LIST: Regex = Regex::new("(((^\\d{20}$)|(^((:[a-fA-F0-9]{1,4}){6}|::)ffff:(25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[0-9]{1,2})(\\.(25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[0-9]{1,2})){3}$)|(^((:[a-fA-F0-9]{1,4}){6}|::)ffff(:[a-fA-F0-9]{1,4}){2}$)|(^([a-fA-F0-9]{1,4}) (:[a-fA-F0-9]{1,4}){7}$)|(^:(:[a-fA-F0-9]{1,4}(::)?){1,6}$)|(^((::)?[a-fA-F0-9]{1,4}:){1,6}:$)))*$").unwrap();

  pub static ref ALPHA_NUM: Regex = Regex::new("^[a-zA-Z0-9]*$").unwrap();
  pub static ref ALPHA_NUM_2: Regex = Regex::new("^[a-zA-Z0-9\\-_]*$").unwrap();
  pub static ref NETWORK_INTERFACE_NAME: Regex = Regex::new("^[a-zA-Z0-9_.:-]{1,64}$").unwrap();

  pub static ref FILE_PERMISSIONS: Regex = Regex::new("^[0-7]{3}$").unwrap();
  pub static ref LINUX_USER_GROUP: Regex = Regex::new("^[a-zA-Z_]([a-zA-Z0-9_-]{0,31}|[a-zA-Z0-9_-]{0,30}\\$)$").unwrap();

  pub static ref ABSOLUTE_PATH: Regex = Regex::new("^/{1}(((/{1}\\.{1})?[a-zA-Z0-9 -_]+/?)+(\\.{1}[a-zA-Z0-9]{2,4})?)$").unwrap();
  pub static ref ABSOLUTE_PATH_LIST: Regex = Regex::new("^((/{1}(((/{1}\\.{1})?[a-zA-Z0-9 -_]+/?)+(\\.{1}[a-zA-Z0-9]{2,4})?))(,?))*$").unwrap();

  pub static ref PLUGINS_NAMES: Regex = Regex::new("^(test|openvpn|openvpn-2fa|wireguard|ipsec|geoip|ntopng|suricata|keepalived|zeek|elasticsearch|filebeat|websafety|dnssafety|kibana|logstash|isc-bind9|isc-dhcp|haproxy|irqbalance)$").unwrap();
  pub static ref PLUGINS_ACTIONS: Regex = Regex::new("^(enable|disable|info)$").unwrap();

  pub static ref SYSTEMCTL_COMMANDS: Regex = Regex::new("^(status|start|stop|restart|reload|enable|disable)$").unwrap();
  pub static ref SYSTEMCTL_SERVICES: Regex = Regex::new("^(openvpn|openvpn@[a-zA-Z0-9_.-]+|openvpn-server@[a-zA-Z0-9_.-]+|wg-quick|wg-quick@[a-zA-Z0-9_.-]+|strongswan|strongswan-starter|isc-dhcp-server|keepalived|haproxy|crowdsec|crowdsec-firewall-bouncer)$").unwrap();
}

impl AsRegex for IPV4 {
    fn as_regex(&self) -> Cow<'_, regex::Regex> {
        std::borrow::Cow::Borrowed(self)
    }
}

impl AsRegex for IPV4_LIST {
    fn as_regex(&self) -> Cow<'_, regex::Regex> {
        std::borrow::Cow::Borrowed(self)
    }
}

impl AsRegex for IPV6 {
    fn as_regex(&self) -> Cow<'_, regex::Regex> {
        std::borrow::Cow::Borrowed(self)
    }
}
impl AsRegex for IPV6_LIST {
    fn as_regex(&self) -> Cow<'_, regex::Regex> {
        std::borrow::Cow::Borrowed(self)
    }
}
impl AsRegex for ALPHA_NUM {
    fn as_regex(&self) -> Cow<'_, regex::Regex> {
        std::borrow::Cow::Borrowed(self)
    }
}
impl AsRegex for ALPHA_NUM_2 {
    fn as_regex(&self) -> Cow<'_, regex::Regex> {
        std::borrow::Cow::Borrowed(self)
    }
}
impl AsRegex for NETWORK_INTERFACE_NAME {
    fn as_regex(&self) -> Cow<'_, regex::Regex> {
        std::borrow::Cow::Borrowed(self)
    }
}

impl AsRegex for FILE_PERMISSIONS {
    fn as_regex(&self) -> Cow<'_, regex::Regex> {
        std::borrow::Cow::Borrowed(self)
    }
}

impl AsRegex for LINUX_USER_GROUP {
    fn as_regex(&self) -> Cow<'_, regex::Regex> {
        std::borrow::Cow::Borrowed(self)
    }
}

impl AsRegex for ABSOLUTE_PATH {
    fn as_regex(&self) -> Cow<'_, regex::Regex> {
        std::borrow::Cow::Borrowed(self)
    }
}

impl AsRegex for ABSOLUTE_PATH_LIST {
    fn as_regex(&self) -> Cow<'_, regex::Regex> {
        std::borrow::Cow::Borrowed(self)
    }
}

impl AsRegex for PLUGINS_NAMES {
    fn as_regex(&self) -> Cow<'_, regex::Regex> {
        std::borrow::Cow::Borrowed(self)
    }
}

impl AsRegex for PLUGINS_ACTIONS {
    fn as_regex(&self) -> Cow<'_, regex::Regex> {
        std::borrow::Cow::Borrowed(self)
    }
}

impl AsRegex for SYSTEMCTL_COMMANDS {
    fn as_regex(&self) -> Cow<'_, regex::Regex> {
        std::borrow::Cow::Borrowed(self)
    }
}

impl AsRegex for SYSTEMCTL_SERVICES {
    fn as_regex(&self) -> Cow<'_, regex::Regex> {
        std::borrow::Cow::Borrowed(self)
    }
}
