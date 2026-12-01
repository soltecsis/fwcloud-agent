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
use rand::RngExt;
use rand_distr::Alphanumeric;
use std::{
    collections::HashMap,
    env, fs,
    net::TcpListener,
    path::Path,
    sync::{Arc, Mutex},
};
use uuid::Uuid;
use validator::Validate; // A trait that the Validate derive will impl

use crate::errors::Result;
use crate::utils::ws::WsData;

pub struct MyMutex {
    pub crowdsec: Arc<tokio::sync::Mutex<u8>>,
    pub openvpn: Arc<tokio::sync::Mutex<u8>>,
    pub wireguard: Arc<tokio::sync::Mutex<u8>>,
    pub ipsec: Arc<tokio::sync::Mutex<u8>>,
    pub fwcloud_script: Arc<tokio::sync::Mutex<u8>>,
    pub daemon: Arc<tokio::sync::Mutex<u8>>,
    pub plugins: Arc<Mutex<u8>>,
}

#[derive(Validate)]
pub struct Config {
    pub etc_dir: &'static str,
    pub tmp_dir: &'static str,
    pub data_dir: &'static str,
    pub plugins_dir: &'static str,

    pub enable_env_logger: bool,
    pub startup_warnings: Vec<String>,

    #[validate(regex(path = "crate::utils::myregex::IPV4", message = "Bad IPv4 address"))]
    pub bind_ip: String,

    #[validate(range(min = 1, max = 65535))]
    pub bind_port: u16,

    #[validate(range(min = 1, max = 65535))]
    pub workers: usize,

    pub enable_tls: bool,

    #[validate(regex(
        path = "crate::utils::myregex::IPV4_LIST",
        message = "Bad IPv4 address list"
    ))]
    pub allowed_ips_list: String,
    pub allowed_ips: Vec<String>,

    pub enable_api_key: bool,

    #[validate(regex(path = "crate::utils::myregex::ALPHA_NUM_2"))]
    #[validate(length(min = 16, max = 128))]
    pub api_key: String,

    #[validate(regex(
        path = "crate::utils::myregex::ABSOLUTE_PATH_LIST",
        message = "Bad absolute path file names in FWCLOUD_SCRIPT_PATHS"
    ))]
    fwcloud_script_paths_list: String,
    pub fwcloud_script_paths: Vec<String>,

    pub mutex: MyMutex,

    pub ws_map: Arc<Mutex<HashMap<Uuid, Arc<Mutex<WsData>>>>>,
}

impl Config {
    #[cfg(test)]
    pub(crate) fn policy_test_config(script_paths: Vec<String>) -> Self {
        Self {
            etc_dir: ".",
            tmp_dir: ".",
            data_dir: ".",
            plugins_dir: ".",
            enable_env_logger: false,
            startup_warnings: vec![],
            bind_ip: String::from("127.0.0.1"),
            bind_port: 33033,
            workers: 2,
            enable_tls: false,
            allowed_ips_list: String::new(),
            allowed_ips: vec![],
            enable_api_key: false,
            api_key: String::new(),
            fwcloud_script_paths_list: String::new(),
            fwcloud_script_paths: script_paths,
            mutex: MyMutex {
                crowdsec: Arc::new(tokio::sync::Mutex::new(0)),
                openvpn: Arc::new(tokio::sync::Mutex::new(0)),
                wireguard: Arc::new(tokio::sync::Mutex::new(0)),
                ipsec: Arc::new(tokio::sync::Mutex::new(0)),
                fwcloud_script: Arc::new(tokio::sync::Mutex::new(0)),
                daemon: Arc::new(tokio::sync::Mutex::new(0)),
                plugins: Arc::new(Mutex::new(0)),
            },
            ws_map: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    pub fn new() -> Result<Self> {
        let mut startup_warnings = Vec::new();
        let env_file = dotenvy::dotenv().ok();
        if let Some(path) = env_file {
            for key in Self::remove_deprecated_openvpn_status_options(&path)? {
                startup_warnings.push(format!(
                    "{key} has been removed from .env because it is deprecated"
                ));
            }
        }

        let mut cfg = Config {
            etc_dir: "./etc",
            tmp_dir: "./tmp",
            data_dir: "./data",
            plugins_dir: "./plugins",

            enable_env_logger: true,
            startup_warnings,

            bind_ip: env::var("BIND_IP").unwrap_or_else(|_| String::from("0.0.0.0")),
            bind_port: env::var("BIND_PORT")
                .unwrap_or_else(|_| String::from("33033"))
                .parse::<u16>()
                .unwrap_or(33033),
            workers: env::var("WORKERS")
                .unwrap_or_else(|_| String::from("5"))
                .parse::<usize>()
                .unwrap_or(5),
            enable_tls: env::var("ENABLE_SSL")
                .unwrap_or_else(|_| String::from("true"))
                .parse::<bool>()
                .unwrap_or(true),

            allowed_ips_list: env::var("ALLOWED_IPS").unwrap_or_else(|_| String::from("")),
            allowed_ips: vec![],

            enable_api_key: env::var("ENABLE_API_KEY")
                .unwrap_or_else(|_| String::from("true"))
                .parse::<bool>()
                .unwrap_or(true),
            api_key: env::var("API_KEY").unwrap_or_else(|_| {
                rand::rng()
                    .sample_iter(Alphanumeric)
                    .take(64)
                    .map(char::from)
                    .collect()
            }),

            fwcloud_script_paths_list: env::var("FWCLOUD_SCRIPT_PATHS").unwrap_or_else(|_| {
                String::from("/etc/fwcloud/fwcloud.sh,/config/scripts/post-config.d/fwcloud.sh")
            }),
            fwcloud_script_paths: vec![],

            mutex: MyMutex {
                crowdsec: Arc::new(tokio::sync::Mutex::new(0)),
                openvpn: Arc::new(tokio::sync::Mutex::new(0)),
                wireguard: Arc::new(tokio::sync::Mutex::new(0)),
                ipsec: Arc::new(tokio::sync::Mutex::new(0)),
                fwcloud_script: Arc::new(tokio::sync::Mutex::new(0)),
                daemon: Arc::new(tokio::sync::Mutex::new(0)),
                plugins: Arc::new(Mutex::new(0)),
            },

            ws_map: Arc::new(Mutex::new(HashMap::new())),
        };

        cfg.validate()?;

        // We need at least two workers.
        // If we have less than two workers websocket output is not displayed in real time.
        if cfg.workers < 2 {
            cfg.workers = 2;
        }

        // Create the list of allowed IPs.
        for ip in cfg.allowed_ips_list.split(' ').filter(|&x| !x.is_empty()) {
            cfg.allowed_ips.push(String::from(ip));
        }

        for file in cfg
            .fwcloud_script_paths_list
            .split(',')
            .filter(|&x| !x.is_empty())
        {
            cfg.fwcloud_script_paths.push(String::from(file.trim()));
        }

        // Create config and temporary directories if don't exist.
        fs::create_dir_all(cfg.etc_dir)?;
        fs::create_dir_all(cfg.tmp_dir)?;
        fs::create_dir_all(cfg.data_dir)?;

        Ok(cfg)
    }

    fn remove_deprecated_openvpn_status_options(path: &Path) -> std::io::Result<Vec<String>> {
        const DEPRECATED_KEYS: [&str; 4] = [
            "OPENVPN_STATUS_FILES",
            "OPENVPN_STATUS_SAMPLING_INTERVAL",
            "OPENVPN_STATUS_REQUEST_MAX_LINES",
            "OPENVPN_STATUS_CACHE_MAX_SIZE",
        ];

        let data = fs::read_to_string(path)?;
        let mut lines: Vec<&str> = data.lines().collect();
        let has_trailing_newline = data.ends_with('\n');
        let mut removed_keys: Vec<String> = vec![];

        let mut inx = 0;
        while inx < lines.len() {
            let line = lines[inx]
                .trim_start()
                .strip_prefix('#')
                .map(str::trim_start)
                .unwrap_or_else(|| lines[inx].trim_start());
            let key = line
                .strip_prefix("export ")
                .unwrap_or(line)
                .split_once('=')
                .map(|(key, _)| key.trim());

            if let Some(key) = key.filter(|key| DEPRECATED_KEYS.contains(key)) {
                let max_comments = if key == "OPENVPN_STATUS_FILES" { 2 } else { 1 };

                lines.remove(inx);
                let mut removed_comments = 0;
                while inx > 0
                    && removed_comments < max_comments
                    && lines[inx - 1].trim_start().starts_with('#')
                {
                    lines.remove(inx - 1);
                    inx -= 1;
                    removed_comments += 1;
                }
                while inx > 0
                    && inx < lines.len()
                    && lines[inx - 1].trim().is_empty()
                    && lines[inx].trim().is_empty()
                {
                    lines.remove(inx);
                }
                if !removed_keys.iter().any(|removed_key| removed_key == key) {
                    removed_keys.push(String::from(key));
                }
                continue;
            }

            inx += 1;
        }

        if !removed_keys.is_empty() {
            let mut updated = lines.join("\n");
            if has_trailing_newline {
                updated.push('\n');
            }
            fs::write(path, updated)?;
            for key in removed_keys.iter() {
                env::remove_var(key);
            }
        }

        Ok(removed_keys)
    }

    pub fn bind_to(&mut self) -> TcpListener {
        let addr = format!("{}:{}", self.bind_ip, self.bind_port);
        let listener = TcpListener::bind(addr)
            .unwrap_or_else(|_| panic!("Error binding to {}:{}", self.bind_ip, self.bind_port));

        // If we want listen to a random TCP port, update the bind_port with the random one supplied by the operative system.
        if self.bind_port == 0 {
            self.bind_port = listener.local_addr().unwrap().port();
        }

        listener
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serial_test::serial;
    use uuid::Uuid;

    #[test]
    #[serial]
    fn removes_deprecated_openvpn_status_options_from_env_file() -> std::io::Result<()> {
        let path = format!("./tests/playground/tmp/.env_{}", Uuid::new_v4());
        fs::write(
            &path,
            [
                "API_KEY=\"test\"",
                "# Deprecated OpenVPN status files",
                "# Comma separated list of full paths of OpenVPN server status files",
                "OPENVPN_STATUS_FILES=\"/run/openvpn/server.status\"",
                "# Sampling interval in seconds for the OpenVPN status collector thread.",
                "OPENVPN_STATUS_SAMPLING_INTERVAL=30",
                "# Maximum number of lines returned per OpenVPN status request.",
                "OPENVPN_STATUS_REQUEST_MAX_LINES=1000",
                "# Maximum cache size for OpenVPN status content.",
                "OPENVPN_STATUS_CACHE_MAX_SIZE=10485760",
                "",
            ]
            .join("\n"),
        )?;

        env::set_var("OPENVPN_STATUS_FILES", "/run/openvpn/server.status");
        env::set_var("OPENVPN_STATUS_SAMPLING_INTERVAL", "30");
        env::set_var("OPENVPN_STATUS_REQUEST_MAX_LINES", "1000");
        env::set_var("OPENVPN_STATUS_CACHE_MAX_SIZE", "10485760");
        let removed = Config::remove_deprecated_openvpn_status_options(Path::new(&path))?;

        let data = fs::read_to_string(&path)?;
        assert_eq!(
            removed,
            vec![
                "OPENVPN_STATUS_FILES",
                "OPENVPN_STATUS_SAMPLING_INTERVAL",
                "OPENVPN_STATUS_REQUEST_MAX_LINES",
                "OPENVPN_STATUS_CACHE_MAX_SIZE"
            ]
        );
        assert!(!data.contains("OPENVPN_STATUS_FILES"));
        assert!(!data.contains("OPENVPN_STATUS_SAMPLING_INTERVAL"));
        assert!(!data.contains("OPENVPN_STATUS_REQUEST_MAX_LINES"));
        assert!(!data.contains("OPENVPN_STATUS_CACHE_MAX_SIZE"));
        assert!(!data.contains("Deprecated OpenVPN status files"));
        assert!(!data.contains("Comma separated list of full paths"));
        assert!(!data.contains("Sampling interval in seconds"));
        assert!(!data.contains("Maximum number of lines"));
        assert!(!data.contains("Maximum cache size"));
        assert!(env::var("OPENVPN_STATUS_FILES").is_err());
        assert!(env::var("OPENVPN_STATUS_SAMPLING_INTERVAL").is_err());
        assert!(env::var("OPENVPN_STATUS_REQUEST_MAX_LINES").is_err());
        assert!(env::var("OPENVPN_STATUS_CACHE_MAX_SIZE").is_err());

        fs::remove_file(path)?;
        Ok(())
    }

    #[test]
    #[serial]
    fn removes_commented_deprecated_openvpn_status_options_from_env_file() -> std::io::Result<()> {
        let path = format!("./tests/playground/tmp/.env_{}", Uuid::new_v4());
        fs::write(
            &path,
            [
                "API_KEY=\"test\"",
                "# Deprecated OpenVPN status files",
                "# Comma separated list of full paths of OpenVPN server status files",
                "# OPENVPN_STATUS_FILES=\"/run/openvpn/server.status\"",
                "# Sampling interval in seconds for the OpenVPN status collector thread.",
                "# OPENVPN_STATUS_SAMPLING_INTERVAL=30",
                "# Maximum number of lines returned per OpenVPN status request.",
                "# OPENVPN_STATUS_REQUEST_MAX_LINES=1000",
                "# Maximum cache size for OpenVPN status content.",
                "# OPENVPN_STATUS_CACHE_MAX_SIZE=10485760",
                "",
            ]
            .join("\n"),
        )?;

        env::set_var("OPENVPN_STATUS_FILES", "/run/openvpn/server.status");
        env::set_var("OPENVPN_STATUS_SAMPLING_INTERVAL", "30");
        env::set_var("OPENVPN_STATUS_REQUEST_MAX_LINES", "1000");
        env::set_var("OPENVPN_STATUS_CACHE_MAX_SIZE", "10485760");
        let removed = Config::remove_deprecated_openvpn_status_options(Path::new(&path))?;

        let data = fs::read_to_string(&path)?;
        assert_eq!(
            removed,
            vec![
                "OPENVPN_STATUS_FILES",
                "OPENVPN_STATUS_SAMPLING_INTERVAL",
                "OPENVPN_STATUS_REQUEST_MAX_LINES",
                "OPENVPN_STATUS_CACHE_MAX_SIZE"
            ]
        );
        assert!(!data.contains("OPENVPN_STATUS_FILES"));
        assert!(!data.contains("OPENVPN_STATUS_SAMPLING_INTERVAL"));
        assert!(!data.contains("OPENVPN_STATUS_REQUEST_MAX_LINES"));
        assert!(!data.contains("OPENVPN_STATUS_CACHE_MAX_SIZE"));
        assert!(!data.contains("Deprecated OpenVPN status files"));
        assert!(!data.contains("Comma separated list of full paths"));
        assert!(!data.contains("Sampling interval in seconds"));
        assert!(!data.contains("Maximum number of lines"));
        assert!(!data.contains("Maximum cache size"));
        assert!(env::var("OPENVPN_STATUS_FILES").is_err());
        assert!(env::var("OPENVPN_STATUS_SAMPLING_INTERVAL").is_err());
        assert!(env::var("OPENVPN_STATUS_REQUEST_MAX_LINES").is_err());
        assert!(env::var("OPENVPN_STATUS_CACHE_MAX_SIZE").is_err());

        fs::remove_file(path)?;
        Ok(())
    }

    #[test]
    #[serial]
    fn removes_extra_blank_line_after_deprecated_openvpn_status_files() -> std::io::Result<()> {
        let path = format!("./tests/playground/tmp/.env_{}", Uuid::new_v4());
        fs::write(
            &path,
            [
                "API_KEY=\"test\"",
                "",
                "# Comma separated list of paths allowed for a fwcloud.sh script.",
                "# FWCLOUD_SCRIPT_PATHS=\"/etc/fwcloud/fwcloud.sh,/config/scripts/post-config.d/fwcloud.sh\"",
                "",
                "# Deprecated OpenVPN status files",
                "# Comma separated list of full paths of OpenVPN server status files",
                "OPENVPN_STATUS_FILES=\"/run/openvpn/server.status\"",
                "",
                "# Sampling interval in seconds for the OpenVPN status collector thread.",
                "# OPENVPN_STATUS_SAMPLING_INTERVAL=30",
                "",
            ]
            .join("\n"),
        )?;

        let removed = Config::remove_deprecated_openvpn_status_options(Path::new(&path))?;

        let data = fs::read_to_string(&path)?;
        assert_eq!(
            removed,
            vec!["OPENVPN_STATUS_FILES", "OPENVPN_STATUS_SAMPLING_INTERVAL"]
        );
        assert!(!data.contains("OPENVPN_STATUS_FILES"));
        assert!(!data.contains("OPENVPN_STATUS_SAMPLING_INTERVAL"));
        assert!(!data.contains("\n\n\n"));
        assert!(data.contains("# FWCLOUD_SCRIPT_PATHS=\"/etc/fwcloud/fwcloud.sh,/config/scripts/post-config.d/fwcloud.sh\""));

        fs::remove_file(path)?;
        Ok(())
    }
}
