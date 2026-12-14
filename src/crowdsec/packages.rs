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

use std::{process::Stdio, time::Duration};

use log::debug;
use tokio::{
    fs,
    io::{AsyncBufReadExt, AsyncRead, BufReader},
    process::Command,
    time::timeout,
};

use crate::{
    crowdsec::{
        errors::{COMMAND_FAILED, OPERATION_TIMEOUT, UNSUPPORTED_OS},
        models::{
            CrowdSecFirewallBackend, CrowdSecInstallStep, CrowdSecPackageStatus,
            CrowdSecStepResult, CrowdSecStepStatus, CrowdSecUninstallStep,
        },
        progress::CrowdSecProgress,
        secrets::redact_sensitive_text,
    },
    errors::{FwcError, Result},
};

const CROWDSEC_PACKAGES: &[&str] = &["crowdsec", "ipset"];
const CROWDSEC_REMOVABLE_PACKAGES: &[&str] = &["crowdsec"];
const FIREWALL_BOUNCER_REMOVABLE_PACKAGES: &[&str] = &[
    "crowdsec-firewall-bouncer-iptables",
    "crowdsec-firewall-bouncer-nftables",
];
const COMMAND_TIMEOUT: Duration = Duration::from_secs(300);
const OS_RELEASE_PATH: &str = "/etc/os-release";
const APT_KEYRING_DIRECTORY: &str = "/etc/apt/keyrings";
const APT_KEYRING_PATH: &str = "/etc/apt/keyrings/crowdsec_crowdsec-archive-keyring.gpg";
const APT_KEYRING_TEMP_PATH: &str = "/etc/apt/keyrings/crowdsec_crowdsec-archive-keyring.gpg.tmp";
const APT_REPOSITORY_PATH: &str = "/etc/apt/sources.list.d/crowdsec_crowdsec.list";
const RPM_REPOSITORY_PATH: &str = "/etc/yum.repos.d/crowdsec_crowdsec.repo";
const RPM_REPOSITORY_TEMP_PATH: &str = "/etc/yum.repos.d/crowdsec_crowdsec.repo.tmp";
const CROWDSEC_RPM_REPOSITORY_CONFIG_URL: &str =
    "https://packagecloud.io/install/repositories/crowdsec/crowdsec/config_file.repo?os=rpm_any&dist=rpm_any&source=script";
const CROWDSEC_GPG_KEY_URL: &str = "https://packagecloud.io/crowdsec/crowdsec/gpgkey";
const APT_DPKG_FORCE_CONFOLD_OPTION: &str = "Dpkg::Options::=--force-confold";
const APT_NONINTERACTIVE_ENVIRONMENT: (&str, &str) = ("DEBIAN_FRONTEND", "noninteractive");
const CROWDSEC_APT_REPOSITORY: &str = "deb [signed-by=/etc/apt/keyrings/crowdsec_crowdsec-archive-keyring.gpg] https://packagecloud.io/crowdsec/crowdsec/any any main\ndeb-src [signed-by=/etc/apt/keyrings/crowdsec_crowdsec-archive-keyring.gpg] https://packagecloud.io/crowdsec/crowdsec/any any main\n";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PackageManager {
    Apt,
    Dnf,
    Yum,
}

async fn download_rpm_repository_configuration(
    progress: Option<&CrowdSecProgress>,
) -> Result<String> {
    let result = async {
        run_command(
            "/usr/bin/curl",
            &[
                "--fail",
                "--silent",
                "--show-error",
                "--location",
                "--output",
                RPM_REPOSITORY_TEMP_PATH,
                CROWDSEC_RPM_REPOSITORY_CONFIG_URL,
            ],
            progress,
        )
        .await?;

        let contents = fs::read_to_string(RPM_REPOSITORY_TEMP_PATH)
            .await
            .map_err(FwcError::from)?;
        validate_rpm_repository_configuration(&contents)?;

        Ok(contents)
    }
    .await;
    let _ = fs::remove_file(RPM_REPOSITORY_TEMP_PATH).await;

    result
}

#[derive(Default)]
struct RpmRepositorySection {
    seen: bool,
    name: bool,
    baseurl: bool,
    repo_gpgcheck: bool,
    gpgcheck: bool,
    enabled: bool,
    sslverify: bool,
    gpgkey: bool,
}

impl RpmRepositorySection {
    fn is_complete(&self) -> bool {
        self.seen
            && self.name
            && self.baseurl
            && self.repo_gpgcheck
            && self.gpgcheck
            && self.enabled
            && self.sslverify
            && self.gpgkey
    }
}

fn validate_rpm_repository_configuration(contents: &str) -> Result<()> {
    let repository_base = "https://packagecloud.io/crowdsec/crowdsec/rpm_any/rpm_any";
    let primary_baseurl = format!("baseurl={repository_base}/$basearch");
    let source_baseurl = format!("baseurl={repository_base}/SRPMS");
    let mut section = None;
    let mut primary = RpmRepositorySection::default();
    let mut source = RpmRepositorySection::default();

    for raw_line in contents.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if let Some(name) = line
            .strip_prefix('[')
            .and_then(|line| line.strip_suffix(']'))
        {
            let state = match name {
                "crowdsec_crowdsec" => &mut primary,
                "crowdsec_crowdsec-source" => &mut source,
                _ => return invalid_rpm_repository_configuration(),
            };
            if state.seen {
                return invalid_rpm_repository_configuration();
            }
            state.seen = true;
            section = Some(name);
            continue;
        }

        let Some(section_name) = section else {
            return invalid_rpm_repository_configuration();
        };
        let (state, expected_baseurl) = if section_name == "crowdsec_crowdsec" {
            (&mut primary, &primary_baseurl)
        } else {
            (&mut source, &source_baseurl)
        };
        if line == format!("name={section_name}") {
            state.name = true;
        } else if line == expected_baseurl {
            state.baseurl = true;
        } else if line == "repo_gpgcheck=1" {
            state.repo_gpgcheck = true;
        } else if line == "gpgcheck=1" {
            state.gpgcheck = true;
        } else if line == "enabled=1" {
            state.enabled = true;
        } else if line == "sslverify=1" {
            state.sslverify = true;
        } else if line == "gpgkey=https://packagecloud.io/crowdsec/crowdsec/gpgkey" {
            state.gpgkey = true;
        } else if line == "sslcacert=/etc/pki/tls/certs/ca-bundle.crt"
            || line
                .strip_prefix("metadata_expire=")
                .is_some_and(|value| value.parse::<u64>().is_ok())
            || line.starts_with("https://packagecloud.io/crowdsec/crowdsec/gpgkey/")
        {
        } else {
            return invalid_rpm_repository_configuration();
        }
    }

    if primary.is_complete() && source.is_complete() {
        Ok(())
    } else {
        invalid_rpm_repository_configuration()
    }
}
fn invalid_rpm_repository_configuration<T>() -> Result<T> {
    Err(FwcError::crowdsec(
        COMMAND_FAILED,
        "Invalid CrowdSec RPM repository configuration",
    ))
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PackageState {
    Installed,
    Pending,
    Absent,
}

impl PackageState {
    fn is_installed(self) -> bool {
        self == Self::Installed
    }

    fn is_present(self) -> bool {
        self != Self::Absent
    }
}

pub async fn install_packages() -> Result<Vec<CrowdSecStepResult<CrowdSecInstallStep>>> {
    install_packages_with_progress(None).await
}

pub async fn install_packages_with_progress(
    progress: Option<&CrowdSecProgress>,
) -> Result<Vec<CrowdSecStepResult<CrowdSecInstallStep>>> {
    let package_manager = detect_package_manager().await?;
    configure_repository(package_manager, progress).await?;

    let mut installed_packages = Vec::new();
    let mut already_installed_packages = Vec::new();

    for package in CROWDSEC_PACKAGES {
        if package_is_installed(package_manager, package).await? {
            already_installed_packages.push(*package);
        } else {
            install_package(package_manager, package, progress).await?;
            installed_packages.push(*package);
        }
    }

    let package_message = match (
        installed_packages.is_empty(),
        already_installed_packages.is_empty(),
    ) {
        (true, false) => "CrowdSec packages are already installed".to_string(),
        (false, true) => format!(
            "Installed CrowdSec packages: {}",
            installed_packages.join(", ")
        ),
        (false, false) => format!(
            "Installed CrowdSec packages: {}; already installed: {}",
            installed_packages.join(", "),
            already_installed_packages.join(", ")
        ),
        (true, true) => "No CrowdSec packages were requested".to_string(),
    };

    Ok(vec![
        CrowdSecStepResult {
            step: CrowdSecInstallStep::Repository,
            status: CrowdSecStepStatus::Completed,
            message: "CrowdSec package repository is configured".to_string(),
        },
        CrowdSecStepResult {
            step: CrowdSecInstallStep::Packages,
            status: CrowdSecStepStatus::Completed,
            message: package_message,
        },
    ])
}

pub async fn install_firewall_bouncer_package() -> Result<bool> {
    install_firewall_bouncer_package_with_progress(None).await
}

pub async fn install_firewall_bouncer_package_with_progress(
    progress: Option<&CrowdSecProgress>,
) -> Result<bool> {
    install_firewall_bouncer_package_for_backend_with_progress(
        CrowdSecFirewallBackend::Iptables,
        progress,
    )
    .await
}

pub async fn install_firewall_bouncer_package_for_backend_with_progress(
    backend: CrowdSecFirewallBackend,
    progress: Option<&CrowdSecProgress>,
) -> Result<bool> {
    let package_manager = detect_package_manager().await?;
    configure_repository(package_manager, progress).await?;
    let mut installed = false;

    for package in super::bouncers::firewall_bouncer_packages(backend) {
        if package_is_installed(package_manager, package).await? {
            continue;
        }

        install_bouncer_package(package_manager, package, progress).await?;
        installed = true;
    }

    Ok(installed)
}

pub async fn install_nftables_runtime_with_progress(
    progress: Option<&CrowdSecProgress>,
) -> Result<bool> {
    let package_manager = detect_package_manager().await?;
    configure_repository(package_manager, progress).await?;

    if package_is_installed(package_manager, super::bouncers::NFTABLES_RUNTIME_PACKAGE).await? {
        return Ok(false);
    }

    install_package(
        package_manager,
        super::bouncers::NFTABLES_RUNTIME_PACKAGE,
        progress,
    )
    .await?;
    Ok(true)
}

pub async fn firewall_bouncer_package_is_installed(
    backend: CrowdSecFirewallBackend,
) -> Result<bool> {
    let package_manager = detect_package_manager().await?;
    package_is_installed(
        package_manager,
        super::bouncers::firewall_bouncer_package(backend),
    )
    .await
}

pub async fn crowdsec_package_is_installed() -> Result<bool> {
    let package_manager = detect_package_manager().await?;
    package_is_installed(package_manager, "crowdsec").await
}

pub async fn firewall_bouncer_package_is_present(backend: CrowdSecFirewallBackend) -> Result<bool> {
    let package_manager = detect_package_manager().await?;
    package_is_present(
        package_manager,
        super::bouncers::firewall_bouncer_package(backend),
    )
    .await
}

pub async fn uninstall_firewall_bouncer_package(
    backend: CrowdSecFirewallBackend,
    progress: Option<&CrowdSecProgress>,
) -> Result<bool> {
    let package_manager = detect_package_manager().await?;
    let package = super::bouncers::firewall_bouncer_package(backend);
    if !package_is_present(package_manager, package).await? {
        return Ok(false);
    }

    remove_bouncer_package(package_manager, package, progress).await?;
    Ok(true)
}

pub async fn uninstall_firewall_bouncer_packages_with_progress(
    progress: Option<&CrowdSecProgress>,
) -> Result<bool> {
    let package_manager = detect_package_manager().await?;
    let mut removed = false;

    for package in FIREWALL_BOUNCER_REMOVABLE_PACKAGES {
        if package_is_present(package_manager, package).await? {
            purge_bouncer_package(package_manager, package, progress).await?;
            removed = true;
        }
    }

    Ok(removed)
}

pub async fn package_status() -> Result<CrowdSecPackageStatus> {
    let package_manager = detect_package_manager().await?;

    Ok(CrowdSecPackageStatus {
        crowdsec_installed: package_is_installed(package_manager, "crowdsec").await?,
        ipset_installed: package_is_installed(package_manager, "ipset").await?,
        iptables_firewall_bouncer_installed: package_is_installed(
            package_manager,
            super::bouncers::IPTABLES_FIREWALL_BOUNCER_PACKAGE,
        )
        .await?,
        nftables_firewall_bouncer_installed: package_is_installed(
            package_manager,
            super::bouncers::NFTABLES_FIREWALL_BOUNCER_PACKAGE,
        )
        .await?,
    })
}

pub async fn uninstall_packages() -> Result<CrowdSecStepResult<CrowdSecUninstallStep>> {
    uninstall_packages_with_progress(None).await
}

pub async fn uninstall_packages_with_progress(
    progress: Option<&CrowdSecProgress>,
) -> Result<CrowdSecStepResult<CrowdSecUninstallStep>> {
    let package_manager = detect_package_manager().await?;
    let mut removed_packages = Vec::new();
    let mut absent_packages = Vec::new();

    for package in CROWDSEC_REMOVABLE_PACKAGES {
        if package_is_present(package_manager, package).await? {
            purge_package(package_manager, package, progress).await?;
            removed_packages.push(*package);
        } else {
            absent_packages.push(*package);
        }
    }

    let message = package_removal_message(&removed_packages, &absent_packages);

    Ok(CrowdSecStepResult {
        step: CrowdSecUninstallStep::Packages,
        status: CrowdSecStepStatus::Completed,
        message,
    })
}

async fn detect_package_manager() -> Result<PackageManager> {
    let os_release = fs::read_to_string(OS_RELEASE_PATH).await.map_err(|_| {
        FwcError::crowdsec(UNSUPPORTED_OS, "Unable to identify the operating system")
    })?;
    let distribution = os_release_value(&os_release, "ID").unwrap_or_default();

    package_manager_for_os_release(
        &distribution,
        command_exists("/usr/bin/apt-get"),
        command_exists("/usr/bin/dnf"),
        command_exists("/usr/bin/yum"),
    )
    .ok_or_else(|| {
        FwcError::crowdsec(
            UNSUPPORTED_OS,
            "CrowdSec installation is not supported on this system",
        )
    })
}

fn package_manager_for_os_release(
    distribution: &str,
    apt_available: bool,
    dnf_available: bool,
    yum_available: bool,
) -> Option<PackageManager> {
    match distribution {
        "debian" | "ubuntu" if apt_available => Some(PackageManager::Apt),
        "rhel" | "centos" | "rocky" | "fedora" if dnf_available => Some(PackageManager::Dnf),
        "rhel" | "centos" | "rocky" | "fedora" if yum_available => Some(PackageManager::Yum),
        _ => None,
    }
}
fn package_removal_message(removed_packages: &[&str], absent_packages: &[&str]) -> String {
    match (removed_packages.is_empty(), absent_packages.is_empty()) {
        (true, false) => "CrowdSec packages are already absent".to_string(),
        (false, true) => format!("Purged CrowdSec packages: {}", removed_packages.join(", ")),
        (false, false) => format!(
            "Purged CrowdSec packages: {}; already absent: {}",
            removed_packages.join(", "),
            absent_packages.join(", ")
        ),
        (true, true) => "No CrowdSec packages were requested for removal".to_string(),
    }
}

async fn configure_repository(
    package_manager: PackageManager,
    progress: Option<&CrowdSecProgress>,
) -> Result<()> {
    match package_manager {
        PackageManager::Apt => configure_apt_repository(progress).await,
        PackageManager::Dnf | PackageManager::Yum => {
            debug!(
                "Preparing CrowdSec RPM repository from {}",
                CROWDSEC_RPM_REPOSITORY_CONFIG_URL
            );
            let repository = download_rpm_repository_configuration(progress).await?;
            write_if_changed(RPM_REPOSITORY_PATH, &repository).await
        }
    }
}
async fn configure_apt_repository(progress: Option<&CrowdSecProgress>) -> Result<()> {
    if apt_repository_is_configured().await {
        return run_command("/usr/bin/apt-get", &["update"], progress).await;
    }

    install_package(PackageManager::Apt, "curl", progress).await?;
    install_package(PackageManager::Apt, "gnupg", progress).await?;
    fs::create_dir_all(APT_KEYRING_DIRECTORY).await?;

    run_command(
        "/usr/bin/curl",
        &[
            "--fail",
            "--silent",
            "--show-error",
            "--location",
            "--output",
            APT_KEYRING_TEMP_PATH,
            CROWDSEC_GPG_KEY_URL,
        ],
        None,
    )
    .await?;
    run_command(
        "/usr/bin/gpg",
        &[
            "--dearmor",
            "--yes",
            "--output",
            APT_KEYRING_PATH,
            APT_KEYRING_TEMP_PATH,
        ],
        None,
    )
    .await?;
    fs::remove_file(APT_KEYRING_TEMP_PATH).await?;
    write_if_changed(APT_REPOSITORY_PATH, CROWDSEC_APT_REPOSITORY).await?;
    run_command("/usr/bin/apt-get", &["update"], progress).await
}

async fn package_is_installed(package_manager: PackageManager, package: &str) -> Result<bool> {
    Ok(package_state(package_manager, package)
        .await?
        .is_installed())
}

async fn package_is_present(package_manager: PackageManager, package: &str) -> Result<bool> {
    Ok(package_state(package_manager, package).await?.is_present())
}

async fn package_state(package_manager: PackageManager, package: &str) -> Result<PackageState> {
    let (program, arguments): (&str, Vec<&str>) = match package_manager {
        PackageManager::Apt => (
            "/usr/bin/dpkg-query",
            vec!["--show", "--showformat=${db:Status-Status}", package],
        ),
        PackageManager::Dnf | PackageManager::Yum => ("/usr/bin/rpm", vec!["--query", package]),
    };

    let output = run_command_allow_failure(program, &arguments, None).await?;

    match package_manager {
        PackageManager::Apt => Ok(apt_package_state(
            output.status.success(),
            String::from_utf8_lossy(&output.stdout).trim(),
        )),
        PackageManager::Dnf | PackageManager::Yum => Ok(if output.status.success() {
            PackageState::Installed
        } else {
            PackageState::Absent
        }),
    }
}

fn apt_package_state(query_succeeded: bool, status: &str) -> PackageState {
    if !query_succeeded {
        return PackageState::Absent;
    }

    match status {
        "installed" => PackageState::Installed,
        "not-installed" | "config-files" | "" => PackageState::Absent,
        _ => PackageState::Pending,
    }
}

async fn install_package(
    package_manager: PackageManager,
    package: &str,
    progress: Option<&CrowdSecProgress>,
) -> Result<()> {
    let (program, arguments): (&str, Vec<&str>) = match package_manager {
        PackageManager::Apt => ("/usr/bin/apt-get", vec!["install", "--yes", package]),
        PackageManager::Dnf => ("/usr/bin/dnf", vec!["install", "--assumeyes", package]),
        PackageManager::Yum => ("/usr/bin/yum", vec!["install", "--assumeyes", package]),
    };

    run_command(program, &arguments, progress).await
}

async fn install_bouncer_package(
    package_manager: PackageManager,
    package: &str,
    progress: Option<&CrowdSecProgress>,
) -> Result<()> {
    match package_manager {
        PackageManager::Apt => {
            let arguments = apt_bouncer_package_arguments("install", package);
            run_command_with_environment(
                "/usr/bin/apt-get",
                &arguments,
                progress,
                &[APT_NONINTERACTIVE_ENVIRONMENT],
            )
            .await
        }
        PackageManager::Dnf | PackageManager::Yum => {
            install_package(package_manager, package, progress).await
        }
    }
}

async fn remove_package(
    package_manager: PackageManager,
    package: &str,
    progress: Option<&CrowdSecProgress>,
) -> Result<()> {
    let (program, arguments): (&str, Vec<&str>) = match package_manager {
        PackageManager::Apt => ("/usr/bin/apt-get", vec!["remove", "--yes", package]),
        PackageManager::Dnf => ("/usr/bin/dnf", vec!["remove", "--assumeyes", package]),
        PackageManager::Yum => ("/usr/bin/yum", vec!["remove", "--assumeyes", package]),
    };

    run_command(program, &arguments, progress).await
}

async fn purge_package(
    package_manager: PackageManager,
    package: &str,
    progress: Option<&CrowdSecProgress>,
) -> Result<()> {
    let (program, arguments): (&str, Vec<&str>) = match package_manager {
        PackageManager::Apt => ("/usr/bin/apt-get", vec!["purge", "--yes", package]),
        PackageManager::Dnf => ("/usr/bin/dnf", vec!["remove", "--assumeyes", package]),
        PackageManager::Yum => ("/usr/bin/yum", vec!["remove", "--assumeyes", package]),
    };

    run_command(program, &arguments, progress).await
}

async fn remove_bouncer_package(
    package_manager: PackageManager,
    package: &str,
    progress: Option<&CrowdSecProgress>,
) -> Result<()> {
    match package_manager {
        PackageManager::Apt => {
            let arguments = apt_bouncer_package_arguments("remove", package);
            run_command_with_environment(
                "/usr/bin/apt-get",
                &arguments,
                progress,
                &[APT_NONINTERACTIVE_ENVIRONMENT],
            )
            .await
        }
        PackageManager::Dnf | PackageManager::Yum => {
            remove_package(package_manager, package, progress).await
        }
    }
}

async fn purge_bouncer_package(
    package_manager: PackageManager,
    package: &str,
    progress: Option<&CrowdSecProgress>,
) -> Result<()> {
    match package_manager {
        PackageManager::Apt => {
            let arguments = apt_bouncer_package_arguments("purge", package);
            run_command_with_environment(
                "/usr/bin/apt-get",
                &arguments,
                progress,
                &[APT_NONINTERACTIVE_ENVIRONMENT],
            )
            .await
        }
        PackageManager::Dnf | PackageManager::Yum => {
            purge_package(package_manager, package, progress).await
        }
    }
}

fn apt_bouncer_package_arguments<'a>(operation: &'a str, package: &'a str) -> Vec<&'a str> {
    vec![
        "--option",
        APT_DPKG_FORCE_CONFOLD_OPTION,
        operation,
        "--yes",
        package,
    ]
}

async fn run_command(
    program: &str,
    arguments: &[&str],
    progress: Option<&CrowdSecProgress>,
) -> Result<()> {
    run_command_with_environment(program, arguments, progress, &[]).await
}

async fn run_command_with_environment(
    program: &str,
    arguments: &[&str],
    progress: Option<&CrowdSecProgress>,
    environment: &[(&str, &str)],
) -> Result<()> {
    let output =
        run_command_allow_failure_with_environment(program, arguments, progress, environment)
            .await?;

    if output.status.success() {
        debug!(
            "CrowdSec package command completed: {} {:?}",
            program, arguments
        );
        Ok(())
    } else {
        debug!(
            "CrowdSec package command failed: {} {:?} (exit code: {:?}, stdout: {}, stderr: {})",
            program,
            arguments,
            output.status.code(),
            redact_sensitive_text(&String::from_utf8_lossy(&output.stdout)),
            redact_sensitive_text(&String::from_utf8_lossy(&output.stderr)),
        );
        Err(FwcError::crowdsec_command_failed(
            package_command_failure_message(
                &String::from_utf8_lossy(&output.stdout),
                &String::from_utf8_lossy(&output.stderr),
            ),
        ))
    }
}

fn package_command_failure_message(stdout: &str, stderr: &str) -> String {
    let diagnostics = redact_sensitive_text(&format!("{stdout}\n{stderr}"));
    let capi_registration_error = diagnostics
        .lines()
        .find(|line| line.contains("cscli capi register") && line.contains("http "));

    if let Some(error) = capi_registration_error {
        if let Some(status) = error
            .split("http ")
            .nth(1)
            .and_then(|value| value.split(':').next())
        {
            return format!(
                "CrowdSec package installation failed during automatic CAPI registration: HTTP {}",
                status.trim(),
            );
        }
    }

    if diagnostics
        .lines()
        .any(|line| line.contains("cscli capi register"))
    {
        return "CrowdSec package installation failed during automatic CAPI registration"
            .to_string();
    }

    "CrowdSec package installation failed; check the package manager output above for details"
        .to_string()
}

async fn run_command_allow_failure(
    program: &str,
    arguments: &[&str],
    progress: Option<&CrowdSecProgress>,
) -> Result<std::process::Output> {
    run_command_allow_failure_with_environment(program, arguments, progress, &[]).await
}

async fn run_command_allow_failure_with_environment(
    program: &str,
    arguments: &[&str],
    progress: Option<&CrowdSecProgress>,
    environment: &[(&str, &str)],
) -> Result<std::process::Output> {
    debug!(
        "Running CrowdSec package command: {} {:?}",
        program, arguments
    );

    let mut command = Command::new(program);
    command
        .args(arguments)
        .envs(environment.iter().copied())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut child = command.spawn().map_err(|error| {
        debug!(
            "Unable to run CrowdSec package command: {} {:?} ({})",
            program, arguments, error
        );
        FwcError::crowdsec(COMMAND_FAILED, "Unable to run CrowdSec package command")
    })?;

    let stdout = child.stdout.take();
    let stderr = child.stderr.take();
    let stream_progress =
        progress.filter(|progress| progress.is_active() && is_package_manager_command(program));
    timeout(COMMAND_TIMEOUT, async {
        let wait = child.wait();
        let stdout = stream_command_output(stdout, stream_progress);
        let stderr = stream_command_output(stderr, stream_progress);
        let (status, stdout, stderr) = tokio::join!(wait, stdout, stderr);

        Ok::<_, FwcError>(std::process::Output {
            status: status.map_err(|_| {
                FwcError::crowdsec(COMMAND_FAILED, "Unable to run CrowdSec package command")
            })?,
            stdout: stdout.map_err(|_| {
                FwcError::crowdsec(
                    COMMAND_FAILED,
                    "Unable to read CrowdSec package command output",
                )
            })?,
            stderr: stderr.map_err(|_| {
                FwcError::crowdsec(
                    COMMAND_FAILED,
                    "Unable to read CrowdSec package command output",
                )
            })?,
        })
    })
    .await
    .map_err(|_| {
        debug!(
            "CrowdSec package command timed out: {} {:?}",
            program, arguments
        );
        FwcError::crowdsec(OPERATION_TIMEOUT, "CrowdSec package command timed out")
    })?
}

fn is_package_manager_command(program: &str) -> bool {
    matches!(
        program,
        "/usr/bin/apt-get" | "/usr/bin/dnf" | "/usr/bin/yum"
    )
}

async fn stream_command_output<R>(
    reader: Option<R>,
    progress: Option<&CrowdSecProgress>,
) -> std::io::Result<Vec<u8>>
where
    R: AsyncRead + Unpin,
{
    let Some(reader) = reader else {
        return Ok(Vec::new());
    };

    let mut reader = BufReader::new(reader).lines();
    let mut output = Vec::new();
    while let Some(line) = reader.next_line().await? {
        if let Some(progress) = progress {
            progress.message(&line);
        }
        output.extend_from_slice(line.as_bytes());
        output.push(b'\n');
    }

    Ok(output)
}

async fn write_if_changed(path: &str, contents: &str) -> Result<()> {
    match fs::read_to_string(path).await {
        Ok(current_contents) if current_contents == contents => Ok(()),
        Ok(_) | Err(_) => fs::write(path, contents).await.map_err(FwcError::from),
    }
}

async fn apt_repository_is_configured() -> bool {
    fs::metadata(APT_KEYRING_PATH).await.is_ok()
        && matches!(
            fs::read_to_string(APT_REPOSITORY_PATH).await,
            Ok(contents) if contents == CROWDSEC_APT_REPOSITORY
        )
}

fn command_exists(path: &str) -> bool {
    std::path::Path::new(path).is_file()
}

fn os_release_value(os_release: &str, key: &str) -> Option<String> {
    os_release.lines().find_map(|line| {
        let (line_key, value) = line.split_once('=')?;

        (line_key == key).then(|| value.trim_matches('"').to_string())
    })
}

#[cfg(test)]
mod tests {
    use std::{
        collections::HashMap,
        sync::{Arc, Mutex},
        time::SystemTime,
    };

    use tokio::io::{duplex, AsyncWriteExt};
    use uuid::Uuid;

    use super::{
        apt_bouncer_package_arguments, apt_package_state, is_package_manager_command,
        package_command_failure_message, package_manager_for_os_release, package_removal_message,
        stream_command_output, validate_rpm_repository_configuration, PackageManager, PackageState,
        CROWDSEC_APT_REPOSITORY, CROWDSEC_REMOVABLE_PACKAGES, CROWDSEC_RPM_REPOSITORY_CONFIG_URL,
        FIREWALL_BOUNCER_REMOVABLE_PACKAGES,
    };
    use crate::{
        crowdsec::{
            bouncers::{firewall_bouncer_package, firewall_bouncer_packages},
            models::CrowdSecFirewallBackend,
            progress::CrowdSecProgress,
        },
        utils::ws::WsData,
    };

    #[test]
    fn selects_supported_package_managers_without_a_distribution_version() {
        assert_eq!(
            package_manager_for_os_release("ubuntu", true, false, false),
            Some(PackageManager::Apt)
        );
        assert_eq!(
            package_manager_for_os_release("rocky", false, true, true),
            Some(PackageManager::Dnf)
        );
        assert_eq!(
            package_manager_for_os_release("rhel", false, true, false),
            Some(PackageManager::Dnf)
        );
        assert_eq!(
            package_manager_for_os_release("centos", false, false, true),
            Some(PackageManager::Yum)
        );
        assert_eq!(
            package_manager_for_os_release("fedora", false, true, false),
            Some(PackageManager::Dnf)
        );
        assert_eq!(
            package_manager_for_os_release("alpine", false, false, false),
            None
        );
    }

    fn valid_rpm_repository_configuration() -> String {
        let base = "https://packagecloud.io/crowdsec/crowdsec/rpm_any/rpm_any";
        format!(
            "[crowdsec_crowdsec]\nname=crowdsec_crowdsec\nbaseurl={base}/$basearch\nrepo_gpgcheck=1\ngpgcheck=1\nenabled=1\ngpgkey=https://packagecloud.io/crowdsec/crowdsec/gpgkey\n       https://packagecloud.io/crowdsec/crowdsec/gpgkey/crowdsec-crowdsec-C822EDD6B39954A1.pub.gpg\nsslverify=1\nmetadata_expire=300\n\n[crowdsec_crowdsec-source]\nname=crowdsec_crowdsec-source\nbaseurl={base}/SRPMS\nrepo_gpgcheck=1\ngpgcheck=1\nenabled=1\ngpgkey=https://packagecloud.io/crowdsec/crowdsec/gpgkey\n       https://packagecloud.io/crowdsec/crowdsec/gpgkey/crowdsec-crowdsec-FED78314A2468CCF.pub.gpg\nsslverify=1\nmetadata_expire=300\n"
        )
    }

    #[test]
    fn accepts_the_expected_packagecloud_rpm_repository_configuration() {
        assert!(
            validate_rpm_repository_configuration(&valid_rpm_repository_configuration()).is_ok()
        );
    }

    #[test]
    fn uses_the_generic_rpm_any_packagecloud_configuration_url() {
        assert_eq!(
            CROWDSEC_RPM_REPOSITORY_CONFIG_URL,
            "https://packagecloud.io/install/repositories/crowdsec/crowdsec/config_file.repo?os=rpm_any&dist=rpm_any&source=script"
        );
    }

    #[test]
    fn keeps_the_apt_repository_configuration_independent_from_rpm() {
        assert!(CROWDSEC_APT_REPOSITORY
            .contains("https://packagecloud.io/crowdsec/crowdsec/any any main"));
        assert!(!CROWDSEC_APT_REPOSITORY.contains("rpm_any"));
    }

    #[test]
    fn rejects_rpm_repository_configurations_missing_required_security_settings() {
        let valid = valid_rpm_repository_configuration();

        for invalid in [
            valid.replacen("repo_gpgcheck=1", "", 1),
            valid.replacen("sslverify=1", "sslverify=0", 1),
            valid.replacen(
                "gpgkey=https://packagecloud.io/crowdsec/crowdsec/gpgkey",
                "",
                1,
            ),
        ] {
            assert!(validate_rpm_repository_configuration(&invalid).is_err());
        }
    }

    #[test]
    fn rejects_an_invalid_packagecloud_rpm_repository_configuration() {
        let valid = valid_rpm_repository_configuration();

        assert!(
            validate_rpm_repository_configuration(&valid.replace("gpgcheck=1", "gpgcheck=0"))
                .is_err()
        );
        assert!(validate_rpm_repository_configuration(&format!(
            "{valid}\n[untrusted]\nbaseurl=https://example.invalid\n"
        ))
        .is_err());
    }
    #[test]
    fn removal_message_reports_idempotent_results() {
        assert_eq!(
            package_removal_message(&[], &["crowdsec"]),
            "CrowdSec packages are already absent"
        );
        assert_eq!(
            package_removal_message(&["crowdsec"], &["crowdsec-firewall-bouncer-iptables"]),
            "Purged CrowdSec packages: crowdsec; already absent: crowdsec-firewall-bouncer-iptables"
        );
    }

    #[test]
    fn maps_each_backend_to_its_bouncer_package() {
        assert_eq!(
            firewall_bouncer_package(CrowdSecFirewallBackend::Iptables),
            "crowdsec-firewall-bouncer-iptables"
        );
        assert_eq!(
            firewall_bouncer_package(CrowdSecFirewallBackend::Nftables),
            "crowdsec-firewall-bouncer-nftables"
        );
        assert_eq!(
            firewall_bouncer_packages(CrowdSecFirewallBackend::Nftables),
            &["nftables", "crowdsec-firewall-bouncer-nftables"]
        );
    }

    #[test]
    fn identifies_apt_package_states() {
        assert_eq!(
            apt_package_state(true, "installed"),
            PackageState::Installed
        );
        assert_eq!(
            apt_package_state(true, "half-configured"),
            PackageState::Pending
        );
        assert_eq!(apt_package_state(true, "unpacked"), PackageState::Pending);
        assert_eq!(
            apt_package_state(true, "config-files"),
            PackageState::Absent
        );
        assert_eq!(apt_package_state(false, ""), PackageState::Absent);
    }

    #[test]
    fn uses_non_interactive_apt_arguments_for_bouncer_packages() {
        assert_eq!(
            apt_bouncer_package_arguments("install", "crowdsec-firewall-bouncer-nftables"),
            vec![
                "--option",
                "Dpkg::Options::=--force-confold",
                "install",
                "--yes",
                "crowdsec-firewall-bouncer-nftables",
            ]
        );
    }

    #[test]
    fn reports_capi_registration_rejection_from_package_output() {
        let message = package_command_failure_message(
            "Error: cscli capi register: api client register ('https://api.crowdsec.net/'): api register (https://api.crowdsec.net/) http 403 Forbidden: API error: Forbidden",
            "",
        );

        assert_eq!(
            message,
            "CrowdSec package installation failed during automatic CAPI registration: HTTP 403 Forbidden"
        );
    }

    #[test]
    fn keeps_package_failure_diagnostics_generic_when_no_safe_cause_is_available() {
        assert_eq!(
            package_command_failure_message("package command failed", ""),
            "CrowdSec package installation failed; check the package manager output above for details"
        );
    }

    #[test]
    fn removes_bouncer_packages_before_the_crowdsec_engine() {
        assert_eq!(
            FIREWALL_BOUNCER_REMOVABLE_PACKAGES,
            &[
                "crowdsec-firewall-bouncer-iptables",
                "crowdsec-firewall-bouncer-nftables",
            ]
        );
        assert_eq!(CROWDSEC_REMOVABLE_PACKAGES, &["crowdsec"]);
    }

    #[tokio::test]
    async fn streams_and_redacts_package_command_output() {
        let map = Arc::new(Mutex::new(HashMap::new()));
        let id = Uuid::new_v4();
        let data = Arc::new(Mutex::new(WsData {
            created_at: SystemTime::now(),
            lines: Vec::new(),
            finished: false,
        }));
        map.lock().unwrap().insert(id, Arc::clone(&data));
        let progress = CrowdSecProgress::from_ws_map(Arc::clone(&map), Some(id)).unwrap();
        let (mut writer, reader) = duplex(1024);

        writer
            .write_all(b"Reading package lists...\napi_key: package-secret\n")
            .await
            .unwrap();
        drop(writer);

        let output = stream_command_output(Some(reader), Some(&progress))
            .await
            .unwrap();

        assert_eq!(
            String::from_utf8(output).unwrap(),
            "Reading package lists...\napi_key: package-secret\n"
        );
        assert_eq!(
            data.lock().unwrap().lines,
            vec!["Reading package lists...", "api_key: [REDACTED]"]
        );
    }

    #[test]
    fn streams_only_package_manager_commands() {
        assert!(is_package_manager_command("/usr/bin/apt-get"));
        assert!(is_package_manager_command("/usr/bin/dnf"));
        assert!(is_package_manager_command("/usr/bin/yum"));
        assert!(!is_package_manager_command("/usr/bin/curl"));
        assert!(!is_package_manager_command("/usr/bin/gpg"));
    }

    mod coverage_cases {
        use super::super::*;

        #[tokio::test]
        async fn repository_file_updates_are_confined_to_temporary_directory() {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("repository.list");
            let name = path.to_str().unwrap();
            write_if_changed(name, "first").await.unwrap();
            assert_eq!(std::fs::read_to_string(&path).unwrap(), "first");
            write_if_changed(name, "first").await.unwrap();
            write_if_changed(name, "second").await.unwrap();
            assert_eq!(std::fs::read_to_string(&path).unwrap(), "second");
            assert!(write_if_changed(dir.path().to_str().unwrap(), "invalid")
                .await
                .is_err());
            assert!(command_exists(name));
            assert!(!command_exists(dir.path().to_str().unwrap()));
        }

        #[test]
        fn package_diagnostics_and_removal_messages_cover_all_outcomes() {
            assert_eq!(
                package_removal_message(&[], &[]),
                "No CrowdSec packages were requested for removal"
            );
            assert!(package_removal_message(&[], &["crowdsec"]).contains("already absent"));
            assert!(package_removal_message(&["crowdsec"], &[]).contains("crowdsec"));
            assert!(package_removal_message(&["crowdsec"], &["bouncer"]).contains("bouncer"));
            assert!(
                package_command_failure_message("", "cscli capi register failed")
                    .contains("automatic CAPI registration")
            );
            assert!(
                package_command_failure_message("", "cscli capi register http 403: rejected")
                    .contains("HTTP 403")
            );
            assert!(package_command_failure_message("unrelated", "error")
                .contains("package manager output"));
        }

        #[test]
        fn distribution_and_package_status_use_explicit_matching() {
            assert!(matches!(
                package_manager_for_os_release("ubuntu", true, false, false),
                Some(PackageManager::Apt)
            ));
            assert!(matches!(
                package_manager_for_os_release("fedora", false, true, true),
                Some(PackageManager::Dnf)
            ));
            assert!(matches!(
                package_manager_for_os_release("rocky", false, false, true),
                Some(PackageManager::Yum)
            ));
            assert!(package_manager_for_os_release("unknown", true, true, true).is_none());
            assert!(matches!(
                apt_package_state(false, "installed"),
                PackageState::Absent
            ));
            assert!(matches!(
                apt_package_state(true, "installed"),
                PackageState::Installed
            ));
            assert!(matches!(
                apt_package_state(true, "config-files"),
                PackageState::Absent
            ));
            assert!(matches!(
                apt_package_state(true, "half-installed"),
                PackageState::Pending
            ));
            assert_eq!(
                os_release_value("ID=ubuntu\nVERSION_ID=\"24.04\"\n", "VERSION_ID").as_deref(),
                Some("24.04")
            );
            assert_eq!(os_release_value("ID=ubuntu\n", "MISSING"), None);
        }

        #[test]
        fn repository_validator_rejects_unexpected_sections_and_settings() {
            for contents in [
                "",
                "name=crowdsec_crowdsec",
                "[other]\n",
                "[crowdsec_crowdsec]\n[crowdsec_crowdsec]\n",
                "[crowdsec_crowdsec]\ngpgcheck=0\n",
            ] {
                assert!(validate_rpm_repository_configuration(contents).is_err());
            }
        }
    }
}
