use super::*;
#[cfg(windows)]
use crate::os::service;
use onetdns_control::controls::System;

impl ControlDeps {
    fn osnet_backup_dir(&self) -> PathBuf {
        self.config_path
            .as_ref()
            .and_then(|p| p.parent())
            .map(|d| d.to_path_buf())
            .unwrap_or_else(|| PathBuf::from("."))
    }

    fn file_runs(&self) -> Result<(), String> {
        crate::config::file_runs(self.config_path.as_deref(), &self.runtime_cfg.load())
    }
}

impl System for ControlDeps {
    fn dns_client_set(&self, body: &str) -> Result<String, String> {
        let backup = self.osnet_backup_dir();
        let j = onetdns_core::json::parse(body)
            .map_err(|e| format!("Invalid JSON request body: {e}"))?;
        let adapter = j
            .get("adapter")
            .and_then(|v| v.as_str())
            .ok_or("`adapter` is required")?;
        let servers: Vec<String> = match j.get("servers") {
            Some(onetdns_core::json::Json::Arr(a)) => a
                .iter()
                .filter_map(|v| v.as_str().map(str::to_string))
                .collect(),
            _ => return Err("`servers` array is required".to_string()),
        };
        if servers.is_empty() {
            return Err("servers must list at least one server".to_string());
        }
        os::net::set_dns(adapter, &servers, &backup)?;
        onetdns_core::info!(event = "osnet.client_dns_set", adapter = %adapter, servers = %servers.join(","), "Changed this machine's DNS server setting at the dashboard's request; the original value is backed up");
        Ok(format!(
            "{{\"ok\":true,\"adapter\":{}}}",
            onetdns_core::json::escape(adapter)
        ))
    }

    fn net_adapters(&self) -> Result<String, String> {
        let adapters = os::net::list_adapters()?;
        let adapters = array(&adapters, |adapter, out| {
            let (name, dns) = (escape(&adapter.name), strings(&adapter.dns));
            write!(out, "{{\"name\":{name},\"dns\":{dns}}}")
        });
        let platform = os::net::platform();
        Ok(format!(
            "{{\"platform\":\"{platform}\",\"adapters\":{adapters}}}"
        ))
    }

    fn firewall_set(&self, body: &str) -> Result<String, String> {
        let j = onetdns_core::json::parse(body)
            .map_err(|e| format!("Invalid JSON request body: {e}"))?;
        let port = j
            .get("port")
            .and_then(|v| v.as_u64())
            .and_then(|port| u16::try_from(port).ok())
            .filter(|port| *port != 0)
            .ok_or("`port` must be between 1 and 65535")?;
        let udp = j.get("udp").and_then(|v| v.as_bool()).unwrap_or(true);
        let tcp = j.get("tcp").and_then(|v| v.as_bool()).unwrap_or(true);
        let action = j.get("action").and_then(|v| v.as_str()).unwrap_or("allow");
        match action {
            "allow" => {
                os::net::firewall_allow(udp, tcp, port)?;
                onetdns_core::info!(
                    event = "osnet.firewall_opened",
                    port = port,
                    udp = udp,
                    tcp = tcp,
                    "Opened a port in this machine's firewall at the dashboard's request"
                );
            }
            "remove" => {
                os::net::firewall_remove(port)?;
                onetdns_core::info!(
                    event = "osnet.firewall_closed",
                    port = port,
                    "Removed a firewall rule on this machine at the dashboard's request"
                );
            }
            other => return Err(format!("Unknown firewall action: {other}")),
        }
        Ok(format!(
            "{{\"ok\":true,\"port\":{port},\"action\":{},\"platform\":{}}}",
            onetdns_core::json::escape(action),
            onetdns_core::json::escape(os::net::platform())
        ))
    }

    #[cfg(windows)]
    fn boot_service_status(&self) -> String {
        match service::status() {
            Ok((installed, running)) => {
                format!("{{\"supported\":true,\"installed\":{installed},\"running\":{running}}}")
            }
            Err(error) => format!(
                "{{\"supported\":true,\"installed\":false,\"running\":false,\"error\":{}}}",
                onetdns_core::json::escape(&error.to_string())
            ),
        }
    }

    #[cfg(not(windows))]
    fn boot_service_status(&self) -> String {
        "{\"supported\":false,\"installed\":false,\"running\":false}".to_string()
    }

    fn dns_client_restore(&self, body: &str) -> Result<String, String> {
        let backup = self.osnet_backup_dir();
        let j = onetdns_core::json::parse(body)
            .map_err(|e| format!("Invalid JSON request body: {e}"))?;
        let adapter = j
            .get("adapter")
            .and_then(|v| v.as_str())
            .ok_or("`adapter` is required")?;
        os::net::restore_dns(adapter, &backup)?;
        onetdns_core::info!(event = "osnet.client_dns_restored", adapter = %adapter, "Restored this machine's DNS server setting from the backup at the dashboard's request");
        Ok(format!(
            "{{\"ok\":true,\"adapter\":{}}}",
            onetdns_core::json::escape(adapter)
        ))
    }

    #[cfg(not(windows))]
    fn boot_service_set(&self, _body: &str) -> Result<String, String> {
        Err("Boot-time service registration is available only on Windows".to_string())
    }

    #[cfg(windows)]
    fn boot_service_set(&self, body: &str) -> Result<String, String> {
        let j = onetdns_core::json::parse(body)
            .map_err(|e| format!("Invalid JSON request body: {e}"))?;
        let action = j
            .get("action")
            .and_then(|v| v.as_str())
            .ok_or("`action` must be install or uninstall")?;
        // Otherwise the service boots with the default config.
        let outcome = match action {
            "install" => service::install(self.config_path.clone()),
            "uninstall" => service::uninstall(),
            other => return Err(format!("`action` must be install or uninstall: {other}")),
        }
        .map_err(|error| error.to_string())?;
        onetdns_core::info!(
            event = "service.boot_registration_changed",
            action = %action,
            "Changed the boot-time service registration at the dashboard's request"
        );
        Ok(format!(
            "{{\"ok\":true,\"message\":{}}}",
            onetdns_core::json::escape(&outcome)
        ))
    }

    fn update_status(&self) -> String {
        crate::update::task::status_json(&self.runtime_cfg.load())
    }

    fn update_check(&self) -> Result<String, String> {
        crate::update::task::participation()?;
        let running = crate::update::task::begin(crate::update::task::Task::Check)?;
        let resolver = self.blocklist_resolver.clone();
        let channel = self.runtime_cfg.load().update_channel;
        start_update_job(&self.jobs, running, move |running| {
            crate::update::task::check(running, &resolver, channel)
                .map(|finding| crate::update::task::describe(&finding))
        })
    }

    /// Checked again after the download, since the file can change meanwhile.
    fn update_apply(&self, version: &str) -> Result<String, String> {
        self.file_runs()?;
        let running = crate::update::task::begin(crate::update::task::Task::Apply)?;
        let release =
            crate::update::task::confirmed(version, self.runtime_cfg.load().update_channel)?;
        let resolver = self.blocklist_resolver.clone();
        let config = self.config_path.clone();
        let runtime = self.runtime_cfg.clone();
        start_update_job(&self.jobs, running, move |running| {
            let file_runs = || crate::config::file_runs(config.as_deref(), &runtime.load());
            crate::update::task::install_release(
                running,
                &release,
                &resolver,
                config.as_deref(),
                &file_runs,
            )
            .map(|swapped| crate::update::task::activate(&swapped))
        })
    }

    fn update_rollback(&self) -> Result<String, String> {
        crate::update::apply::rollback_ready()?;
        self.file_runs()?;
        let running = crate::update::task::begin(crate::update::task::Task::Rollback)?;
        let config = self.config_path.clone();
        start_update_job(&self.jobs, running, move |running| {
            crate::update::task::rollback(running, config.as_deref())
                .map(|swapped| crate::update::task::activate(&swapped))
        })
    }
}

/// Not joined by the generation: DNS pauses during a switch, a download takes minutes.
fn start_update_job(
    jobs: &Arc<JobRegistry>,
    running: crate::update::task::Running,
    work: impl FnOnce(&crate::update::task::Running) -> Result<String, String> + Send + 'static,
) -> Result<String, String> {
    let kind = format!("update-{}", running.task().name());
    let id = jobs
        .create(&kind)
        .ok_or_else(|| "Too many jobs are running".to_string())?;
    let task_jobs = jobs.clone();
    std::thread::Builder::new()
        .name(kind)
        .spawn(move || {
            let outcome = work(&running);
            drop(running);
            let (ok, result) = match outcome {
                Ok(message) => (true, message),
                Err(error) => (false, error),
            };
            task_jobs.finish(id, ok, result);
        })
        .map_err(|error| {
            let message = format!("Could not start the update job: {error}");
            jobs.finish(id, false, message.clone());
            message
        })?;
    Ok(format!("{{\"id\":{id},\"status\":\"running\"}}"))
}
