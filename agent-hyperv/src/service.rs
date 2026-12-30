//! Service Windows (compte LocalSystem, démarrage automatique, redémarrage en cas d'échec) et installation.

use std::ffi::OsString;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use windows_service::service::{
    ServiceAccess, ServiceAction, ServiceActionType, ServiceControl, ServiceControlAccept, ServiceErrorControl,
    ServiceExitCode, ServiceFailureActions, ServiceFailureResetPeriod, ServiceInfo, ServiceStartType, ServiceState,
    ServiceStatus, ServiceType,
};
use windows_service::service_control_handler::{self, ServiceControlHandlerResult};
use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};
use windows_service::{define_windows_service, service_dispatcher};

use crate::{config, SERVICE};

define_windows_service!(ffi_service_main, service_main);

static STATUS: std::sync::OnceLock<service_control_handler::ServiceStatusHandle> = std::sync::OnceLock::new();

fn stop_pending() -> ServiceStatus {
    ServiceStatus {
        service_type: ServiceType::OWN_PROCESS,
        current_state: ServiceState::StopPending,
        controls_accepted: ServiceControlAccept::empty(),
        exit_code: ServiceExitCode::Win32(0),
        checkpoint: 1,
        wait_hint: Duration::from_secs(40),
        process_id: None,
    }
}

pub fn start() -> Result<(), String> {
    service_dispatcher::start(SERVICE, ffi_service_main).map_err(|e| format!("service : {e}"))
}

fn service_main(_args: Vec<OsString>) {
    let stop = Arc::new(AtomicBool::new(false));
    let s2 = stop.clone();
    let handler = move |c| match c {
        ServiceControl::Stop | ServiceControl::Shutdown => {
            // arrêt annoncé (la longue interrogation en cours se termine en 20 s au plus)
            s2.store(true, Ordering::Relaxed);
            if let Some(h) = STATUS.get() {
                let _ = h.set_service_status(stop_pending());
            }
            ServiceControlHandlerResult::NoError
        }
        ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
        _ => ServiceControlHandlerResult::NotImplemented,
    };
    let h = match service_control_handler::register(SERVICE, handler) {
        Ok(h) => h,
        Err(e) => {
            config::log(&format!("service : {e}"));
            return;
        }
    };
    let st = |state, code| ServiceStatus {
        service_type: ServiceType::OWN_PROCESS,
        current_state: state,
        controls_accepted: if state == ServiceState::Running { ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN } else { ServiceControlAccept::empty() },
        exit_code: ServiceExitCode::Win32(code),
        checkpoint: 0,
        wait_hint: Duration::from_secs(10),
        process_id: None,
    };
    let _ = STATUS.set(h);
    let _ = h.set_service_status(st(ServiceState::Running, 0));
    let r = crate::run_loop(stop);
    if let Err(e) = &r {
        config::log(&format!("ERREUR : {e}"));
    }
    let _ = h.set_service_status(st(ServiceState::Stopped, if r.is_ok() { 0 } else { 1 }));
}

fn sh(cmd: &str, args: &[&str]) -> Result<(), String> {
    let o = std::process::Command::new(cmd).args(args).output().map_err(|e| format!("{cmd} : {e}"))?;
    if !o.status.success() {
        return Err(format!("{cmd} {} : {}", args.join(" "), String::from_utf8_lossy(&o.stderr).trim()));
    }
    Ok(())
}

/// Installation : copie dans %ProgramFiles%\kastel, dossier de données réservé à SYSTEM et aux Administrateurs
/// (SID, indépendant de la langue), enrôlement, service.
pub fn install(appliance: &str, fingerprint: &str, token: &str, no_start: bool) -> Result<(), String> {
    let pf = std::env::var("ProgramFiles").unwrap_or_else(|_| r"C:\Program Files".into());
    let dir = std::path::PathBuf::from(pf).join("kastel");
    std::fs::create_dir_all(&dir).map_err(|e| format!("{} : {e}", dir.display()))?;
    let dest = dir.join("kastel-hv-agent.exe");
    let me = std::env::current_exe().map_err(|e| e.to_string())?;
    // service déjà présent : arrêté avant de remplacer l'exécutable
    let mgr = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT | ServiceManagerAccess::CREATE_SERVICE)
        .map_err(|e| format!("gestionnaire de services : {e} (lancer en administrateur)"))?;
    let existing = mgr.open_service(SERVICE, ServiceAccess::QUERY_STATUS | ServiceAccess::STOP | ServiceAccess::START |
                                    ServiceAccess::CHANGE_CONFIG).ok();
    if let Some(s) = &existing {
        if s.query_status().map(|x| x.current_state != ServiceState::Stopped).unwrap_or(false) {
            let _ = s.stop();
            for _ in 0..40 {
                if s.query_status().map(|x| x.current_state == ServiceState::Stopped).unwrap_or(true) {
                    break;
                }
                std::thread::sleep(Duration::from_millis(250));
            }
        }
    }
    if !me.eq(&dest) {
        std::fs::copy(&me, &dest).map_err(|e| format!("copie vers {} : {e}", dest.display()))?;
    }
    let data = config::data_dir();
    std::fs::create_dir_all(&data).map_err(|e| format!("{} : {e}", data.display()))?;
    sh("icacls", &[&data.to_string_lossy(), "/inheritance:r", "/grant:r", "*S-1-5-18:(OI)(CI)F", "*S-1-5-32-544:(OI)(CI)F"])?;
    crate::enroll(appliance, fingerprint, token)?;
    let info = ServiceInfo {
        name: SERVICE.into(),
        display_name: "kastel – agent Hyper-V".into(),
        service_type: ServiceType::OWN_PROCESS,
        start_type: ServiceStartType::AutoStart,
        error_control: ServiceErrorControl::Normal,
        executable_path: dest.clone(),
        launch_arguments: vec!["service".into()],
        dependencies: vec![windows_service::service::ServiceDependency::Service("vmms".into())],
        account_name: None,
        account_password: None,
    };
    let s = match existing {
        Some(s) => {
            s.change_config(&info).map_err(|e| format!("service : {e}"))?;
            s
        }
        None => mgr.create_service(&info, ServiceAccess::QUERY_STATUS | ServiceAccess::START | ServiceAccess::CHANGE_CONFIG)
            .map_err(|e| format!("création du service : {e}"))?,
    };
    let _ = s.set_description("Sauvegarde et restauration des VM Hyper-V par l'appliance kastel (connexion sortante HTTPS).");
    let _ = s.update_failure_actions(ServiceFailureActions {
        reset_period: ServiceFailureResetPeriod::After(Duration::from_secs(86400)),
        reboot_msg: None,
        command: None,
        actions: Some(vec![ServiceAction { action_type: ServiceActionType::Restart, delay: Duration::from_secs(30) }; 3]),
    });
    if !no_start {
        s.start::<&str>(&[]).map_err(|e| format!("démarrage du service : {e}"))?;
    }
    println!("service {SERVICE} installé ({})", dest.display());
    Ok(())
}

pub fn uninstall(keep_config: bool) -> Result<(), String> {
    let mgr = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)
        .map_err(|e| format!("gestionnaire de services : {e}"))?;
    if let Ok(s) = mgr.open_service(SERVICE, ServiceAccess::QUERY_STATUS | ServiceAccess::STOP | ServiceAccess::DELETE) {
        let _ = s.stop();
        for _ in 0..40 {
            if s.query_status().map(|x| x.current_state == ServiceState::Stopped).unwrap_or(true) {
                break;
            }
            std::thread::sleep(Duration::from_millis(250));
        }
        s.delete().map_err(|e| format!("suppression du service : {e}"))?;
    }
    if !keep_config {
        let _ = std::fs::remove_dir_all(config::data_dir());
    }
    println!("service {SERVICE} retiré");
    Ok(())
}
