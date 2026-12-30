//! kastel-hv-agent — agent kastel pour un hôte Microsoft Hyper-V (Windows Server 2016 et suivants).
//!
//! L'agent ne reçoit aucune connexion : il interroge l'appliance (HTTPS sortant, certificat épinglé, jeton remis à
//! l'enrôlement), exécute ses commandes et lui pousse les blocs lus. Usage :
//!
//!   kastel-hv-agent install --appliance https://ADRESSE --fingerprint SHA256 --token JETON
//!   kastel-hv-agent uninstall [--keep-config]
//!   kastel-hv-agent status | run | version
//!
//! Licence : AGPL-3.0-or-later.

mod client;
mod config;
mod frames;
mod ops;
mod ps;
#[cfg(windows)]
mod service;
#[cfg(windows)]
mod vhd;

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde_json::{json, Value};

pub const SERVICE: &str = "kastel-hv-agent";
const MAX_OPS: usize = 6;
const INVENTORY_EVERY: Duration = Duration::from_secs(300);

fn usage() -> ! {
    eprintln!(
        "kastel-hv-agent {} — agent kastel pour Hyper-V (AGPL-3.0-or-later)\n\n\
         install --appliance https://ADRESSE --fingerprint EMPREINTE_SHA256 --token JETON_D_ENROLEMENT\n\
         \x20   copie l'agent dans Program Files, l'enrôle auprès de l'appliance, installe et démarre le service\n\
         uninstall [--keep-config]   arrête et retire le service (et sa configuration)\n\
         status                      configuration, service, liaison avec l'appliance\n\
         run                         exécution au premier plan (diagnostic)\n\
         version",
        env!("CARGO_PKG_VERSION")
    );
    std::process::exit(2)
}

fn arg(args: &[String], k: &str) -> Option<String> {
    args.iter().position(|a| a == k).and_then(|i| args.get(i + 1).cloned())
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let cmd = args.get(1).map(String::as_str).unwrap_or("");
    let r = match cmd {
        "version" | "--version" => {
            println!("kastel-hv-agent {}", env!("CARGO_PKG_VERSION"));
            Ok(())
        }
        "run" => {
            std::env::set_var("KASTEL_AGENT_CONSOLE", "1");
            run_loop(Arc::new(AtomicBool::new(false)))
        }
        #[cfg(windows)]
        "service" => service::start(),
        #[cfg(windows)]
        "install" => service::install(
            &arg(&args, "--appliance").unwrap_or_else(|| usage()),
            &arg(&args, "--fingerprint").unwrap_or_else(|| usage()),
            &arg(&args, "--token").unwrap_or_else(|| usage()),
            args.iter().any(|a| a == "--no-start"),
        ),
        #[cfg(windows)]
        "uninstall" => service::uninstall(args.iter().any(|a| a == "--keep-config")),
        "status" => status(),
        "enroll" => enroll(
            &arg(&args, "--appliance").unwrap_or_else(|| usage()),
            &arg(&args, "--fingerprint").unwrap_or_else(|| usage()),
            &arg(&args, "--token").unwrap_or_else(|| usage()),
        ),
        _ => usage(),
    };
    if let Err(e) = r {
        eprintln!("kastel-hv-agent : {e}");
        config::log(&format!("ERREUR : {e}"));
        std::process::exit(1);
    }
}

/// Enrôlement : le jeton à usage unique (créé dans l'interface de l'appliance) est échangé contre le jeton de
/// l'agent ; la configuration est écrite dans le dossier de données.
pub fn enroll(appliance: &str, fingerprint: &str, token: &str) -> Result<(), String> {
    let c = client::Client::new(appliance, fingerprint, None)?;
    let r = c.post_json("/api/v1/hyperv/agent/enroll", &json!({
        "token": token.trim(), "host": ops::host(), "version": env!("CARGO_PKG_VERSION"),
    }), Duration::from_secs(30))?;
    let cfg = config::Config {
        appliance: appliance.trim_end_matches('/').to_string(),
        fingerprint: fingerprint.to_string(),
        agent_id: r.get("agent_id").and_then(Value::as_str).ok_or("réponse d'enrôlement sans identifiant")?.into(),
        token: r.get("token").and_then(Value::as_str).ok_or("réponse d'enrôlement sans jeton")?.into(),
    };
    config::save(&cfg)?;
    config::log(&format!("enrôlé auprès de {} (agent {})", cfg.appliance, cfg.agent_id));
    println!("agent {} enrôlé auprès de {}", cfg.agent_id, cfg.appliance);
    Ok(())
}

fn status() -> Result<(), String> {
    let cfg = config::load()?;
    println!("appliance   : {}\nempreinte   : {}\nagent       : {}", cfg.appliance, cfg.fingerprint, cfg.agent_id);
    let c = client::Client::new(&cfg.appliance, &cfg.fingerprint, Some(cfg.token.clone()))?;
    match c.post_json("/api/v1/hyperv/agent/hello", &json!({"host": ops::host(), "version": env!("CARGO_PKG_VERSION")}),
                      Duration::from_secs(20)) {
        Ok(v) => println!("liaison     : OK ({})", v.get("appliance").and_then(Value::as_str).unwrap_or("")),
        Err(e) => println!("liaison     : ÉCHEC — {e}"),
    }
    Ok(())
}

fn push_inventory(c: &client::Client) {
    match ps::run("inventory", &json!({}), None) {
        Ok(inv) => {
            if let Err(e) = c.post_json("/api/v1/hyperv/agent/inventory", &inv, Duration::from_secs(60)) {
                config::log(&format!("inventaire non envoyé : {e}"));
            }
        }
        Err(e) => config::log(&format!("inventaire impossible : {e}")),
    }
}

/// Boucle principale : longue interrogation de l'appliance, une commande = un fil (au plus MAX_OPS).
pub fn run_loop(stop: Arc<AtomicBool>) -> Result<(), String> {
    #[cfg(windows)]
    vhd::enable_privileges();
    let cfg = config::load()?;
    let c = client::Client::new(&cfg.appliance, &cfg.fingerprint, Some(cfg.token.clone()))?;
    config::log(&format!("kastel-hv-agent {} démarré, appliance {}", env!("CARGO_PKG_VERSION"), cfg.appliance));
    let busy = Arc::new(AtomicUsize::new(0));
    // commandes en cours, annoncées à chaque interrogation : une commande remise à une connexion perdue (agent
    // redémarré) est renvoyée par l'appliance
    let running: Arc<std::sync::Mutex<Vec<String>>> = Arc::new(std::sync::Mutex::new(Vec::new()));
    let mut last_inv: Option<Instant> = None;
    let mut backoff = 5u64;
    let _ = c.post_json("/api/v1/hyperv/agent/hello", &json!({"host": ops::host(), "version": env!("CARGO_PKG_VERSION")}),
                        Duration::from_secs(20));
    while !stop.load(Ordering::Relaxed) {
        if last_inv.map(|t| t.elapsed() >= INVENTORY_EVERY).unwrap_or(true) {
            last_inv = Some(Instant::now());
            let c2 = c.clone();
            std::thread::spawn(move || push_inventory(&c2));
        }
        let slots = MAX_OPS.saturating_sub(busy.load(Ordering::Relaxed));
        if slots == 0 {
            ops::pause(&stop, Duration::from_secs(1));
            continue;
        }
        let ids = running.lock().unwrap().join(",");
        match c.get_json(&format!("/api/v1/hyperv/agent/poll?wait=20&slots={slots}&running={ids}"), Duration::from_secs(45)) {
            Ok(Some(cmd)) => {
                backoff = 5;
                let id = cmd.get("id").and_then(Value::as_str).unwrap_or("").to_string();
                let op = cmd.get("op").and_then(Value::as_str).unwrap_or("").to_string();
                let params = cmd.get("params").cloned().unwrap_or(Value::Null);
                let c2 = c.clone();
                let b2 = busy.clone();
                let r2 = running.clone();
                r2.lock().unwrap().push(id.clone());
                b2.fetch_add(1, Ordering::Relaxed);
                std::thread::spawn(move || {
                    let ctx = ops::Ctx { client: c2.clone() };
                    let t0 = Instant::now();
                    let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| ops::handle(&ctx, &id, &op, &params)))
                        .unwrap_or_else(|_| Err("erreur interne de l'agent".into()));
                    let body = match &r {
                        Ok(v) => json!({"ok": true, "result": v}),
                        Err(e) => json!({"ok": false, "error": e}),
                    };
                    config::log(&format!("{op} {id} : {} en {:.1} s", if r.is_ok() { "ok" } else { "échec" },
                                         t0.elapsed().as_secs_f64()));
                    if let Err(e) = &r {
                        config::log(&format!("  {e}"));
                    }
                    for _ in 0..3 {
                        if c2.post_json(&format!("/api/v1/hyperv/agent/result/{id}"), &body, Duration::from_secs(60)).is_ok() {
                            break;
                        }
                        std::thread::sleep(Duration::from_secs(5));
                    }
                    r2.lock().unwrap().retain(|x| x != &id);
                    b2.fetch_sub(1, Ordering::Relaxed);
                });
            }
            Ok(None) => backoff = 5,
            Err(e) => {
                config::log(&format!("interrogation de l'appliance : {e}"));
                ops::pause(&stop, Duration::from_secs(backoff));
                backoff = (backoff * 2).min(60);
            }
        }
    }
    config::log("arrêt");
    Ok(())
}
