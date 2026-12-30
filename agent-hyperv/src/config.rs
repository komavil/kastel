//! Configuration de l'agent (C:\ProgramData\kastel\agent.json, dossier réservé à SYSTEM et aux Administrateurs)
//! et journal (agent.log, 5 Mio, une génération gardée).

use std::io::Write;
use std::path::PathBuf;
use std::sync::Mutex;

use serde::{Deserialize, Serialize};

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Config {
    /// https://adresse-de-l-appliance
    pub appliance: String,
    /// Empreinte SHA-256 du certificat de l'appliance (épinglé)
    pub fingerprint: String,
    pub agent_id: String,
    /// Jeton de l'agent (kha_<id>.<secret>) remis à l'enrôlement
    pub token: String,
}

pub fn data_dir() -> PathBuf {
    if let Ok(d) = std::env::var("KASTEL_AGENT_DIR") {
        return PathBuf::from(d);
    }
    let base = std::env::var("ProgramData").unwrap_or_else(|_| r"C:\ProgramData".into());
    PathBuf::from(base).join("kastel")
}

pub fn path() -> PathBuf {
    data_dir().join("agent.json")
}

pub fn load() -> Result<Config, String> {
    let p = path();
    let t = std::fs::read_to_string(&p).map_err(|e| format!("{} : {e} (agent non enrôlé ?)", p.display()))?;
    serde_json::from_str(&t).map_err(|e| format!("{} : {e}", p.display()))
}

pub fn save(c: &Config) -> Result<(), String> {
    std::fs::create_dir_all(data_dir()).map_err(|e| e.to_string())?;
    let tmp = path().with_extension("json.part");
    std::fs::write(&tmp, serde_json::to_vec_pretty(c).unwrap()).map_err(|e| e.to_string())?;
    std::fs::rename(&tmp, path()).map_err(|e| e.to_string())
}

static LOG: Mutex<()> = Mutex::new(());

pub fn log(msg: &str) {
    let _g = LOG.lock();
    let p = data_dir().join("agent.log");
    if std::fs::metadata(&p).map(|m| m.len() > 5 << 20).unwrap_or(false) {
        let _ = std::fs::rename(&p, data_dir().join("agent.log.1"));
    }
    let line = format!("{} {msg}\n", now_iso());
    if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(&p) {
        let _ = f.write_all(line.as_bytes());
    }
    if std::env::var("KASTEL_AGENT_CONSOLE").is_ok() {
        eprint!("{line}");
    }
}

pub fn now_iso() -> String {
    let t = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_secs() as i64;
    let (d, s) = (t.div_euclid(86400), t.rem_euclid(86400));
    // jours depuis 1970 → date civile (algorithme de H. Hinnant)
    let z = d + 719468;
    let era = z.div_euclid(146097);
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + if m <= 2 { 1 } else { 0 };
    format!("{y:04}-{m:02}-{day:02}T{:02}:{:02}:{:02}Z", s / 3600, (s / 60) % 60, s % 60)
}

#[cfg(test)]
mod tests {
    #[test]
    fn date() {
        let s = super::now_iso();
        assert_eq!(s.len(), 20);
        assert!(s.starts_with("20"));
    }
}
