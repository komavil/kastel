//! Scripts PowerShell embarqués (plan de contrôle : WMI root\virtualization\v2 et module Hyper-V). Chaque appel
//! écrit le script (en-tête commun + script) dans le dossier de travail de l'agent, l'exécute par Windows
//! PowerShell 5.1 (présent sur tout Windows Server 2016 et suivants) avec ses arguments JSON en variable
//! d'environnement, et lit le résultat JSON marqué « ##KASTEL## ».

use std::process::{Command, Stdio};

use serde_json::Value;

const COMMON: &str = include_str!("../ps/common.ps1");

pub fn script(name: &str) -> Option<&'static str> {
    Some(match name {
        "inventory" => include_str!("../ps/inventory.ps1"),
        "prepare" => include_str!("../ps/prepare.ps1"),
        "finish" => include_str!("../ps/finish.ps1"),
        "restore_prepare" => include_str!("../ps/restore_prepare.ps1"),
        "restore_define" => include_str!("../ps/restore_define.ps1"),
        "restore_cleanup" => include_str!("../ps/restore_cleanup.ps1"),
        "vmstate" => include_str!("../ps/vmstate.ps1"),
        "removevm" => include_str!("../ps/removevm.ps1"),
        "guest_restore" => include_str!("../ps/guest_restore.ps1"),
        "guest_copy" => include_str!("../ps/guest_copy.ps1"),
        _ => return None,
    })
}

/// Résultat JSON d'une sortie de script (dernière ligne marquée).
pub fn parse_output(stdout: &str) -> Option<Value> {
    stdout.lines().rev().find_map(|l| l.trim().strip_prefix("##KASTEL##").and_then(|j| serde_json::from_str(j).ok()))
}

pub fn powershell() -> String {
    let root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
    format!(r"{root}\System32\WindowsPowerShell\v1.0\powershell.exe")
}

/// Exécute le script `name` ; `secret` : valeur passée en KASTEL_GUEST_PASSWORD (jamais dans les arguments JSON).
pub fn run(name: &str, args: &Value, secret: Option<&str>) -> Result<Value, String> {
    let body = script(name).ok_or_else(|| format!("script inconnu : {name}"))?;
    let dir = crate::config::data_dir().join("ps");
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    let mut rnd = [0u8; 6];
    getrandom(&mut rnd);
    let file = dir.join(format!("{name}-{}.ps1", hex::encode(rnd)));
    // UTF-8 avec BOM : sans lui, Windows PowerShell 5.1 lit le script en ANSI (accents perdus)
    let mut text = vec![0xEF, 0xBB, 0xBF];
    text.extend_from_slice(COMMON.as_bytes());
    text.extend_from_slice(b"\r\n");
    text.extend_from_slice(body.as_bytes());
    std::fs::write(&file, &text).map_err(|e| format!("{} : {e}", file.display()))?;
    let mut cmd = Command::new(powershell());
    cmd.args(["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File"])
        .arg(&file)
        .env("KASTEL_ARGS", args.to_string())
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if let Some(s) = secret {
        cmd.env("KASTEL_GUEST_PASSWORD", s);
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
    }
    let out = cmd.output().map_err(|e| format!("PowerShell : {e}"));
    let _ = std::fs::remove_file(&file);
    let out = out?;
    let so = String::from_utf8_lossy(&out.stdout);
    let se = String::from_utf8_lossy(&out.stderr);
    if !out.status.success() {
        let msg = se.lines().map(str::trim).filter(|l| !l.is_empty()).collect::<Vec<_>>().join(" ");
        return Err(if msg.is_empty() { format!("{name} : code {:?}", out.status.code()) } else { msg });
    }
    parse_output(&so).ok_or_else(|| format!("{name} : résultat absent ({})", se.trim().chars().take(300).collect::<String>()))
}

/// Octets aléatoires (noms de fichiers temporaires) : RtlGenRandom sous Windows, /dev/urandom ailleurs.
pub fn getrandom(buf: &mut [u8]) {
    #[cfg(windows)]
    {
        #[link(name = "advapi32")]
        extern "system" {
            #[link_name = "SystemFunction036"]
            fn rtl_gen_random(buf: *mut u8, len: u32) -> u8;
        }
        unsafe {
            rtl_gen_random(buf.as_mut_ptr(), buf.len() as u32);
        }
    }
    #[cfg(not(windows))]
    {
        use std::io::Read;
        if let Ok(mut f) = std::fs::File::open("/dev/urandom") {
            let _ = f.read_exact(buf);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sortie() {
        let o = "WARNING: x\n##KASTEL##{\"a\":1}\r\n";
        assert_eq!(parse_output(o).unwrap()["a"], 1);
        assert!(parse_output("rien").is_none());
        assert!(script("prepare").unwrap().contains("32768"));
        assert!(script("inconnu").is_none());
    }
}
