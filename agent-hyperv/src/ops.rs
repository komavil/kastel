//! Commandes reçues de l'appliance (longue interrogation) et leur exécution sur l'hôte Hyper-V.
//!
//! Plan de contrôle (PowerShell, ps.rs) : inventaire, point de contrôle de récupération, conversion en point de
//! référence RCT, recréation de VM. Plan de données (Rust) : zones modifiées (QueryChangesVirtualDisk), lecture du
//! disque figé attaché en lecture seule et envoi en trames ; restauration : écriture des trames reçues dans un
//! VHDX neuf attaché (le premier bloc, qui porte la table des partitions, en dernier : aucun volume n'apparaît
//! pendant l'écriture).

use std::io::Read;
use std::sync::mpsc::{sync_channel, Receiver};
use std::time::{Duration, Instant};

use serde_json::{json, Value};

use crate::client::Client;
use crate::frames;

pub fn s<'a>(p: &'a Value, k: &str) -> Result<&'a str, String> {
    p.get(k).and_then(Value::as_str).ok_or_else(|| format!("paramètre {k} manquant"))
}

pub fn n(p: &Value, k: &str) -> Result<u64, String> {
    p.get(k).and_then(Value::as_u64).ok_or_else(|| format!("paramètre {k} manquant"))
}

/// Zones [[décalage, longueur], …] d'un paramètre JSON.
pub fn runs(p: &Value, k: &str) -> Result<Option<Vec<(u64, u64)>>, String> {
    match p.get(k) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Array(a)) => a.iter().map(|z| {
            let o = z.get(0).and_then(Value::as_u64);
            let l = z.get(1).and_then(Value::as_u64);
            match (o, l) { (Some(o), Some(l)) => Ok((o, l)), _ => Err(format!("{k} : [[décalage, longueur], …] attendu")) }
        }).collect::<Result<Vec<_>, _>>().map(Some),
        _ => Err(format!("{k} : tableau attendu")),
    }
}

/// Corps d'envoi alimenté par le fil de lecture du disque (trames déjà sérialisées).
pub struct ChanReader {
    rx: Receiver<Vec<u8>>,
    cur: Vec<u8>,
    pos: usize,
}

impl ChanReader {
    pub fn new(rx: Receiver<Vec<u8>>) -> ChanReader {
        ChanReader { rx, cur: Vec::new(), pos: 0 }
    }
}

impl Read for ChanReader {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        while self.pos >= self.cur.len() {
            match self.rx.recv() {
                Ok(v) => {
                    self.cur = v;
                    self.pos = 0;
                }
                Err(_) => return Ok(0),
            }
        }
        let k = buf.len().min(self.cur.len() - self.pos);
        buf[..k].copy_from_slice(&self.cur[self.pos..self.pos + k]);
        self.pos += k;
        Ok(k)
    }
}

/// Lit les zones `runs` de `src` par blocs de `cs` octets et pousse les trames dans `send` ; renvoie
/// (octets lus, blocs de données, blocs nuls). Fonction commune à Windows et aux essais (lecture d'un fichier).
pub fn read_runs(read_at: &mut dyn FnMut(u64, &mut [u8]) -> Result<(), String>, runs: &[(u64, u64)], cs: u64,
                 send: &mut dyn FnMut(Vec<u8>) -> bool, buf: &mut [u8]) -> Result<(u64, u64, u64), String> {
    let (mut bytes, mut data, mut zero) = (0u64, 0u64, 0u64);
    if !send(frames::MAGIC.to_vec()) {
        return Err("envoi interrompu par l'appliance".into());
    }
    for &(o, l) in runs {
        let mut off = o;
        while off < o + l {
            let k = cs.min(o + l - off) as usize;
            read_at(off, &mut buf[..k])?;
            let fr = frames::frame(off, &buf[..k]);
            if fr[12] == frames::ZERO { zero += 1 } else { data += 1 }
            bytes += k as u64;
            if !send(fr) {
                return Err("envoi interrompu par l'appliance".into());
            }
            off += k as u64;
        }
    }
    if !send(frames::end()) {
        return Err("envoi interrompu par l'appliance".into());
    }
    Ok((bytes, data, zero))
}

/// Applique un flux de trames : `write_at` pour chaque bloc de données, le bloc au décalage 0 en dernier.
pub fn apply_frames(r: &mut dyn Read, write_at: &mut dyn FnMut(u64, &[u8]) -> Result<(), String>, max: u32)
                    -> Result<(u64, u64), String> {
    frames::read_header(r).map_err(|e| format!("flux de restauration : {e}"))?;
    let mut first: Option<Vec<u8>> = None;
    let (mut bytes, mut chunks) = (0u64, 0u64);
    loop {
        match frames::read_frame(r, max).map_err(|e| format!("flux de restauration interrompu : {e}"))? {
            frames::Frame::End => break,
            frames::Frame::Block(_, None, _) => {}
            frames::Frame::Block(0, Some(d), _) => first = Some(d),
            frames::Frame::Block(o, Some(d), _) => {
                write_at(o, &d)?;
                bytes += d.len() as u64;
                chunks += 1;
            }
        }
    }
    if let Some(d) = first {
        write_at(0, &d)?;
        bytes += d.len() as u64;
        chunks += 1;
    }
    Ok((bytes, chunks))
}

pub struct Ctx {
    pub client: Client,
}

/// Exécute une commande ; résultat JSON ou message d'erreur.
pub fn handle(ctx: &Ctx, id: &str, op: &str, p: &Value) -> Result<Value, String> {
    match op {
        "ping" => Ok(json!({"version": env!("CARGO_PKG_VERSION"), "host": host()})),
        "inventory" => crate::ps::run("inventory", p, None),
        "vmstate" | "removevm" | "finish" => crate::ps::run(op, p, None),
        "prepare" => prepare(p),
        "query" => query(p),
        "read" => read(ctx, id, p),
        "restore" => restore(ctx, id, p),
        "guest_files" => guest_files(ctx, id, p),
        _ => Err(format!("commande inconnue de l'agent {} : {op}", env!("CARGO_PKG_VERSION"))),
    }
}

pub fn host() -> String {
    std::env::var("COMPUTERNAME").unwrap_or_else(|_| "?".into())
}

/// Point de contrôle de récupération + informations de chaque disque figé (taille, secteurs, état RCT).
fn prepare(p: &Value) -> Result<Value, String> {
    let mut r = crate::ps::run("prepare", p, None)?;
    if let Some(disks) = r.get_mut("disks").and_then(Value::as_array_mut) {
        for d in disks.iter_mut() {
            let path = d.get("path").and_then(Value::as_str).unwrap_or("").to_string();
            match disk_info(&path) {
                Ok(i) => d["info"] = i,
                Err(e) => d["info_error"] = json!(e),
            }
        }
    }
    Ok(r)
}

#[cfg(windows)]
fn disk_info(path: &str) -> Result<Value, String> {
    let v = crate::vhd::Vhd::open(path, true, true)?;
    serde_json::to_value(v.info()?).map_err(|e| e.to_string())
}

#[cfg(not(windows))]
fn disk_info(_path: &str) -> Result<Value, String> {
    Err("Windows seulement".into())
}

#[cfg(windows)]
fn query(p: &Value) -> Result<Value, String> {
    // QueryChangesVirtualDisk : ouverture en lecture seule complète (accès refusé avec GetInfoOnly)
    let v = crate::vhd::Vhd::open(s(p, "path")?, true, false)?;
    let info = v.info()?;
    let t0 = Instant::now();
    let z = v.query_changes(s(p, "since")?, info.capacity)?;
    let bytes: u64 = z.iter().map(|r| r.1).sum();
    Ok(json!({"ranges": z, "count": z.len(), "bytes": bytes, "capacity": info.capacity, "rct_id": info.rct_id,
              "ms": t0.elapsed().as_millis() as u64}))
}

#[cfg(not(windows))]
fn query(_p: &Value) -> Result<Value, String> {
    Err("Windows seulement".into())
}

/// Tampon aligné sur 4 Kio (entrées / sorties directes sur un disque physique).
pub struct ABuf {
    ptr: *mut u8,
    len: usize,
    layout: std::alloc::Layout,
}

unsafe impl Send for ABuf {}

impl ABuf {
    pub fn new(len: usize) -> ABuf {
        let layout = std::alloc::Layout::from_size_align(len.max(4096), 4096).unwrap();
        let ptr = unsafe { std::alloc::alloc_zeroed(layout) };
        assert!(!ptr.is_null(), "mémoire insuffisante");
        ABuf { ptr, len, layout }
    }
}

impl std::ops::Deref for ABuf {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        unsafe { std::slice::from_raw_parts(self.ptr, self.len) }
    }
}

impl std::ops::DerefMut for ABuf {
    fn deref_mut(&mut self) -> &mut [u8] {
        unsafe { std::slice::from_raw_parts_mut(self.ptr, self.len) }
    }
}

impl Drop for ABuf {
    fn drop(&mut self) {
        unsafe { std::alloc::dealloc(self.ptr, self.layout) }
    }
}

#[cfg(windows)]
fn read_exact_at(f: &std::fs::File, buf: &mut [u8], off: u64) -> Result<(), String> {
    use std::os::windows::fs::FileExt;
    let mut pos = 0;
    while pos < buf.len() {
        let k = f.seek_read(&mut buf[pos..], off + pos as u64).map_err(|e| format!("lecture à {off} : {e}"))?;
        if k == 0 {
            return Err(format!("lecture à {off} : fin du disque"));
        }
        pos += k;
    }
    Ok(())
}

/// Lecture des blocs du disque figé (attaché en lecture seule) et envoi en trames à l'appliance.
#[cfg(windows)]
fn read(ctx: &Ctx, id: &str, p: &Value) -> Result<Value, String> {
    let path = s(p, "path")?;
    let capacity = n(p, "capacity")?;
    let cs = n(p, "chunk_size")?;
    if cs == 0 || cs > 64 << 20 || cs % 4096 != 0 {
        return Err("taille de bloc invalide".into());
    }
    let zones = runs(p, "runs")?.unwrap_or_else(|| vec![(0, capacity)]);
    let mut v = crate::vhd::Vhd::open(path, true, false)?;
    v.attach(true)?;
    let phys = v.physical_path()?;
    let f = std::fs::OpenOptions::new().read(true).open(&phys).map_err(|e| format!("{phys} : {e}"))?;
    let t0 = Instant::now();
    let (tx, rx) = sync_channel::<Vec<u8>>(32);
    let reader = std::thread::spawn(move || {
        let mut buf = ABuf::new(cs as usize);
        let mut rd = |off: u64, b: &mut [u8]| read_exact_at(&f, b, off);
        let mut send = |fr: Vec<u8>| tx.send(fr).is_ok();
        read_runs(&mut rd, &zones, cs, &mut send, &mut buf)
    });
    let resp = ctx.client.post_stream(&format!("/api/v1/hyperv/agent/stream/{id}"), ChanReader::new(rx));
    let rr = reader.join().map_err(|_| "fil de lecture arrêté".to_string())?;
    drop(v);
    let (bytes, data, zero) = rr?;
    let resp = resp?;
    Ok(json!({"bytes_read": bytes, "data_chunks": data, "zero_chunks": zero, "physical": phys,
              "seconds": t0.elapsed().as_secs_f64(), "engine": resp}))
}

#[cfg(not(windows))]
fn read(_ctx: &Ctx, _id: &str, _p: &Value) -> Result<Value, String> {
    Err("Windows seulement".into())
}

/// Restauration d'une VM : disques VHDX créés (PowerShell), écrits depuis les trames de l'appliance, puis VM
/// recréée autour ; tout ce qui a été créé est retiré en cas d'échec.
#[cfg(windows)]
fn restore(ctx: &Ctx, id: &str, p: &Value) -> Result<Value, String> {
    use std::os::windows::fs::FileExt;
    let prep = crate::ps::run("restore_prepare", p, None)?;
    let dir = prep.get("dir").and_then(Value::as_str).unwrap_or("").to_string();
    let res = (|| -> Result<Value, String> {
        let mut written = Vec::new();
        let vhds = prep.get("vhds").and_then(Value::as_array).cloned().unwrap_or_default();
        let t0 = Instant::now();
        for d in &vhds {
            let key = n(d, "key")?;
            let path = s(d, "path")?;
            let mut v = crate::vhd::Vhd::open(path, false, false)?;
            v.attach(false)?;
            let phys = v.physical_path()?;
            let f = std::fs::OpenOptions::new().read(true).write(true).open(&phys).map_err(|e| format!("{phys} : {e}"))?;
            let mut r = std::io::BufReader::with_capacity(4 << 20, ctx.client.get_reader(&format!("/api/v1/hyperv/agent/disk/{id}/{key}"))?);
            let mut buf = ABuf::new(64 << 20);
            let mut w = |off: u64, data: &[u8]| -> Result<(), String> {
                buf[..data.len()].copy_from_slice(data);
                let mut pos = 0;
                while pos < data.len() {
                    let k = f.seek_write(&buf[pos..data.len()], off + pos as u64).map_err(|e| format!("écriture à {off} sur {phys} : {e}"))?;
                    pos += k;
                }
                Ok(())
            };
            let (bytes, chunks) = apply_frames(&mut r, &mut w, 64 << 20)?;
            f.sync_all().map_err(|e| e.to_string())?;
            drop(f);
            drop(v);
            written.push(json!({"key": key, "path": path, "bytes": bytes, "chunks": chunks}));
        }
        let mut a = p.clone();
        a["dir"] = json!(dir);
        let mut disks = p.get("disks").and_then(Value::as_array).cloned().unwrap_or_default();
        for d in disks.iter_mut() {
            let k = d.get("key").and_then(Value::as_u64);
            if let Some(v) = vhds.iter().find(|v| v.get("key").and_then(Value::as_u64) == k) {
                d["path"] = v["path"].clone();
            }
        }
        a["disks"] = json!(disks);
        let mut def = crate::ps::run("restore_define", &a, None)?;
        def["disks_written"] = json!(written);
        def["seconds"] = json!(t0.elapsed().as_secs_f64());
        Ok(def)
    })();
    if res.is_err() {
        let _ = crate::ps::run("restore_cleanup", &json!({"name": p.get("name"), "dir": dir}), None);
    }
    res
}

#[cfg(not(windows))]
fn restore(_ctx: &Ctx, _id: &str, _p: &Value) -> Result<Value, String> {
    Err("Windows seulement".into())
}

/// Restauration de fichiers dans une VM : Windows par PowerShell Direct (archive zip), Linux par le service invité
/// Hyper-V (Copy-VMFile, archive tar.gz) ; archive lue sur l'appliance.
fn guest_files(ctx: &Ctx, id: &str, p: &Value) -> Result<Value, String> {
    let dir = crate::config::data_dir().join("tmp");
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    let linux = p.get("os").and_then(Value::as_str) == Some("linux");
    let zip = dir.join(format!("{id}.{}", if linux { "tar.gz" } else { "zip" }));
    let mut r = ctx.client.get_reader(&format!("/api/v1/hyperv/agent/file/{id}"))?;
    let res = (|| {
        let mut f = std::fs::File::create(&zip).map_err(|e| e.to_string())?;
        std::io::copy(&mut r, &mut f).map_err(|e| format!("archive : {e}"))?;
        drop(f);
        let mut a = p.clone();
        a["zip"] = json!(zip.to_string_lossy());
        a["session"] = json!(id);
        if let Some(o) = a.as_object_mut() {
            o.remove("password");
        }
        if linux {
            return crate::ps::run("guest_copy", &a, None);
        }
        crate::ps::run("guest_restore", &a, p.get("password").and_then(Value::as_str))
    })();
    let _ = std::fs::remove_file(&zip);
    res
}

/// Pause interrompue par l'arrêt du service.
pub fn pause(stop: &std::sync::atomic::AtomicBool, d: Duration) {
    let t0 = Instant::now();
    while t0.elapsed() < d && !stop.load(std::sync::atomic::Ordering::Relaxed) {
        std::thread::sleep(Duration::from_millis(250));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lecture_et_application() {
        let cs = 8192u64;
        let cap = 5 * cs + 512;
        let mut disk = vec![0u8; cap as usize];
        for (i, b) in disk.iter_mut().enumerate() {
            if (i as u64 / cs) % 2 == 0 {
                *b = (i % 251) as u8;
            }
        }
        let zones = frames::aligned_chunks(&[(0, cap)], cap, cs);
        let mut out = Vec::new();
        let mut buf = ABuf::new(cs as usize);
        let src = disk.clone();
        let mut rd = |off: u64, b: &mut [u8]| {
            b.copy_from_slice(&src[off as usize..off as usize + b.len()]);
            Ok(())
        };
        let mut send = |fr: Vec<u8>| {
            out.extend(fr);
            true
        };
        let (bytes, data, zero) = read_runs(&mut rd, &zones, cs, &mut send, &mut buf).unwrap();
        assert_eq!((bytes, data, zero), (cap, 3, 3));
        let mut img = vec![0u8; cap as usize];
        let mut order = Vec::new();
        let mut w = |off: u64, d: &[u8]| {
            order.push(off);
            img[off as usize..off as usize + d.len()].copy_from_slice(d);
            Ok(())
        };
        let (b2, c2) = apply_frames(&mut std::io::Cursor::new(out), &mut w, 1 << 20).unwrap();
        assert_eq!(img, disk);
        assert_eq!(c2, 3);
        assert_eq!(b2, 2 * cs + cs);
        // table des partitions (bloc 0) écrite en dernier
        assert_eq!(*order.last().unwrap(), 0);
        // flux tronqué : erreur
        let mut w2 = |_: u64, _: &[u8]| Ok(());
        assert!(apply_frames(&mut std::io::Cursor::new(frames::MAGIC.to_vec()), &mut w2, 1 << 20).is_err());
    }

    #[test]
    fn zones() {
        assert_eq!(runs(&json!({"r": [[1, 2], [5, 6]]}), "r").unwrap(), Some(vec![(1, 2), (5, 6)]));
        assert_eq!(runs(&json!({}), "r").unwrap(), None);
        assert!(runs(&json!({"r": [[1]]}), "r").is_err());
    }
}
