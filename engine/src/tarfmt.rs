//! Archives tar : lecture d'un flux (sauvegarde de conteneurs LXC Proxmox VE à partir de `vzdump --stdout`) et
//! production d'une archive depuis un point de fichiers (restauration par `pct restore`, téléchargement).
//!
//! Lecture : ustar, en-têtes GNU (`L` / `K` noms longs, `S` fichiers creux à l'ancienne), POSIX pax (`x`, `g` ;
//! `path`, `linkpath`, `size`, `mtime`, `atime`, `uid`, `gid`, `SCHILY.xattr.*`, `SCHILY.acl.*`, fichiers creux GNU
//! 0.1 et 1.0). Les liens physiques deviennent des fichiers qui partagent les blocs de leur cible (aucune donnée en
//! plus) ; périphériques, tubes et sockets sont comptés comme ignorés.
//!
//! Le point produit est un point de fichiers ordinaire (même arborescence et même index que `files backup`) : la
//! recherche, la navigation, la vérification, la rétention et le nettoyage ne changent pas. Chaque fichier est
//! relu en entier (le flux tar n'a pas de date de changement fiable) ; un bloc déjà présent dans le dépôt n'est
//! pas réécrit (déduplication), d'où des points suivants qui ne stockent que les blocs nouveaux.

use std::collections::HashMap;
use std::io::{Read, Write};
use std::time::Instant;

use anyhow::{anyhow, bail, Context, Result};
use base64::Engine;

use crate::crypto::ZERO_ID;
use crate::files::{encode_tree, load_tree, Entry, FilesStats, TREE_BLOB};
use crate::index::DiskIndex;
use crate::repo::{check_name, Repo};
use crate::util::Progress;

const B64: base64::engine::GeneralPurpose = base64::engine::general_purpose::STANDARD;
const BLOCK: usize = 512;

// ---------------------------------------------------------------------------------------------- lecture
fn parse_num(f: &[u8]) -> Result<u64> {
    if f.is_empty() {
        return Ok(0);
    }
    if f[0] & 0x80 != 0 {
        // base 256 (GNU) : grand-boutiste, bit de poids fort du premier octet = marqueur
        let mut v: u64 = (f[0] & 0x7f) as u64;
        for b in &f[1..] {
            v = v.checked_mul(256).ok_or_else(|| anyhow!("tar : nombre trop grand"))? | *b as u64;
        }
        return Ok(v);
    }
    let s: String = f.iter().take_while(|c| **c != 0).map(|c| *c as char).collect();
    let s = s.trim();
    if s.is_empty() {
        return Ok(0);
    }
    u64::from_str_radix(s, 8).with_context(|| format!("tar : champ numérique invalide « {s} »"))
}

fn cstr(f: &[u8]) -> Vec<u8> {
    f.iter().take_while(|c| **c != 0).copied().collect()
}

fn parse_time_ns(s: &str) -> i64 {
    let (a, b) = s.split_once('.').unwrap_or((s, ""));
    let sec: i64 = a.parse().unwrap_or(0);
    let mut frac = b.chars().take(9).collect::<String>();
    while frac.len() < 9 {
        frac.push('0');
    }
    let ns: i64 = frac.parse().unwrap_or(0);
    if sec < 0 { sec * 1_000_000_000 - ns } else { sec * 1_000_000_000 + ns }
}

/// Enregistrements pax « <longueur> <clé>=<valeur>\n » (valeur binaire possible : SCHILY.xattr.*).
pub fn parse_pax(d: &[u8]) -> Result<Vec<(String, Vec<u8>)>> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < d.len() {
        if d[i] == 0 {
            break;
        }
        let sp = d[i..].iter().position(|c| *c == b' ').ok_or_else(|| anyhow!("tar : enregistrement pax invalide"))?;
        let n: usize = std::str::from_utf8(&d[i..i + sp])?.parse().context("tar : longueur pax")?;
        if n < sp + 2 || i + n > d.len() {
            bail!("tar : enregistrement pax tronqué");
        }
        let rec = &d[i + sp + 1..i + n - 1]; // sans le saut de ligne final
        let eq = rec.iter().position(|c| *c == b'=').ok_or_else(|| anyhow!("tar : enregistrement pax sans « = »"))?;
        out.push((String::from_utf8_lossy(&rec[..eq]).into_owned(), rec[eq + 1..].to_vec()));
        i += n;
    }
    Ok(out)
}

struct Hdr {
    name: Vec<u8>,
    link: Vec<u8>,
    typ: u8,
    mode: u32,
    uid: u32,
    gid: u32,
    size: u64,
    mtime: i64,
    atime: i64,
    xattrs: Vec<(String, String)>,
    /// zones de données d'un fichier creux (décalage logique, longueur) et taille réelle
    sparse: Option<(Vec<(u64, u64)>, u64)>,
    sparse_v1: bool,
}

struct Reader<R: Read> {
    r: R,
    pub consumed: u64,
}

impl<R: Read> Reader<R> {
    fn block(&mut self) -> Result<Option<[u8; BLOCK]>> {
        let mut b = [0u8; BLOCK];
        let mut got = 0;
        while got < BLOCK {
            let n = self.r.read(&mut b[got..])?;
            if n == 0 {
                if got == 0 {
                    return Ok(None);
                }
                bail!("tar : flux tronqué");
            }
            got += n;
        }
        self.consumed += BLOCK as u64;
        Ok(Some(b))
    }

    fn data(&mut self, n: u64) -> Result<Vec<u8>> {
        if n > 64 << 20 {
            bail!("tar : en-tête étendu trop long ({n})");
        }
        let mut v = vec![0u8; n as usize];
        self.r.read_exact(&mut v)?;
        self.skip_pad(n)?;
        self.consumed += n;
        Ok(v)
    }

    fn skip_pad(&mut self, n: u64) -> Result<()> {
        let pad = (BLOCK as u64 - n % BLOCK as u64) % BLOCK as u64;
        if pad > 0 {
            let mut b = [0u8; BLOCK];
            self.r.read_exact(&mut b[..pad as usize])?;
            self.consumed += pad;
        }
        Ok(())
    }

    /// Lit exactement `n` octets de données d'entrée et les passe à `f` par morceaux.
    fn stream(&mut self, n: u64, mut f: impl FnMut(&[u8]) -> Result<()>) -> Result<()> {
        let mut left = n;
        let mut buf = vec![0u8; 1 << 20];
        while left > 0 {
            let k = left.min(buf.len() as u64) as usize;
            self.r.read_exact(&mut buf[..k]).context("tar : données tronquées")?;
            f(&buf[..k])?;
            left -= k as u64;
        }
        self.consumed += n;
        self.skip_pad(n)
    }

    /// En-tête suivant (noms longs et en-têtes pax déjà appliqués) ; None en fin d'archive.
    fn next(&mut self, global: &mut Vec<(String, Vec<u8>)>) -> Result<Option<Hdr>> {
        let mut long_name: Option<Vec<u8>> = None;
        let mut long_link: Option<Vec<u8>> = None;
        let mut pax: Vec<(String, Vec<u8>)> = Vec::new();
        loop {
            let Some(b) = self.block()? else { return Ok(None) };
            if b.iter().all(|c| *c == 0) {
                return Ok(None); // premier bloc nul de fin
            }
            let sum: u64 = b.iter().enumerate().map(|(i, c)| if (148..156).contains(&i) { 32 } else { *c as u64 }).sum();
            if parse_num(&b[148..156])? != sum {
                bail!("tar : somme de contrôle d'en-tête invalide (flux qui n'est pas une archive tar ?)");
            }
            let typ = b[156];
            let size = parse_num(&b[124..136])?;
            match typ {
                b'L' => {
                    long_name = Some(cstr(&self.data(size)?));
                    continue;
                }
                b'K' => {
                    long_link = Some(cstr(&self.data(size)?));
                    continue;
                }
                b'x' => {
                    pax.extend(parse_pax(&self.data(size)?)?);
                    continue;
                }
                b'g' => {
                    global.extend(parse_pax(&self.data(size)?)?);
                    continue;
                }
                _ => {}
            }
            let ustar = &b[257..262] == b"ustar";
            let mut name = cstr(&b[0..100]);
            if ustar && b[345] != 0 && &b[257..263] == b"ustar\0" {
                let mut p = cstr(&b[345..500]);
                p.push(b'/');
                p.extend(name);
                name = p;
            }
            let mut h = Hdr {
                name,
                link: cstr(&b[157..257]),
                typ,
                mode: (parse_num(&b[100..108])? & 0o7777) as u32,
                uid: parse_num(&b[108..116])? as u32,
                gid: parse_num(&b[116..124])? as u32,
                size,
                mtime: (parse_num(&b[136..148])? as i64).saturating_mul(1_000_000_000),
                atime: 0,
                xattrs: Vec::new(),
                sparse: None,
                sparse_v1: false,
            };
            if typ == b'S' {
                // fichier creux GNU à l'ancienne : 4 zones dans l'en-tête, puis en-têtes de suite
                let mut map = Vec::new();
                for k in 0..4 {
                    let o = 386 + k * 24;
                    let (off, len) = (parse_num(&b[o..o + 12])?, parse_num(&b[o + 12..o + 24])?);
                    if off != 0 || len != 0 {
                        map.push((off, len));
                    }
                }
                let real = parse_num(&b[483..495])?;
                let mut ext = b[482] != 0;
                while ext {
                    let e = self.block()?.ok_or_else(|| anyhow!("tar : suite de fichier creux absente"))?;
                    for k in 0..21 {
                        let o = k * 24;
                        let (off, len) = (parse_num(&e[o..o + 12])?, parse_num(&e[o + 12..o + 24])?);
                        if off != 0 || len != 0 {
                            map.push((off, len));
                        }
                    }
                    ext = e[504] != 0;
                }
                h.sparse = Some((map, real));
                h.typ = b'0';
            }
            if let Some(n) = long_name {
                h.name = n;
            }
            if let Some(l) = long_link {
                h.link = l;
            }
            let mut sp_off: Option<u64> = None;
            let mut sp_map: Vec<(u64, u64)> = Vec::new();
            let mut sp_real: Option<u64> = None;
            let mut sp_major = 0u32;
            let mut sp_name: Option<Vec<u8>> = None;
            for (k, v) in global.iter().chain(pax.iter()) {
                let vs = || String::from_utf8_lossy(v).into_owned();
                match k.as_str() {
                    "path" => h.name = v.clone(),
                    "linkpath" => h.link = v.clone(),
                    "size" => h.size = vs().parse().context("tar : taille pax")?,
                    "uid" => h.uid = vs().parse().unwrap_or(h.uid),
                    "gid" => h.gid = vs().parse().unwrap_or(h.gid),
                    "mtime" => h.mtime = parse_time_ns(&vs()),
                    "atime" => h.atime = parse_time_ns(&vs()),
                    "GNU.sparse.major" => sp_major = vs().parse().unwrap_or(0),
                    "GNU.sparse.name" => sp_name = Some(v.clone()),
                    "GNU.sparse.realsize" | "GNU.sparse.size" => sp_real = vs().parse().ok(),
                    "GNU.sparse.offset" => sp_off = vs().parse().ok(),
                    "GNU.sparse.numbytes" => {
                        if let (Some(o), Ok(n)) = (sp_off.take(), vs().parse::<u64>()) {
                            sp_map.push((o, n));
                        }
                    }
                    "GNU.sparse.map" => {
                        let nums: Vec<u64> = vs().split(',').filter_map(|x| x.parse().ok()).collect();
                        sp_map = nums.chunks_exact(2).map(|c| (c[0], c[1])).collect();
                    }
                    k if k.starts_with("SCHILY.xattr.") => {
                        h.xattrs.push((k["SCHILY.xattr.".len()..].to_string(), B64.encode(v)));
                    }
                    k if k.starts_with("SCHILY.acl.") => h.xattrs.push((k.to_string(), B64.encode(v))),
                    _ => {}
                }
            }
            if let Some(n) = sp_name {
                h.name = n;
            }
            if let Some(real) = sp_real {
                if sp_major == 1 {
                    h.sparse_v1 = true;
                    h.sparse = Some((Vec::new(), real));
                } else {
                    h.sparse = Some((sp_map, real));
                }
            }
            global.retain(|(k, _)| !k.starts_with("GNU.sparse"));
            return Ok(Some(h));
        }
    }
}

fn clean_path(name: &[u8]) -> Option<Vec<u8>> {
    let mut parts: Vec<&[u8]> = Vec::new();
    for c in name.split(|b| *b == b'/') {
        match c {
            b"" | b"." => {}
            b".." => return None,
            p => parts.push(p),
        }
    }
    Some(parts.join(&b'/'))
}

/// Remplit des blocs de taille fixe à partir des données logiques d'un fichier (zéros pour les trous).
struct Chunker<'a> {
    repo: &'a Repo,
    cs: usize,
    buf: Vec<u8>,
    fill: usize,
    ids: Vec<[u8; 32]>,
    new: u64,
    stored: u64,
}

impl Chunker<'_> {
    fn push(&mut self, mut d: &[u8]) -> Result<()> {
        while !d.is_empty() {
            let k = (self.cs - self.fill).min(d.len());
            self.buf[self.fill..self.fill + k].copy_from_slice(&d[..k]);
            self.fill += k;
            d = &d[k..];
            if self.fill == self.cs {
                self.emit()?;
            }
        }
        Ok(())
    }

    fn zeros(&mut self, mut n: u64) -> Result<()> {
        while n > 0 {
            if self.fill == 0 && n >= self.cs as u64 {
                self.ids.push(ZERO_ID);
                n -= self.cs as u64;
                continue;
            }
            let k = ((self.cs - self.fill) as u64).min(n) as usize;
            self.buf[self.fill..self.fill + k].fill(0);
            self.fill += k;
            n -= k as u64;
            if self.fill == self.cs {
                self.emit()?;
            }
        }
        Ok(())
    }

    fn emit(&mut self) -> Result<()> {
        self.buf[self.fill..].fill(0);
        let id = self.repo.keys.chunk_id(&self.buf);
        if id != ZERO_ID {
            let w = self.repo.put_chunk(&id, &self.buf)?;
            if w > 0 {
                self.new += 1;
                self.stored += w;
            }
        }
        self.ids.push(id);
        self.fill = 0;
        Ok(())
    }

    fn finish(&mut self) -> Result<Vec<[u8; 32]>> {
        if self.fill > 0 {
            self.emit()?;
        }
        Ok(std::mem::take(&mut self.ids))
    }
}

pub struct TarBackupArgs {
    pub vm: String,
    pub point: String,
    pub parent: Option<String>,
    pub quiet: bool,
    /// taille attendue (progression), 0 si inconnue
    pub expected: u64,
}

/// Sauvegarde d'une archive tar lue sur `r` dans un point de fichiers.
pub fn backup_tar(repo: &Repo, a: &TarBackupArgs, r: impl Read) -> Result<FilesStats> {
    check_name("vm", &a.vm)?;
    check_name("point", &a.point)?;
    let _lock = repo.lock(false, &format!("sauvegarde d'archive {}/{}", a.vm, a.point))?;
    if repo.is_committed(&a.vm, &a.point) {
        bail!("le point {}/{} est déjà validé", a.vm, a.point);
    }
    let cs = repo.chunk_size() as usize;
    let t0 = Instant::now();
    let mut st = FilesStats { vm: a.vm.clone(), point: a.point.clone(), parent: a.parent.clone(), ..Default::default() };
    // blocs connus du point parent : comptés comme repris (déjà dans le dépôt)
    let mut known: std::collections::HashSet<[u8; 32]> = Default::default();
    if let Some(p) = &a.parent {
        check_name("point", p)?;
        if repo.is_committed(&a.vm, p) {
            if let Ok(pi) = repo.get_index(&a.vm, p, 0) {
                known.extend(pi.ids.iter().copied());
            }
        }
    }
    let prog = Progress::new(a.expected, a.quiet);
    let mut rd = Reader { r, consumed: 0 };
    let mut global = Vec::new();
    let mut entries: Vec<Entry> = Vec::new();
    let mut all: Vec<[u8; 32]> = Vec::new();
    let mut by_path: HashMap<Vec<u8>, (u64, u64)> = HashMap::new();
    let mut ch = Chunker { repo, cs, buf: vec![0u8; cs], fill: 0, ids: Vec::new(), new: 0, stored: 0 };
    let mut seen_dirs: std::collections::HashSet<Vec<u8>> = Default::default();
    let mut reused_files = 0u64;
    while let Some(h) = rd.next(&mut global)? {
        let Some(path) = clean_path(&h.name) else {
            st.errors.push(format!("chemin refusé : {}", String::from_utf8_lossy(&h.name)));
            st.skipped += 1;
            if matches!(h.typ, b'0' | 0 | b'7') {
                rd.stream(h.size, |_| Ok(()))?;
            }
            continue;
        };
        let (p, pb) = match std::str::from_utf8(&path) {
            Ok(s) => (s.to_string(), None),
            Err(_) => (String::from_utf8_lossy(&path).into_owned(), Some(B64.encode(&path))),
        };
        let mut e = Entry { p, pb, k: 'f', mode: h.mode, uid: h.uid, gid: h.gid, mtime: h.mtime, ctime: h.mtime,
                            atime: if h.atime != 0 { h.atime } else { h.mtime }, x: h.xattrs.clone(), ..Default::default() };
        match h.typ {
            b'0' | 0 | b'7' => {
                let before_new = ch.new;
                let logical;
                match &h.sparse {
                    None => {
                        logical = h.size;
                        rd.stream(h.size, |d| {
                            prog.add(d.len() as u64);
                            ch.push(d)
                        })?;
                    }
                    Some((map0, real)) => {
                        let mut map = map0.clone();
                        let mut data_len = h.size;
                        if h.sparse_v1 {
                            // carte en tête des données : nombre de zones puis décalage / longueur, en décimal
                            let mut head: Vec<u8> = Vec::new();
                            let mut blocks = 0u64;
                            let mut nums: Vec<u64>;
                            loop {
                                let b = rd.block()?.ok_or_else(|| anyhow!("tar : carte de fichier creux tronquée"))?;
                                blocks += 1;
                                head.extend_from_slice(&b);
                                nums = head.split(|c| *c == b'\n').filter(|l| !l.is_empty() && l[0] != 0)
                                    .filter_map(|l| std::str::from_utf8(l).ok()?.parse().ok()).collect();
                                let lines = head.iter().filter(|c| **c == b'\n').count() as u64;
                                if !nums.is_empty() && lines >= 1 + 2 * nums[0] {
                                    break;
                                }
                                if blocks > 4096 {
                                    bail!("tar : carte de fichier creux trop longue");
                                }
                            }
                            let n = nums[0] as usize;
                            map = nums[1..].chunks_exact(2).take(n).map(|c| (c[0], c[1])).collect();
                            data_len = h.size.saturating_sub(blocks * BLOCK as u64);
                        }
                        logical = *real;
                        let mut pos = 0u64;
                        let mut it = map.into_iter();
                        // les données des zones se suivent dans le flux
                        let mut pending: Option<(u64, u64)> = it.next();
                        rd.stream(data_len, |mut d| {
                            while !d.is_empty() {
                                let Some((off, len)) = pending.as_mut() else { return Ok(()) };
                                if *off > pos {
                                    ch.zeros(*off - pos)?;
                                    pos = *off;
                                }
                                let k = (*len as usize).min(d.len());
                                ch.push(&d[..k])?;
                                prog.add(k as u64);
                                pos += k as u64;
                                *off += k as u64;
                                *len -= k as u64;
                                d = &d[k..];
                                if *len == 0 {
                                    pending = it.next();
                                }
                            }
                            Ok(())
                        })?;
                        if pos < logical {
                            ch.zeros(logical - pos)?;
                        }
                    }
                }
                let ids = ch.finish()?;
                e.size = logical;
                e.c = all.len() as u64;
                e.n = ids.len() as u64;
                if ch.new == before_new && !ids.is_empty() && ids.iter().all(|i| *i == ZERO_ID || known.contains(i)) {
                    reused_files += 1;
                }
                by_path.insert(path.clone(), (e.c, e.n));
                st.bytes_read += logical;
                st.bytes_total += logical;
                all.extend(ids);
                st.files += 1;
            }
            b'1' => {
                let target = clean_path(&h.link).unwrap_or_default();
                match by_path.get(&target).copied() {
                    Some((c, n)) => {
                        let ids: Vec<[u8; 32]> = all[c as usize..(c + n) as usize].to_vec();
                        let tgt = entries.iter().rev().find(|x| x.path_bytes() == target);
                        e.size = tgt.map(|t| t.size).unwrap_or(0);
                        e.c = all.len() as u64;
                        e.n = n;
                        all.extend(ids);
                        st.files += 1;
                        reused_files += 1;
                    }
                    None => {
                        st.errors.push(format!("{} : cible de lien physique absente", e.p));
                        st.skipped += 1;
                        continue;
                    }
                }
            }
            b'2' => {
                e.k = 'l';
                e.link = Some(String::from_utf8_lossy(&h.link).into_owned());
                e.x.clear();
                st.links += 1;
            }
            b'5' => {
                e.k = 'd';
                if !seen_dirs.insert(path.clone()) {
                    continue;
                }
                st.dirs += 1;
            }
            _ => {
                // périphériques, tubes : sans données
                st.skipped += 1;
                if h.size > 0 {
                    rd.stream(h.size, |_| Ok(()))?;
                }
                continue;
            }
        }
        entries.push(e);
    }
    prog.finish();
    let n_chunks = all.len().max(1);
    let mut idx = DiskIndex::zeroed(n_chunks as u64 * cs as u64, cs as u32);
    for (i, id) in all.iter().enumerate() {
        idx.ids[i] = *id;
    }
    repo.put_index(&a.vm, &a.point, 0, &idx)?;
    repo.put_object(&Repo::blob_rel(&a.vm, &a.point, TREE_BLOB), &encode_tree(&entries)?)?;
    st.files_reused = reused_files;
    st.files_read = st.files - reused_files;
    st.chunks_total = all.len() as u64;
    st.chunks_new = ch.new;
    st.bytes_stored = ch.stored;
    st.errors.truncate(200);
    st.seconds = (t0.elapsed().as_secs_f64() * 1000.0).round() / 1000.0;
    Ok(st)
}

// ---------------------------------------------------------------------------------------------- écriture
fn octal(dst: &mut [u8], v: u64) {
    let w = dst.len() - 1;
    let s = format!("{:0w$o}", v, w = w);
    if s.len() > w {
        // base 256
        dst.fill(0);
        let mut x = v;
        for i in (0..dst.len()).rev() {
            dst[i] = (x & 0xff) as u8;
            x >>= 8;
        }
        dst[0] |= 0x80;
        return;
    }
    dst[..w].copy_from_slice(s.as_bytes());
    dst[w] = 0;
}

fn pax_record(out: &mut Vec<u8>, k: &str, v: &[u8]) {
    let body = k.len() + v.len() + 3; // espace, « = », saut de ligne
    let mut n = body + 1;
    loop {
        let t = body + n.to_string().len();
        if t == n {
            break;
        }
        n = t;
    }
    out.extend(n.to_string().as_bytes());
    out.push(b' ');
    out.extend(k.as_bytes());
    out.push(b'=');
    out.extend(v);
    out.push(b'\n');
}

fn header(name: &[u8], typ: u8, mode: u32, uid: u32, gid: u32, size: u64, mtime: i64, link: &[u8]) -> [u8; BLOCK] {
    let mut b = [0u8; BLOCK];
    let n = name.len().min(100);
    b[..n].copy_from_slice(&name[..n]);
    octal(&mut b[100..108], mode as u64);
    octal(&mut b[108..116], uid as u64);
    octal(&mut b[116..124], gid as u64);
    octal(&mut b[124..136], size);
    octal(&mut b[136..148], mtime.max(0) as u64 / 1_000_000_000);
    b[156] = typ;
    let l = link.len().min(100);
    b[157..157 + l].copy_from_slice(&link[..l]);
    b[257..263].copy_from_slice(b"ustar\0");
    b[263..265].copy_from_slice(b"00");
    b[148..156].fill(b' ');
    let sum: u64 = b.iter().map(|c| *c as u64).sum();
    let s = format!("{:06o}\0 ", sum);
    b[148..156].copy_from_slice(s.as_bytes());
    b
}

fn pad(w: &mut dyn Write, n: u64) -> Result<()> {
    let p = (BLOCK as u64 - n % BLOCK as u64) % BLOCK as u64;
    if p > 0 {
        w.write_all(&[0u8; BLOCK][..p as usize])?;
    }
    Ok(())
}

/// Écrit l'entrée (en-tête pax si nécessaire, en-tête ustar) ; les données suivent par l'appelant.
fn write_entry(w: &mut dyn Write, name: &[u8], e: &Entry, typ: u8, size: u64) -> Result<()> {
    let link = e.link.as_deref().unwrap_or("").as_bytes().to_vec();
    let mut pax = Vec::new();
    if name.len() > 99 || !name.is_ascii() {
        pax_record(&mut pax, "path", name);
    }
    if link.len() > 99 || !link.is_ascii() {
        pax_record(&mut pax, "linkpath", &link);
    }
    if e.mtime % 1_000_000_000 != 0 || e.mtime < 0 {
        let s = e.mtime.div_euclid(1_000_000_000);
        let ns = e.mtime.rem_euclid(1_000_000_000);
        pax_record(&mut pax, "mtime", format!("{s}.{ns:09}").as_bytes());
    }
    if size >= 1 << 33 {
        pax_record(&mut pax, "size", size.to_string().as_bytes());
    }
    for (k, v) in &e.x {
        let val = B64.decode(v).unwrap_or_default();
        if k.starts_with("SCHILY.") {
            pax_record(&mut pax, k, &val);
        } else {
            pax_record(&mut pax, &format!("SCHILY.xattr.{k}"), &val);
        }
    }
    if !pax.is_empty() {
        let mut pn = b"./PaxHeaders/".to_vec();
        pn.extend(name.rsplit(|c| *c == b'/').next().unwrap_or(b"x").iter().take(80));
        w.write_all(&header(&pn, b'x', 0o644, 0, 0, pax.len() as u64, e.mtime, b""))?;
        w.write_all(&pax)?;
        pad(w, pax.len() as u64)?;
    }
    w.write_all(&header(name, typ, e.mode, e.uid, e.gid, size, e.mtime, &link))?;
    Ok(())
}

fn under(e: &Entry, prefixes: &[String]) -> bool {
    prefixes.is_empty()
        || prefixes.iter().any(|p| {
            let p = p.trim_matches('/');
            p.is_empty() || e.p == p || e.p.starts_with(&format!("{p}/"))
        })
}

/// Archive tar (pax) des entrées d'un point de fichiers, chemins préfixés par « ./ » (format de vzdump) ;
/// `replace` : chemin → contenu substitué (ex. `etc/vzdump/pct.conf` de la configuration à restaurer).
pub fn write_tar(repo: &Repo, vm: &str, point: &str, prefixes: &[String], replace: &HashMap<String, Vec<u8>>,
                 w: &mut dyn Write) -> Result<(u64, u64)> {
    check_name("vm", vm)?;
    check_name("point", point)?;
    let idx = repo.get_index(vm, point, 0)?;
    let tree = load_tree(repo, vm, point)?;
    let (mut files, mut bytes) = (0u64, 0u64);
    let mut done: std::collections::HashSet<String> = Default::default();
    for e in tree.iter().filter(|e| under(e, prefixes)) {
        let pb = e.path_bytes();
        let mut name = b"./".to_vec();
        name.extend(&pb);
        match e.k {
            'd' => {
                if pb.is_empty() {
                    name = b"./".to_vec();
                } else {
                    name.push(b'/');
                }
                write_entry(w, &name, e, b'5', 0)?;
            }
            'l' => write_entry(w, &name, e, b'2', 0)?,
            'f' => {
                if let Some(d) = replace.get(&e.p) {
                    write_entry(w, &name, e, b'0', d.len() as u64)?;
                    w.write_all(d)?;
                    pad(w, d.len() as u64)?;
                    done.insert(e.p.clone());
                } else {
                    write_entry(w, &name, e, b'0', e.size)?;
                    crate::files::copy_file(repo, &idx, e, w)?;
                    pad(w, e.size)?;
                }
                files += 1;
                bytes += e.size;
            }
            _ => {}
        }
    }
    // fichiers substitués absents du point
    for (p, d) in replace {
        if done.contains(p) || !(prefixes.is_empty() || under(&Entry { p: p.clone(), ..Default::default() }, prefixes)) {
            continue;
        }
        let e = Entry { p: p.clone(), k: 'f', mode: 0o644, size: d.len() as u64,
                        mtime: std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|x| x.as_secs() as i64 * 1_000_000_000).unwrap_or(0),
                        ..Default::default() };
        let mut name = b"./".to_vec();
        name.extend(p.as_bytes());
        write_entry(w, &name, &e, b'0', d.len() as u64)?;
        w.write_all(d)?;
        pad(w, d.len() as u64)?;
        files += 1;
    }
    w.write_all(&[0u8; BLOCK * 2])?;
    w.flush()?;
    Ok((files, bytes))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nombres_et_pax() {
        assert_eq!(parse_num(b"0000644\0").unwrap(), 0o644);
        assert_eq!(parse_num(&[0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0]).unwrap(), 256);
        let mut b = [0u8; 12];
        octal(&mut b, 1 << 40);
        assert_eq!(parse_num(&b).unwrap(), 1 << 40);
        let mut r = Vec::new();
        pax_record(&mut r, "path", b"a/b");
        assert_eq!(r, b"12 path=a/b\n");
        pax_record(&mut r, "SCHILY.xattr.user.x", &[0, 1, b'\n']);
        let v = parse_pax(&r).unwrap();
        assert_eq!(v[0], ("path".to_string(), b"a/b".to_vec()));
        assert_eq!(v[1].1, vec![0, 1, b'\n']);
        assert_eq!(parse_time_ns("12.5"), 12_500_000_000);
        assert_eq!(clean_path(b"./etc/x"), Some(b"etc/x".to_vec()));
        assert_eq!(clean_path(b"./"), Some(Vec::new()));
        assert_eq!(clean_path(b"a/../../x"), None);
    }
}
