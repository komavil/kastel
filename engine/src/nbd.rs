//! Client NBD (protocole « fixed newstyle », https://github.com/NetworkBlockDevice/nbd/blob/master/doc/proto.md) :
//! lecture et écriture d'un export, réponses structurées, état des blocs (`NBD_CMD_BLOCK_STATUS`) d'un contexte de
//! métadonnées (`base:allocation`, `qemu:dirty-bitmap:<nom>`).
//!
//! Sert aux sources Proxmox VE : export NBD d'une image figée (fleecing) par QEMU, joint par un socket Unix relayé
//! en SSH jusqu'à l'appliance ; écriture des disques restaurés dans un export `qemu-nbd` du nœud.
//!
//! Adresses : `nbd+unix:///<export>?socket=<chemin>` ou `nbd://<hôte>[:<port>]/<export>` (port 10809 par défaut).

use std::io::{Read, Write};
use std::net::TcpStream;
use std::os::unix::net::UnixStream;

use anyhow::{anyhow, bail, Context, Result};

const NBDMAGIC: u64 = 0x4e42_444d_4147_4943;
const IHAVEOPT: u64 = 0x4948_4156_454F_5054;
const REPLY_MAGIC_OPT: u64 = 0x0003_e889_0455_65a9;
const REQ_MAGIC: u32 = 0x2560_9513;
const SIMPLE_REPLY: u32 = 0x6744_6698;
const STRUCT_REPLY: u32 = 0x668e_33ef;

const FLAG_FIXED_NEWSTYLE: u16 = 1;
const FLAG_NO_ZEROES: u16 = 2;

const OPT_GO: u32 = 7;
const OPT_STRUCTURED_REPLY: u32 = 8;
const OPT_SET_META_CONTEXT: u32 = 10;

const REP_ACK: u32 = 1;
const REP_INFO: u32 = 3;
const REP_META_CONTEXT: u32 = 4;
const INFO_EXPORT: u16 = 0;

const CMD_READ: u16 = 0;
const CMD_WRITE: u16 = 1;
const CMD_DISC: u16 = 2;
const CMD_FLUSH: u16 = 3;
const CMD_WRITE_ZEROES: u16 = 6;
const CMD_BLOCK_STATUS: u16 = 7;

const TF_SEND_FLUSH: u16 = 1 << 2;
const TF_SEND_WRITE_ZEROES: u16 = 1 << 6;
const TF_READ_ONLY: u16 = 1 << 1;

const RT_NONE: u16 = 0;
const RT_OFFSET_DATA: u16 = 1;
const RT_OFFSET_HOLE: u16 = 2;
const RT_BLOCK_STATUS: u16 = 5;
const RF_DONE: u16 = 1;

/// Taille maximale d'une requête de lecture ou d'écriture (QEMU refuse au-delà de 32 Mio).
pub const MAX_IO: usize = 32 << 20;

/// Bit 0 de `base:allocation` : trou ; bit 1 : lit des zéros. Bit 0 de `qemu:dirty-bitmap:*` : modifié.
pub const STATE_HOLE: u32 = 1;
pub const STATE_ZERO: u32 = 2;
pub const STATE_DIRTY: u32 = 1;

trait Stream: Read + Write + Send {}
impl<T: Read + Write + Send> Stream for T {}

pub struct Client {
    s: Box<dyn Stream>,
    pub size: u64,
    pub flags: u16,
    structured: bool,
    meta_id: Option<u32>,
    handle: u64,
}

/// Adresse NBD décomposée.
#[derive(Debug, PartialEq)]
pub enum Addr {
    Unix { socket: String, export: String },
    Tcp { host: String, port: u16, export: String },
}

fn pct_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            if let Ok(v) = u8::from_str_radix(&s[i + 1..i + 3], 16) {
                out.push(v);
                i += 3;
                continue;
            }
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

pub fn parse_uri(uri: &str) -> Result<Addr> {
    if let Some(rest) = uri.strip_prefix("nbd+unix://") {
        let (path, query) = rest.split_once('?').ok_or_else(|| anyhow!("adresse NBD : ?socket=<chemin> attendu"))?;
        let export = pct_decode(path.strip_prefix('/').unwrap_or(path));
        let socket = query
            .split('&')
            .find_map(|kv| kv.strip_prefix("socket="))
            .map(pct_decode)
            .ok_or_else(|| anyhow!("adresse NBD : paramètre socket absent"))?;
        if !socket.starts_with('/') {
            bail!("adresse NBD : chemin de socket absolu attendu");
        }
        return Ok(Addr::Unix { socket, export });
    }
    if let Some(rest) = uri.strip_prefix("nbd://") {
        let (hp, export) = rest.split_once('/').unwrap_or((rest, ""));
        let (host, port) = match hp.rsplit_once(':') {
            Some((h, p)) if !h.ends_with(']') || hp.starts_with('[') => (h.trim_matches(['[', ']']).to_string(), p.parse().context("port NBD")?),
            _ => (hp.to_string(), 10809),
        };
        if host.is_empty() {
            bail!("adresse NBD : hôte absent");
        }
        return Ok(Addr::Tcp { host, port, export: pct_decode(export) });
    }
    bail!("adresse NBD non prise en charge : {uri} (nbd+unix:///export?socket=… ou nbd://hôte:port/export)")
}

fn rd_u16(s: &mut dyn Read) -> Result<u16> {
    let mut b = [0u8; 2];
    s.read_exact(&mut b)?;
    Ok(u16::from_be_bytes(b))
}
fn rd_u32(s: &mut dyn Read) -> Result<u32> {
    let mut b = [0u8; 4];
    s.read_exact(&mut b)?;
    Ok(u32::from_be_bytes(b))
}
fn rd_u64(s: &mut dyn Read) -> Result<u64> {
    let mut b = [0u8; 8];
    s.read_exact(&mut b)?;
    Ok(u64::from_be_bytes(b))
}
fn rd_vec(s: &mut dyn Read, n: usize) -> Result<Vec<u8>> {
    if n > 64 << 20 {
        bail!("NBD : réponse trop longue ({n} octets)");
    }
    let mut v = vec![0u8; n];
    s.read_exact(&mut v)?;
    Ok(v)
}

fn errno_text(e: u32) -> &'static str {
    match e {
        1 => "EPERM",
        5 => "EIO",
        12 => "ENOMEM",
        22 => "EINVAL",
        28 => "ENOSPC",
        75 => "EOVERFLOW",
        95 => "ENOTSUP",
        108 => "ESHUTDOWN",
        _ => "erreur",
    }
}

impl Client {
    /// Connexion et négociation ; `meta` : contexte de métadonnées demandé pour l'état des blocs.
    pub fn connect(uri: &str, meta: Option<&str>) -> Result<Client> {
        let (s, export): (Box<dyn Stream>, String) = match parse_uri(uri)? {
            Addr::Unix { socket, export } => {
                (Box::new(UnixStream::connect(&socket).with_context(|| format!("NBD : connexion à {socket}"))?), export)
            }
            Addr::Tcp { host, port, export } => {
                let t = TcpStream::connect((host.as_str(), port)).with_context(|| format!("NBD : connexion à {host}:{port}"))?;
                t.set_nodelay(true).ok();
                (Box::new(t), export)
            }
        };
        let mut c = Client { s, size: 0, flags: 0, structured: false, meta_id: None, handle: 1 };
        c.handshake(&export, meta)?;
        Ok(c)
    }

    fn handshake(&mut self, export: &str, meta: Option<&str>) -> Result<()> {
        let s = &mut self.s;
        if rd_u64(s)? != NBDMAGIC || rd_u64(s)? != IHAVEOPT {
            bail!("NBD : serveur sans négociation « newstyle »");
        }
        let hf = rd_u16(s)?;
        if hf & FLAG_FIXED_NEWSTYLE == 0 {
            bail!("NBD : serveur sans « fixed newstyle »");
        }
        let cf: u32 = (FLAG_FIXED_NEWSTYLE | (hf & FLAG_NO_ZEROES)) as u32;
        s.write_all(&cf.to_be_bytes())?;
        // réponses structurées (obligatoires pour l'état des blocs)
        self.option(OPT_STRUCTURED_REPLY, &[])?;
        let mut ok = false;
        loop {
            let (t, d) = self.opt_reply(OPT_STRUCTURED_REPLY)?;
            if t == REP_ACK {
                ok = true;
                break;
            }
            if t & 0x8000_0000 != 0 {
                let _ = d;
                break;
            }
        }
        self.structured = ok;
        if let Some(m) = meta {
            if !self.structured {
                bail!("NBD : le serveur refuse les réponses structurées (état des blocs impossible)");
            }
            let mut d = Vec::new();
            d.extend((export.len() as u32).to_be_bytes());
            d.extend(export.as_bytes());
            d.extend(1u32.to_be_bytes());
            d.extend((m.len() as u32).to_be_bytes());
            d.extend(m.as_bytes());
            self.option(OPT_SET_META_CONTEXT, &d)?;
            loop {
                let (t, d) = self.opt_reply(OPT_SET_META_CONTEXT)?;
                match t {
                    REP_META_CONTEXT if d.len() >= 4 => {
                        self.meta_id = Some(u32::from_be_bytes([d[0], d[1], d[2], d[3]]));
                    }
                    REP_ACK => break,
                    t if t & 0x8000_0000 != 0 => bail!("NBD : contexte {m} refusé ({})", String::from_utf8_lossy(&d)),
                    _ => {}
                }
            }
            if self.meta_id.is_none() {
                bail!("NBD : contexte {m} inconnu du serveur (bitmap absente ?)");
            }
        }
        let mut d = Vec::new();
        d.extend((export.len() as u32).to_be_bytes());
        d.extend(export.as_bytes());
        d.extend(0u16.to_be_bytes());
        self.option(OPT_GO, &d)?;
        let mut got = false;
        loop {
            let (t, d) = self.opt_reply(OPT_GO)?;
            match t {
                REP_INFO if d.len() >= 12 && u16::from_be_bytes([d[0], d[1]]) == INFO_EXPORT => {
                    self.size = u64::from_be_bytes(d[2..10].try_into().unwrap());
                    self.flags = u16::from_be_bytes([d[10], d[11]]);
                    got = true;
                }
                REP_ACK => break,
                t if t & 0x8000_0000 != 0 => {
                    bail!("NBD : export « {export} » refusé ({})", String::from_utf8_lossy(&d))
                }
                _ => {}
            }
        }
        if !got {
            bail!("NBD : taille de l'export non annoncée");
        }
        Ok(())
    }

    fn option(&mut self, opt: u32, data: &[u8]) -> Result<()> {
        let mut b = Vec::with_capacity(16 + data.len());
        b.extend(IHAVEOPT.to_be_bytes());
        b.extend(opt.to_be_bytes());
        b.extend((data.len() as u32).to_be_bytes());
        b.extend(data);
        self.s.write_all(&b)?;
        Ok(())
    }

    fn opt_reply(&mut self, opt: u32) -> Result<(u32, Vec<u8>)> {
        let s = &mut self.s;
        if rd_u64(s)? != REPLY_MAGIC_OPT {
            bail!("NBD : réponse d'option invalide");
        }
        let o = rd_u32(s)?;
        if o != opt {
            bail!("NBD : réponse à l'option {o} au lieu de {opt}");
        }
        let t = rd_u32(s)?;
        let n = rd_u32(s)? as usize;
        Ok((t, rd_vec(s, n)?))
    }

    fn request(&mut self, typ: u16, flags: u16, off: u64, len: u32, data: Option<&[u8]>) -> Result<u64> {
        let h = self.handle;
        self.handle += 1;
        let mut b = Vec::with_capacity(28 + data.map_or(0, |d| d.len()));
        b.extend(REQ_MAGIC.to_be_bytes());
        b.extend(flags.to_be_bytes());
        b.extend(typ.to_be_bytes());
        b.extend(h.to_be_bytes());
        b.extend(off.to_be_bytes());
        b.extend(len.to_be_bytes());
        if let Some(d) = data {
            b.extend(d);
        }
        self.s.write_all(&b)?;
        Ok(h)
    }

    /// Lit les réponses à `h` jusqu'à la fin ; `on_chunk(type, charge)` reçoit chaque morceau structuré.
    fn replies(&mut self, h: u64, buf: Option<(&mut [u8], u64)>, mut on_status: impl FnMut(u32, &[u8]) -> Result<()>) -> Result<()> {
        let mut buf = buf;
        loop {
            let magic = rd_u32(&mut self.s)?;
            match magic {
                SIMPLE_REPLY => {
                    let err = rd_u32(&mut self.s)?;
                    let rh = rd_u64(&mut self.s)?;
                    if rh != h {
                        bail!("NBD : réponse à une autre requête");
                    }
                    if err != 0 {
                        bail!("NBD : erreur {} ({err})", errno_text(err));
                    }
                    if let Some((b, _)) = buf.as_mut() {
                        self.s.read_exact(b)?;
                    }
                    return Ok(());
                }
                STRUCT_REPLY => {
                    let fl = rd_u16(&mut self.s)?;
                    let typ = rd_u16(&mut self.s)?;
                    let rh = rd_u64(&mut self.s)?;
                    let n = rd_u32(&mut self.s)? as usize;
                    if rh != h {
                        bail!("NBD : réponse à une autre requête");
                    }
                    match typ {
                        RT_NONE => {}
                        RT_OFFSET_DATA => {
                            let o = rd_u64(&mut self.s)?;
                            let k = n.checked_sub(8).ok_or_else(|| anyhow!("NBD : morceau de données invalide"))?;
                            let (b, base) = buf.as_mut().ok_or_else(|| anyhow!("NBD : données inattendues"))?;
                            let start = o.checked_sub(*base).ok_or_else(|| anyhow!("NBD : décalage hors requête"))? as usize;
                            if start + k > b.len() {
                                bail!("NBD : données hors requête");
                            }
                            self.s.read_exact(&mut b[start..start + k])?;
                        }
                        RT_OFFSET_HOLE => {
                            let o = rd_u64(&mut self.s)?;
                            let k = rd_u32(&mut self.s)? as usize;
                            let (b, base) = buf.as_mut().ok_or_else(|| anyhow!("NBD : trou inattendu"))?;
                            let start = o.checked_sub(*base).ok_or_else(|| anyhow!("NBD : décalage hors requête"))? as usize;
                            if start + k > b.len() {
                                bail!("NBD : trou hors requête");
                            }
                            b[start..start + k].fill(0);
                        }
                        RT_BLOCK_STATUS => {
                            let d = rd_vec(&mut self.s, n)?;
                            if d.len() < 4 {
                                bail!("NBD : état des blocs invalide");
                            }
                            let id = u32::from_be_bytes([d[0], d[1], d[2], d[3]]);
                            on_status(id, &d[4..])?;
                        }
                        t if t & 0x8000 != 0 => {
                            let d = rd_vec(&mut self.s, n)?;
                            let err = if d.len() >= 4 { u32::from_be_bytes([d[0], d[1], d[2], d[3]]) } else { 0 };
                            let ml = if d.len() >= 6 { u16::from_be_bytes([d[4], d[5]]) as usize } else { 0 };
                            let msg = d.get(6..6 + ml).map(|m| String::from_utf8_lossy(m).into_owned()).unwrap_or_default();
                            bail!("NBD : erreur {} ({err}) {msg}", errno_text(err));
                        }
                        _ => {
                            rd_vec(&mut self.s, n)?;
                        }
                    }
                    if fl & RF_DONE != 0 {
                        return Ok(());
                    }
                }
                m => bail!("NBD : réponse de magie inconnue {m:#x}"),
            }
        }
    }

    /// Lit `buf.len()` octets à `off` (au-delà de la fin de l'export : zéros).
    pub fn read_at(&mut self, off: u64, buf: &mut [u8]) -> Result<()> {
        let mut pos = 0usize;
        while pos < buf.len() {
            let o = off + pos as u64;
            if o >= self.size {
                buf[pos..].fill(0);
                break;
            }
            let n = (buf.len() - pos).min(MAX_IO).min((self.size - o) as usize);
            let h = self.request(CMD_READ, 0, o, n as u32, None)?;
            self.replies(h, Some((&mut buf[pos..pos + n], o)), |_, _| Ok(()))?;
            pos += n;
        }
        Ok(())
    }

    pub fn write_at(&mut self, off: u64, data: &[u8]) -> Result<()> {
        if self.flags & TF_READ_ONLY != 0 {
            bail!("NBD : export en lecture seule");
        }
        for (i, part) in data.chunks(MAX_IO).enumerate() {
            let h = self.request(CMD_WRITE, 0, off + (i * MAX_IO) as u64, part.len() as u32, Some(part))?;
            self.replies(h, None, |_, _| Ok(()))?;
        }
        Ok(())
    }

    /// Zéros sur [off, off+len) : commande dédiée si le serveur l'accepte, sinon écriture de zéros.
    pub fn write_zeroes(&mut self, off: u64, len: u64) -> Result<()> {
        if self.flags & TF_SEND_WRITE_ZEROES != 0 {
            let mut o = off;
            let end = off + len;
            while o < end {
                let n = (end - o).min(1 << 30) as u32;
                let h = self.request(CMD_WRITE_ZEROES, 0, o, n, None)?;
                self.replies(h, None, |_, _| Ok(()))?;
                o += n as u64;
            }
            return Ok(());
        }
        let z = vec![0u8; (len as usize).min(MAX_IO)];
        let mut o = off;
        while o < off + len {
            let n = ((off + len - o) as usize).min(z.len());
            self.write_at(o, &z[..n])?;
            o += n as u64;
        }
        Ok(())
    }

    pub fn flush(&mut self) -> Result<()> {
        if self.flags & TF_SEND_FLUSH != 0 {
            let h = self.request(CMD_FLUSH, 0, 0, 0, None)?;
            self.replies(h, None, |_, _| Ok(()))?;
        }
        Ok(())
    }

    /// Zones [offset, longueur] du contexte négocié dont l'état vérifie `want(flags)`, fusionnées.
    pub fn extents(&mut self, want: impl Fn(u32) -> bool) -> Result<Vec<(u64, u64)>> {
        let id = self.meta_id.ok_or_else(|| anyhow!("NBD : aucun contexte de métadonnées négocié"))?;
        let mut out: Vec<(u64, u64)> = Vec::new();
        let mut off = 0u64;
        while off < self.size {
            let n = (self.size - off).min(1 << 31) as u32;
            let h = self.request(CMD_BLOCK_STATUS, 0, off, n, None)?;
            let mut pos = off;
            self.replies(h, None, |cid, d| {
                if cid != id {
                    return Ok(());
                }
                for e in d.chunks_exact(8) {
                    let len = u32::from_be_bytes([e[0], e[1], e[2], e[3]]) as u64;
                    let fl = u32::from_be_bytes([e[4], e[5], e[6], e[7]]);
                    if len == 0 {
                        continue;
                    }
                    if want(fl) {
                        match out.last_mut() {
                            Some(l) if l.0 + l.1 == pos => l.1 += len,
                            _ => out.push((pos, len)),
                        }
                    }
                    pos += len;
                }
                Ok(())
            })?;
            if pos <= off {
                bail!("NBD : état des blocs sans progression à {off}");
            }
            off = pos.min(self.size);
        }
        if let Some(l) = out.last_mut() {
            if l.0 + l.1 > self.size {
                l.1 = self.size - l.0;
            }
        }
        Ok(out)
    }
}

impl Drop for Client {
    fn drop(&mut self) {
        let _ = self.request(CMD_DISC, 0, 0, 0, None);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn adresses() {
        assert_eq!(
            parse_uri("nbd+unix:///drive-scsi0?socket=/run/k/a.sock").unwrap(),
            Addr::Unix { socket: "/run/k/a.sock".into(), export: "drive-scsi0".into() }
        );
        assert_eq!(
            parse_uri("nbd+unix:///?socket=%2Frun%2Fx").unwrap(),
            Addr::Unix { socket: "/run/x".into(), export: "".into() }
        );
        assert_eq!(parse_uri("nbd://10.0.0.1:10810/e").unwrap(), Addr::Tcp { host: "10.0.0.1".into(), port: 10810, export: "e".into() });
        assert_eq!(parse_uri("nbd://h/e").unwrap(), Addr::Tcp { host: "h".into(), port: 10809, export: "e".into() });
        assert!(parse_uri("nbd+unix:///e").is_err());
        assert!(parse_uri("nbd+unix:///e?socket=rel").is_err());
        assert!(parse_uri("http://x").is_err());
    }
}
