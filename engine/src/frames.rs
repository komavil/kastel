//! Flux de blocs « kframes » entre le moteur et un agent d'hôte (Hyper-V) : le disque n'est pas lisible depuis
//! l'appliance, l'agent lit les blocs sur l'hôte et les pousse ; l'appliance les passe au moteur sur l'entrée
//! standard. Même format pour la restauration (le moteur écrit, l'agent lit).
//!
//! Format : en-tête `KFRAMES1` (8 octets), puis des trames `[décalage u64 LE][longueur u32 LE][type u8]` suivies,
//! pour le type 0 (données), de `longueur` octets. Type 1 : bloc nul (aucun octet ne suit). Type 2 : fin du flux
//! (décalage et longueur nuls). Une trame couvre exactement un bloc du dépôt (le dernier bloc d'un disque peut être
//! plus court).

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::sync::{Arc, Condvar, Mutex, OnceLock};

use anyhow::{bail, Context, Result};

use crate::crypto::ZERO_ID;
use crate::source::Source;
use crate::util::{parallel_ordered, Progress};

pub const MAGIC: &[u8; 8] = b"KFRAMES1";
pub const DATA: u8 = 0;
pub const ZERO: u8 = 1;
pub const END: u8 = 2;
/// Trames reçues d'avance au plus (le moteur lit dans l'ordre, à quelques blocs près : fils de lecture × 4).
const MAX_AHEAD: usize = 256;
/// Taille maximale d'une trame (un bloc du dépôt fait 1 Mio par défaut, 16 Mio au plus).
const MAX_FRAME: u32 = 64 << 20;

pub fn write_header(w: &mut dyn Write) -> std::io::Result<()> {
    w.write_all(MAGIC)
}

pub fn write_frame(w: &mut dyn Write, off: u64, data: &[u8]) -> std::io::Result<()> {
    let zero = data.iter().all(|b| *b == 0);
    let mut h = [0u8; 13];
    h[..8].copy_from_slice(&off.to_le_bytes());
    h[8..12].copy_from_slice(&(data.len() as u32).to_le_bytes());
    h[12] = if zero { ZERO } else { DATA };
    w.write_all(&h)?;
    if !zero {
        w.write_all(data)?;
    }
    Ok(())
}

pub fn write_end(w: &mut dyn Write) -> std::io::Result<()> {
    let mut h = [0u8; 13];
    h[12] = END;
    w.write_all(&h)
}

/// Une trame lue : (décalage, données ou None pour un bloc nul de la longueur donnée).
pub enum Frame {
    Block(u64, u32, Option<Vec<u8>>),
    End,
}

pub fn read_header(r: &mut dyn Read) -> Result<()> {
    let mut m = [0u8; 8];
    r.read_exact(&mut m).context("flux de blocs : en-tête absent")?;
    if &m != MAGIC {
        bail!("flux de blocs : en-tête invalide");
    }
    Ok(())
}

pub fn read_frame(r: &mut dyn Read) -> Result<Frame> {
    let mut h = [0u8; 13];
    r.read_exact(&mut h).context("flux de blocs interrompu (trame attendue)")?;
    let off = u64::from_le_bytes(h[..8].try_into().unwrap());
    let len = u32::from_le_bytes(h[8..12].try_into().unwrap());
    match h[12] {
        END => Ok(Frame::End),
        ZERO => Ok(Frame::Block(off, len, None)),
        DATA => {
            if len > MAX_FRAME {
                bail!("flux de blocs : trame de {len} octets refusée");
            }
            let mut d = vec![0u8; len as usize];
            r.read_exact(&mut d).context("flux de blocs interrompu (données d'une trame)")?;
            Ok(Frame::Block(off, len, Some(d)))
        }
        t => bail!("flux de blocs : type de trame inconnu {t}"),
    }
}

struct Inner {
    reader: Box<dyn Read + Send>,
    started: bool,
    ended: bool,
    ahead: BTreeMap<u64, (u32, Option<Vec<u8>>)>,
    failed: Option<String>,
}

/// Flux partagé par tous les fils de lecture du moteur ; chaque fil demande un bloc par son décalage.
pub struct Shared {
    m: Mutex<Inner>,
    cv: Condvar,
}

impl Shared {
    pub fn new(reader: Box<dyn Read + Send>) -> Arc<Shared> {
        Arc::new(Shared {
            m: Mutex::new(Inner { reader, started: false, ended: false, ahead: BTreeMap::new(), failed: None }),
            cv: Condvar::new(),
        })
    }

    /// Bloc au décalage `off` (longueur `buf.len()`), en lisant le flux jusqu'à lui ; les trames reçues d'avance
    /// sont gardées pour les autres fils.
    pub fn take(&self, off: u64, buf: &mut [u8]) -> Result<()> {
        let mut g = self.m.lock().unwrap();
        loop {
            if let Some(e) = &g.failed {
                bail!("{e}");
            }
            if let Some((len, d)) = g.ahead.remove(&off) {
                if len as usize != buf.len() {
                    bail!("flux de blocs : trame de {len} octets au décalage {off}, {} attendus", buf.len());
                }
                match d {
                    Some(d) => buf.copy_from_slice(&d),
                    None => buf.fill(0),
                }
                self.cv.notify_all();
                return Ok(());
            }
            if g.ended {
                bail!("flux de blocs terminé sans le bloc au décalage {off}");
            }
            if g.ahead.len() >= MAX_AHEAD {
                // un autre fil consommera ; sinon l'agent n'envoie pas les blocs dans l'ordre demandé
                let (g2, t) = self.cv.wait_timeout(g, std::time::Duration::from_secs(120)).unwrap();
                g = g2;
                if t.timed_out() && g.ahead.len() >= MAX_AHEAD {
                    g.failed = Some(format!("flux de blocs : {MAX_AHEAD} trames d'avance sans le bloc {off} (ordre non respecté)"));
                }
                continue;
            }
            let r = (|| -> Result<Frame> {
                if !g.started {
                    read_header(&mut *g.reader)?;
                    g.started = true;
                }
                read_frame(&mut *g.reader)
            })();
            match r {
                Ok(Frame::End) => g.ended = true,
                Ok(Frame::Block(o, l, d)) => {
                    g.ahead.insert(o, (l, d));
                }
                Err(e) => g.failed = Some(format!("{e:#}")),
            }
            self.cv.notify_all();
        }
    }
}

static STDIN: OnceLock<Arc<Shared>> = OnceLock::new();

pub struct StreamSource {
    s: Arc<Shared>,
}

impl Source for StreamSource {
    fn read_at(&mut self, off: u64, buf: &mut [u8]) -> Result<()> {
        self.s.take(off, buf)
    }
}

/// `stream:-` : entrée standard (partagée par tous les fils) ; `stream:/chemin` : fichier (essais).
pub fn open(spec: &str) -> Result<Box<dyn Source>> {
    let s = if spec == "-" {
        STDIN.get_or_init(|| Shared::new(Box::new(std::io::stdin()))).clone()
    } else {
        static FILES: OnceLock<Mutex<std::collections::HashMap<String, Arc<Shared>>>> = OnceLock::new();
        let mut m = FILES.get_or_init(Default::default).lock().unwrap();
        match m.get(spec) {
            Some(s) => s.clone(),
            None => {
                let f = std::fs::File::open(spec).with_context(|| format!("ouverture de {spec}"))?;
                let s = Shared::new(Box::new(std::io::BufReader::with_capacity(1 << 20, f)));
                m.insert(spec.to_string(), s.clone());
                s
            }
        }
    };
    Ok(Box::new(StreamSource { s }))
}

/// Restauration vers un agent : trames des blocs non nuls du disque d'un point, dans l'ordre, puis la fin.
pub fn restore_to_writer(c: &crate::restore::Ctx, w: &mut dyn Write) -> Result<(u64, u64)> {
    let idx = c.index()?;
    let prog = Progress::new(idx.capacity, c.quiet);
    write_header(w)?;
    let cs = idx.chunk_size as u64;
    let nonzero: Vec<usize> = (0..idx.ids.len()).filter(|&i| idx.ids[i] != ZERO_ID).collect();
    let mut sent = 0u64;
    parallel_ordered(
        nonzero.len(),
        c.threads,
        c.threads * 4,
        |k| {
            let i = nonzero[k];
            c.repo.get_chunk(&idx.ids[i], idx.chunk_len(i))
        },
        |k, d| {
            write_frame(w, nonzero[k] as u64 * cs, &d)?;
            sent += d.len() as u64;
            prog.add(d.len() as u64);
            Ok(())
        },
    )?;
    write_end(w)?;
    w.flush()?;
    prog.finish();
    Ok((sent, nonzero.len() as u64))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_out_of_order() {
        let mut v = Vec::new();
        write_header(&mut v).unwrap();
        write_frame(&mut v, 4, &[1, 2, 3, 4]).unwrap();
        write_frame(&mut v, 0, &[0, 0, 0, 0]).unwrap();
        write_frame(&mut v, 8, &[9, 9]).unwrap();
        write_end(&mut v).unwrap();
        let s = Shared::new(Box::new(std::io::Cursor::new(v)));
        let mut b = [7u8; 4];
        s.take(0, &mut b).unwrap();
        assert_eq!(b, [0, 0, 0, 0]);
        s.take(4, &mut b).unwrap();
        assert_eq!(b, [1, 2, 3, 4]);
        let mut c = [0u8; 2];
        s.take(8, &mut c).unwrap();
        assert_eq!(c, [9, 9]);
        assert!(s.take(12, &mut c).is_err());
    }

    #[test]
    fn wrong_length_and_bad_header() {
        let mut v = Vec::new();
        write_header(&mut v).unwrap();
        write_frame(&mut v, 0, &[1, 2, 3]).unwrap();
        let s = Shared::new(Box::new(std::io::Cursor::new(v)));
        let mut b = [0u8; 4];
        assert!(s.take(0, &mut b).is_err());
        let s = Shared::new(Box::new(std::io::Cursor::new(b"XXXXXXXX".to_vec())));
        assert!(s.take(0, &mut b).is_err());
        // flux coupé : erreur, pas d'attente sans fin
        let mut v = Vec::new();
        write_header(&mut v).unwrap();
        let s = Shared::new(Box::new(std::io::Cursor::new(v)));
        assert!(s.take(0, &mut b).is_err());
    }
}
