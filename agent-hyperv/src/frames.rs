//! Flux de blocs « kframes » (même format que le moteur kastel, engine/src/frames.rs) : en-tête `KFRAMES1`, puis
//! des trames `[décalage u64 LE][longueur u32 LE][type u8]` (+ données pour le type 0) ; type 1 = bloc nul, type 2 =
//! fin du flux.

use std::io::{self, Read};

pub const MAGIC: &[u8; 8] = b"KFRAMES1";
pub const DATA: u8 = 0;
pub const ZERO: u8 = 1;
pub const END: u8 = 2;

/// Trame sérialisée d'un bloc (les blocs entièrement nuls ne transportent aucun octet).
pub fn frame(off: u64, data: &[u8]) -> Vec<u8> {
    let zero = data.iter().all(|b| *b == 0);
    let mut v = Vec::with_capacity(13 + if zero { 0 } else { data.len() });
    v.extend_from_slice(&off.to_le_bytes());
    v.extend_from_slice(&(data.len() as u32).to_le_bytes());
    v.push(if zero { ZERO } else { DATA });
    if !zero {
        v.extend_from_slice(data);
    }
    v
}

pub fn end() -> Vec<u8> {
    let mut v = vec![0u8; 13];
    v[12] = END;
    v
}

pub enum Frame {
    Block(u64, Option<Vec<u8>>, u32),
    End,
}

pub fn read_header(r: &mut dyn Read) -> io::Result<()> {
    let mut m = [0u8; 8];
    r.read_exact(&mut m)?;
    if &m != MAGIC {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "flux de blocs : en-tête invalide"));
    }
    Ok(())
}

pub fn read_frame(r: &mut dyn Read, max: u32) -> io::Result<Frame> {
    let mut h = [0u8; 13];
    r.read_exact(&mut h)?;
    let off = u64::from_le_bytes(h[..8].try_into().unwrap());
    let len = u32::from_le_bytes(h[8..12].try_into().unwrap());
    match h[12] {
        END => Ok(Frame::End),
        ZERO => Ok(Frame::Block(off, None, len)),
        DATA if len <= max => {
            let mut d = vec![0u8; len as usize];
            r.read_exact(&mut d)?;
            Ok(Frame::Block(off, Some(d), len))
        }
        _ => Err(io::Error::new(io::ErrorKind::InvalidData, "flux de blocs : trame invalide")),
    }
}

/// Blocs [décalage, longueur] à lire pour couvrir des zones : alignés sur les blocs du dépôt, fusionnés, bornés à
/// la capacité (même calcul que touched_chunks du moteur).
pub fn aligned_chunks(areas: &[(u64, u64)], capacity: u64, cs: u64) -> Vec<(u64, u64)> {
    let mut idx: Vec<u64> = Vec::new();
    for &(off, len) in areas {
        if len == 0 || off >= capacity {
            continue;
        }
        let end = off.saturating_add(len).min(capacity);
        let a = off / cs;
        let b = (end - 1) / cs;
        idx.extend(a..=b);
    }
    idx.sort_unstable();
    idx.dedup();
    let mut out: Vec<(u64, u64)> = Vec::new();
    for i in idx {
        let o = i * cs;
        let l = cs.min(capacity - o);
        match out.last_mut() {
            Some(last) if last.0 + last.1 == o => last.1 += l,
            _ => out.push((o, l)),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn alignement() {
        let cs = 1 << 20;
        let cap = 10 * cs + 4096;
        assert_eq!(aligned_chunks(&[(5, 1)], cap, cs), vec![(0, cs)]);
        assert_eq!(aligned_chunks(&[(cs - 1, 2), (3 * cs, 10)], cap, cs), vec![(0, 2 * cs), (3 * cs, cs)]);
        assert_eq!(aligned_chunks(&[(10 * cs + 1, 1 << 40)], cap, cs), vec![(10 * cs, 4096)]);
        assert!(aligned_chunks(&[(cap, 5), (0, 0)], cap, cs).is_empty());
    }

    #[test]
    fn trames() {
        let mut s = MAGIC.to_vec();
        s.extend(frame(0, &[0, 0]));
        s.extend(frame(2, &[1, 2]));
        s.extend(end());
        let mut r = std::io::Cursor::new(s);
        read_header(&mut r).unwrap();
        assert!(matches!(read_frame(&mut r, 16).unwrap(), Frame::Block(0, None, 2)));
        match read_frame(&mut r, 16).unwrap() {
            Frame::Block(2, Some(d), 2) => assert_eq!(d, vec![1, 2]),
            _ => panic!(),
        }
        assert!(matches!(read_frame(&mut r, 16).unwrap(), Frame::End));
    }
}
