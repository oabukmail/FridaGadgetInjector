use base64::Engine;
use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

#[derive(Debug, Clone)]
pub struct SignerInfo {
    pub scheme: String,
    pub sha256_hex: String,
    pub cert_b64: String,
}

fn read_u32_le(buf: &[u8], off: usize) -> Option<u32> {
    let bytes: [u8; 4] = buf.get(off..off + 4)?.try_into().ok()?;
    Some(u32::from_le_bytes(bytes))
}

fn read_u64_le(buf: &[u8], off: usize) -> Option<u64> {
    let bytes: [u8; 8] = buf.get(off..off + 8)?.try_into().ok()?;
    Some(u64::from_le_bytes(bytes))
}

fn lp(buf: &[u8], off: usize) -> Option<(&[u8], usize)> {
    let n = read_u32_le(buf, off)? as usize;
    let start = off.checked_add(4)?;
    let end = start.checked_add(n)?;
    Some((buf.get(start..end)?, end))
}

fn find_blocks(path: &Path) -> Option<Vec<(u32, Vec<u8>)>> {
    let mut f = File::open(path).ok()?;
    let size = f.seek(SeekFrom::End(0)).ok()?;
    let tail_len = size.min(65557);
    f.seek(SeekFrom::Start(size - tail_len)).ok()?;
    let mut tail = vec![0u8; tail_len as usize];
    f.read_exact(&mut tail).ok()?;

    let eocd_pos = tail.windows(4).rposition(|w| w == b"PK\x05\x06")?;
    let cd_off = read_u32_le(&tail, eocd_pos + 16)? as u64;
    if cd_off < 32 || cd_off > size {
        return None;
    }

    f.seek(SeekFrom::Start(cd_off - 24)).ok()?;
    let mut footer = [0u8; 24];
    f.read_exact(&mut footer).ok()?;
    let sz = read_u64_le(&footer, 0)?;
    if &footer[8..24] != b"APK Sig Block 42" {
        return None;
    }
    let total = sz.checked_add(8)?;
    let start = cd_off.checked_sub(total)?;
    f.seek(SeekFrom::Start(start)).ok()?;
    let mut blk = vec![0u8; total as usize];
    f.read_exact(&mut blk).ok()?;

    let mut pos = 8usize;
    let end = total as usize - 24;
    let mut out = Vec::new();
    while pos + 12 <= end {
        let plen = read_u64_le(&blk, pos)? as usize;
        pos += 8;
        if plen < 4 {
            break;
        }
        let bid = read_u32_le(&blk, pos)?;
        pos += 4;
        let vlen = plen - 4;
        if pos + vlen > end {
            break;
        }
        out.push((bid, blk[pos..pos + vlen].to_vec()));
        pos += vlen;
    }
    Some(out)
}

fn certs_from_scheme(val: &[u8]) -> Vec<Vec<u8>> {
    let Some((seq, _)) = lp(val, 0) else {
        return Vec::new();
    };
    let mut off = 0usize;
    let mut certs = Vec::new();
    while off < seq.len() {
        let Some((signer, next_off)) = lp(seq, off) else {
            break;
        };
        off = next_off;
        let Some((signed, _)) = lp(signer, 0) else {
            continue;
        };
        let Some((_digests, o)) = lp(signed, 0) else {
            continue;
        };
        let Some((cert_seq, _)) = lp(signed, o) else {
            continue;
        };
        let mut co = 0usize;
        while co < cert_seq.len() {
            let Some((cert, next_co)) = lp(cert_seq, co) else {
                break;
            };
            co = next_co;
            certs.push(cert.to_vec());
        }
    }
    certs
}

pub fn extract_signer(path: &Path) -> Option<SignerInfo> {
    const SCHEMES: &[(u32, &str)] = &[
        (0x1b93ad61, "v3.1"),
        (0xf05368c0, "v3"),
        (0x7109871a, "v2"),
    ];
    let blocks = find_blocks(path)?;
    for &(bid, name) in SCHEMES {
        if let Some((_, val)) = blocks.iter().find(|(id, _)| *id == bid) {
            let certs = certs_from_scheme(val);
            if let Some(der) = certs.first() {
                let hash = Sha256::digest(der);
                return Some(SignerInfo {
                    scheme: name.into(),
                    sha256_hex: hex::encode(hash),
                    cert_b64: base64::engine::general_purpose::STANDARD.encode(der),
                });
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use tempfile::NamedTempFile;

    #[test]
    fn parses_v2_block() {
        fn lp_vec(d: &[u8]) -> Vec<u8> {
            let mut v = (d.len() as u32).to_le_bytes().to_vec();
            v.extend_from_slice(d);
            v
        }
        let cert = b"RUST-TEST-CERT";
        let signed = [lp_vec(b""), lp_vec(&lp_vec(cert))].concat();
        let val = lp_vec(&lp_vec(&lp_vec(&signed)));
        let mut pair = ((4 + val.len()) as u64).to_le_bytes().to_vec();
        pair.extend_from_slice(&0x7109871au32.to_le_bytes());
        pair.extend_from_slice(&val);
        let blk_sz = (pair.len() + 24) as u64;
        let mut sig_blk = blk_sz.to_le_bytes().to_vec();
        sig_blk.extend_from_slice(&pair);
        sig_blk.extend_from_slice(&blk_sz.to_le_bytes());
        sig_blk.extend_from_slice(b"APK Sig Block 42");

        let mut buf = Vec::new();
        let fname = b"AndroidManifest.xml";
        let fdata = b"data";
        buf.extend_from_slice(&0x04034b50u32.to_le_bytes());
        buf.extend_from_slice(&20u16.to_le_bytes());
        buf.extend_from_slice(&[0u8; 12]);
        buf.extend_from_slice(&(fdata.len() as u32).to_le_bytes());
        buf.extend_from_slice(&(fdata.len() as u32).to_le_bytes());
        buf.extend_from_slice(&(fname.len() as u16).to_le_bytes());
        buf.extend_from_slice(&0u16.to_le_bytes());
        buf.extend_from_slice(fname);
        buf.extend_from_slice(fdata);
        buf.extend_from_slice(&sig_blk);

        let cd_off = buf.len() as u32;
        let mut cd = Vec::new();
        cd.extend_from_slice(&0x02014b50u32.to_le_bytes());
        cd.extend_from_slice(&20u16.to_le_bytes());
        cd.extend_from_slice(&20u16.to_le_bytes());
        cd.extend_from_slice(&[0u8; 12]);
        cd.extend_from_slice(&(fdata.len() as u32).to_le_bytes());
        cd.extend_from_slice(&(fdata.len() as u32).to_le_bytes());
        cd.extend_from_slice(&(fname.len() as u16).to_le_bytes());
        cd.extend_from_slice(&[0u8; 14]);
        cd.extend_from_slice(fname);
        buf.extend_from_slice(&cd);
        buf.extend_from_slice(&0x06054b50u32.to_le_bytes());
        buf.extend_from_slice(&[0u8; 6]);
        buf.extend_from_slice(&1u16.to_le_bytes());
        buf.extend_from_slice(&(cd.len() as u32).to_le_bytes());
        buf.extend_from_slice(&cd_off.to_le_bytes());
        buf.extend_from_slice(&0u16.to_le_bytes());

        let mut tf = NamedTempFile::new().unwrap();
        tf.write_all(&buf).unwrap();
        let info = extract_signer(tf.path()).unwrap();
        assert_eq!(info.scheme, "v2");
        assert_eq!(info.sha256_hex, hex::encode(Sha256::digest(cert)));
    }
}
