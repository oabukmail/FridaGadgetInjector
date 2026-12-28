use anyhow::{bail, Context, Result};
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;
use std::process::Command;

const PT_LOAD: u32 = 1;
const PT_DYNAMIC: u32 = 2;
const DT_NULL: i64 = 0;
const DT_NEEDED: i64 = 1;
const DT_STRTAB: i64 = 5;

#[derive(Debug, Clone)]
pub struct ElfLoadSeg {
    pub offset: u64,
    pub vaddr: u64,
    pub filesz: u64,
    pub align: u64,
    pub congruent: bool,
}

#[derive(Debug, Clone)]
pub struct ElfMeta {
    pub abi: Option<&'static str>,
    pub min_align: u64,
    pub all_congruent: bool,
    pub needed: Vec<String>,
}

fn r16(b: &[u8], o: usize, le: bool) -> u16 {
    let arr = [b[o], b[o + 1]];
    if le { u16::from_le_bytes(arr) } else { u16::from_be_bytes(arr) }
}
fn r32(b: &[u8], o: usize, le: bool) -> u32 {
    let arr = [b[o], b[o + 1], b[o + 2], b[o + 3]];
    if le { u32::from_le_bytes(arr) } else { u32::from_be_bytes(arr) }
}
fn r64(b: &[u8], o: usize, le: bool) -> u64 {
    let arr: [u8; 8] = b[o..o + 8].try_into().unwrap();
    if le { u64::from_le_bytes(arr) } else { u64::from_be_bytes(arr) }
}

pub fn read_elf_meta(path: &Path) -> Result<ElfMeta> {
    let mut f = File::open(path).with_context(|| format!("Failed to open ELF: {}", path.display()))?;
    let mut ident = [0u8; 16];
    f.read_exact(&mut ident)?;
    if &ident[0..4] != b"\x7fELF" {
        bail!("not an ELF file: {}", path.display());
    }
    let ei_class = ident[4];
    let le = match ident[5] {
        1 => true,
        2 => false,
        _ => bail!("invalid ELF endianness"),
    };

    let (e_machine, e_phoff, e_phentsize, e_phnum) = if ei_class == 2 {
        let mut h = [0u8; 48];
        f.read_exact(&mut h)?;
        (
            r16(&h, 2, le),
            r64(&h, 16, le),
            r16(&h, 38, le) as usize,
            r16(&h, 40, le) as usize,
        )
    } else if ei_class == 1 {
        let mut h = [0u8; 36];
        f.read_exact(&mut h)?;
        (
            r16(&h, 2, le),
            r32(&h, 12, le) as u64,
            r16(&h, 26, le) as usize,
            r16(&h, 28, le) as usize,
        )
    } else {
        bail!("invalid ELF class");
    };

    let abi = match e_machine {
        183 => Some("arm64-v8a"),
        40 => Some("armeabi-v7a"),
        62 => Some("x86_64"),
        3 => Some("x86"),
        _ => None,
    };

    let mut loads = Vec::new();
    let mut dyn_info: Option<(u64, u64)> = None;
    for i in 0..e_phnum {
        f.seek(SeekFrom::Start(e_phoff + (i * e_phentsize) as u64))?;
        if ei_class == 2 {
            let mut ph = [0u8; 56];
            if f.read_exact(&mut ph).is_err() {
                break;
            }
            let p_type = r32(&ph, 0, le);
            let p_offset = r64(&ph, 8, le);
            let p_vaddr = r64(&ph, 16, le);
            let p_filesz = r64(&ph, 32, le);
            let p_align = r64(&ph, 48, le);
            if p_type == PT_LOAD {
                loads.push(ElfLoadSeg {
                    offset: p_offset,
                    vaddr: p_vaddr,
                    filesz: p_filesz,
                    align: p_align,
                    congruent: p_align == 0 || (p_offset % p_align) == (p_vaddr % p_align),
                });
            } else if p_type == PT_DYNAMIC {
                dyn_info = Some((p_offset, p_filesz));
            }
        } else {
            let mut ph = [0u8; 32];
            if f.read_exact(&mut ph).is_err() {
                break;
            }
            let p_type = r32(&ph, 0, le);
            let p_offset = r32(&ph, 4, le) as u64;
            let p_vaddr = r32(&ph, 8, le) as u64;
            let p_filesz = r32(&ph, 16, le) as u64;
            let p_align = r32(&ph, 28, le) as u64;
            if p_type == PT_LOAD {
                loads.push(ElfLoadSeg {
                    offset: p_offset,
                    vaddr: p_vaddr,
                    filesz: p_filesz,
                    align: p_align,
                    congruent: p_align == 0 || (p_offset % p_align) == (p_vaddr % p_align),
                });
            } else if p_type == PT_DYNAMIC {
                dyn_info = Some((p_offset, p_filesz));
            }
        }
    }

    let mut needed = Vec::new();
    if let Some((d_off, d_sz)) = dyn_info {
        f.seek(SeekFrom::Start(d_off))?;
        let mut draw = vec![0u8; d_sz as usize];
        if f.read_exact(&mut draw).is_ok() {
            let step = if ei_class == 2 { 16 } else { 8 };
            let mut strtab_va = None;
            let mut needed_offs = Vec::new();
            let mut pos = 0;
            while pos + step <= draw.len() {
                let (tag, val) = if ei_class == 2 {
                    (r64(&draw, pos, le) as i64, r64(&draw, pos + 8, le))
                } else {
                    (r32(&draw, pos, le) as i32 as i64, r32(&draw, pos + 4, le) as u64)
                };
                pos += step;
                if tag == DT_NULL {
                    break;
                } else if tag == DT_NEEDED {
                    needed_offs.push(val);
                } else if tag == DT_STRTAB {
                    strtab_va = Some(val);
                }
            }
            if let Some(va) = strtab_va {
                if let Some(seg) = loads
                    .iter()
                    .find(|s| va >= s.vaddr && va < s.vaddr + s.filesz)
                {
                    let base_off = seg.offset + (va - seg.vaddr);
                    for off in needed_offs {
                        if f.seek(SeekFrom::Start(base_off + off)).is_ok() {
                            let mut buf = [0u8; 512];
                            if let Ok(n) = f.read(&mut buf) {
                                let end = buf[..n].iter().position(|&c| c == 0).unwrap_or(n);
                                needed.push(String::from_utf8_lossy(&buf[..end]).into_owned());
                            }
                        }
                    }
                }
            }
        }
    }

    let min_align = loads.iter().map(|s| s.align).min().unwrap_or(0);
    let all_congruent = loads.iter().all(|s| s.congruent);
    Ok(ElfMeta {
        abi,
        min_align,
        all_congruent,
        needed,
    })
}

pub fn detect_abi(path: &Path) -> Option<&'static str> {
    read_elf_meta(path).ok().and_then(|m| m.abi)
}

#[derive(Debug)]
pub struct ElfPatchReport {
    pub backend: String,
    pub before_align: u64,
    pub after_align: u64,
    pub congruent: bool,
    pub warning: Option<String>,
}

fn patch_with_patchelf(
    patchelf: &Path,
    target: &Path,
    add_lib: &str,
    remove_libs: &[&str],
) -> Result<()> {
    let out = Command::new(patchelf)
        .args(["--print-needed"])
        .arg(target)
        .output()?;
    let cur = String::from_utf8_lossy(&out.stdout);
    let existing: Vec<&str> = cur.split_whitespace().collect();
    for rem in remove_libs {
        if existing.contains(rem) {
            let st = Command::new(patchelf)
                .args(["--remove-needed", rem])
                .arg(target)
                .status()?;
            if !st.success() {
                bail!("patchelf --remove-needed {rem} failed");
            }
        }
    }
    if !existing.contains(&add_lib) {
        let st = Command::new(patchelf)
            .args(["--add-needed", add_lib])
            .arg(target)
            .status()?;
        if !st.success() {
            bail!("patchelf --add-needed {add_lib} failed");
        }
    }
    Ok(())
}

fn patch_with_lief(target: &Path, add_lib: &str, remove_libs: &[&str]) -> Result<()> {
    let py = r#"
import lief, os, sys
p, add_lib, rem_csv = sys.argv[1], sys.argv[2], sys.argv[3]
b = lief.ELF.parse(p)
if b is None:
    sys.exit('lief parse returned None')
for r in [x for x in rem_csv.split(',') if x]:
    if r in list(b.libraries):
        b.remove_library(r)
if add_lib not in list(b.libraries):
    b.add_library(add_lib)
tmp = p + '.lief.tmp'
b.write(tmp)
os.replace(tmp, p)
"#;
    let st = Command::new("python3")
        .args(["-c", py])
        .arg(target)
        .arg(add_lib)
        .arg(remove_libs.join(","))
        .status()
        .context("python3 not found for lief backend")?;
    if !st.success() {
        bail!("python lief ELF patch failed");
    }
    Ok(())
}

fn python_has_lief() -> bool {
    Command::new("python3")
        .args(["-c", "import lief"])
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

pub fn patch_dt_needed(
    target: &Path,
    add_lib: &str,
    remove_libs: &[&str],
    backend: &str,
    patchelf: Option<&Path>,
    min_target_align: u64,
) -> Result<ElfPatchReport> {
    let before = read_elf_meta(target)?;
    let backup = target.with_extension("orig.bak");
    fs::copy(target, &backup)?;
    let cleanup = || {
        let _ = fs::remove_file(&backup);
    };

    let filtered_rem: Vec<&str> = remove_libs
        .iter()
        .copied()
        .filter(|&r| r != add_lib)
        .collect();

    let have_lief = python_has_lief();
    let mut used = String::new();
    let res = (|| -> Result<()> {
        match backend {
            "lief" => {
                if !have_lief {
                    bail!("python lief module not installed");
                }
                patch_with_lief(target, add_lib, &filtered_rem)?;
                used = "lief".into();
            }
            "patchelf" => {
                let pe = patchelf.ok_or_else(|| anyhow::anyhow!("patchelf not found"))?;
                patch_with_patchelf(pe, target, add_lib, &filtered_rem)?;
                used = "patchelf".into();
            }
            _ => {
                if let Some(pe) = patchelf {
                    patch_with_patchelf(pe, target, add_lib, &filtered_rem)?;
                    used = "patchelf".into();
                    let after_try = read_elf_meta(target)?;
                    if have_lief
                        && (after_try.min_align < before.min_align || !after_try.all_congruent)
                    {
                        fs::copy(&backup, target)?;
                        patch_with_lief(target, add_lib, &filtered_rem)?;
                        used = "lief".into();
                    }
                } else if have_lief {
                    patch_with_lief(target, add_lib, &filtered_rem)?;
                    used = "lief".into();
                } else {
                    bail!("neither patchelf nor python lief is available");
                }
            }
        }
        Ok(())
    })();

    cleanup();
    res?;

    let after = read_elf_meta(target)?;
    if !after.needed.iter().any(|n| n == add_lib) {
        bail!("DT_NEEDED {add_lib} missing after {used} patch");
    }

    let warning = if after.min_align < before.min_align || !after.all_congruent {
        Some(format!(
            "align_degraded({}->{}, congruent={})",
            before.min_align, after.min_align, after.all_congruent
        ))
    } else if min_target_align > 0 && after.min_align < min_target_align {
        Some(format!(
            "align_below_target({}<{})",
            after.min_align, min_target_align
        ))
    } else {
        None
    };

    Ok(ElfPatchReport {
        backend: used,
        before_align: before.min_align,
        after_align: after.min_align,
        congruent: after.all_congruent,
        warning,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use tempfile::NamedTempFile;

    #[test]
    fn reads_elf64_abi_needed_align() {
        let strtab = b"\x00libc.so\x00";
        let phoff = 64u64;
        let dyn_off = 0x100u64;
        let str_off = 0x200u64;
        let fsz = str_off + strtab.len() as u64;
        let mut buf = vec![0u8; fsz as usize];
        buf[0..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
        buf[16..18].copy_from_slice(&3u16.to_le_bytes());
        buf[18..20].copy_from_slice(&183u16.to_le_bytes()); // AArch64
        buf[20..24].copy_from_slice(&1u32.to_le_bytes());
        buf[32..40].copy_from_slice(&phoff.to_le_bytes());
        buf[52..54].copy_from_slice(&64u16.to_le_bytes());
        buf[54..56].copy_from_slice(&56u16.to_le_bytes());
        buf[56..58].copy_from_slice(&2u16.to_le_bytes());

        // PT_LOAD
        let p0 = phoff as usize;
        buf[p0..p0 + 4].copy_from_slice(&1u32.to_le_bytes());
        buf[p0 + 4..p0 + 8].copy_from_slice(&5u32.to_le_bytes());
        buf[p0 + 32..p0 + 40].copy_from_slice(&fsz.to_le_bytes());
        buf[p0 + 40..p0 + 48].copy_from_slice(&fsz.to_le_bytes());
        buf[p0 + 48..p0 + 56].copy_from_slice(&16384u64.to_le_bytes());
        // PT_DYNAMIC
        let p1 = p0 + 56;
        buf[p1..p1 + 4].copy_from_slice(&2u32.to_le_bytes());
        buf[p1 + 4..p1 + 8].copy_from_slice(&6u32.to_le_bytes());
        buf[p1 + 8..p1 + 16].copy_from_slice(&dyn_off.to_le_bytes());
        buf[p1 + 16..p1 + 24].copy_from_slice(&dyn_off.to_le_bytes());
        buf[p1 + 32..p1 + 40].copy_from_slice(&48u64.to_le_bytes());
        buf[p1 + 40..p1 + 48].copy_from_slice(&48u64.to_le_bytes());

        let d = dyn_off as usize;
        buf[d..d + 8].copy_from_slice(&1i64.to_le_bytes());
        buf[d + 8..d + 16].copy_from_slice(&1u64.to_le_bytes());
        buf[d + 16..d + 24].copy_from_slice(&5i64.to_le_bytes());
        buf[d + 24..d + 32].copy_from_slice(&str_off.to_le_bytes());

        buf[str_off as usize..].copy_from_slice(strtab);

        let mut tf = NamedTempFile::new().unwrap();
        tf.write_all(&buf).unwrap();
        let meta = read_elf_meta(tf.path()).unwrap();
        assert_eq!(meta.abi, Some("arm64-v8a"));
        assert_eq!(meta.min_align, 16384);
        assert!(meta.all_congruent);
        assert_eq!(meta.needed, vec!["libc.so"]);
    }
}
