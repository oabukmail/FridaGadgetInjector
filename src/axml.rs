use anyhow::{bail, Result};
use std::collections::HashMap;

const RES_XML_TYPE: u16 = 0x0003;
const RES_STRING_POOL_TYPE: u16 = 0x0001;
const RES_XML_RESOURCE_MAP_TYPE: u16 = 0x0180;
const RES_XML_START_NS_TYPE: u16 = 0x0100;
const RES_XML_END_NS_TYPE: u16 = 0x0101;
const RES_XML_START_ELEMENT_TYPE: u16 = 0x0102;
const RES_XML_END_ELEMENT_TYPE: u16 = 0x0103;
const RES_XML_CDATA_TYPE: u16 = 0x0104;

const TYPE_STRING: u8 = 0x03;
const TYPE_INT_BOOLEAN: u8 = 0x12;
const NO_INDEX: u32 = 0xFFFF_FFFF;
const RES_ID_EXTRACT_NATIVE_LIBS: u32 = 0x0101_04EA;
const ANDROID_NS: &str = "http://schemas.android.com/apk/res/android";

#[derive(Debug, Clone)]
pub struct AxmlInfo {
    pub pkg: String,
    pub orig_app: String,
    pub launcher: String,
    pub extract_native_libs: Option<bool>,
    pub action: String,
}

fn u16_at(b: &[u8], o: usize) -> u16 {
    u16::from_le_bytes([b[o], b[o + 1]])
}

fn u32_at(b: &[u8], o: usize) -> u32 {
    u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]])
}

fn put_u16(b: &mut [u8], o: usize, v: u16) {
    b[o..o + 2].copy_from_slice(&v.to_le_bytes());
}

fn put_u32(b: &mut [u8], o: usize, v: u32) {
    b[o..o + 4].copy_from_slice(&v.to_le_bytes());
}

fn dec_len8(b: &[u8], o: usize) -> (usize, usize) {
    let v = b[o] as usize;
    if v & 0x80 != 0 {
        (((v & 0x7F) << 8) | (b[o + 1] as usize), 2)
    } else {
        (v, 1)
    }
}

fn dec_len16(b: &[u8], o: usize) -> (usize, usize) {
    let v = u16_at(b, o) as usize;
    if v & 0x8000 != 0 {
        (((v & 0x7FFF) << 16) | (u16_at(b, o + 2) as usize), 4)
    } else {
        (v, 2)
    }
}

struct StringPool {
    strings: Vec<String>,
    is_utf8: bool,
    flags: u32,
    style_count: u32,
}

fn parse_string_pool(chunk: &[u8]) -> Result<StringPool> {
    if chunk.len() < 28 {
        bail!("truncated string pool");
    }
    let hdr_size = u16_at(chunk, 2) as usize;
    let string_count = u32_at(chunk, 8) as usize;
    let style_count = u32_at(chunk, 12);
    let flags = u32_at(chunk, 16);
    let strings_start = u32_at(chunk, 20) as usize;
    let is_utf8 = (flags & (1 << 8)) != 0;

    let mut strings = Vec::with_capacity(string_count);
    for i in 0..string_count {
        let off = u32_at(chunk, hdr_size + i * 4) as usize;
        let pos = strings_start + off;
        if is_utf8 {
            let (_u16len, n1) = dec_len8(chunk, pos);
            let (blen, n2) = dec_len8(chunk, pos + n1);
            let start = pos + n1 + n2;
            let raw = chunk.get(start..start + blen).unwrap_or(&[]);
            strings.push(String::from_utf8_lossy(raw).into_owned());
        } else {
            let (ulen, n1) = dec_len16(chunk, pos);
            let start = pos + n1;
            let mut units = Vec::with_capacity(ulen);
            for j in 0..ulen {
                if start + j * 2 + 2 <= chunk.len() {
                    units.push(u16_at(chunk, start + j * 2));
                }
            }
            strings.push(String::from_utf16_lossy(&units));
        }
    }
    Ok(StringPool {
        strings,
        is_utf8,
        flags,
        style_count,
    })
}

fn encode_string(s: &str, is_utf8: bool) -> Vec<u8> {
    let mut out = Vec::new();
    if is_utf8 {
        let raw = s.as_bytes();
        let u16_len = s.encode_utf16().count();
        let enc8 = |n: usize, buf: &mut Vec<u8>| {
            if n < 0x80 {
                buf.push(n as u8);
            } else {
                buf.push((0x80 | (n >> 8)) as u8);
                buf.push((n & 0xFF) as u8);
            }
        };
        enc8(u16_len, &mut out);
        enc8(raw.len(), &mut out);
        out.extend_from_slice(raw);
        out.push(0);
    } else {
        let units: Vec<u16> = s.encode_utf16().collect();
        if units.len() < 0x8000 {
            out.extend_from_slice(&(units.len() as u16).to_le_bytes());
        } else {
            out.extend_from_slice(&((0x8000 | (units.len() >> 16)) as u16).to_le_bytes());
            out.extend_from_slice(&((units.len() & 0xFFFF) as u16).to_le_bytes());
        }
        for u in units {
            out.extend_from_slice(&u.to_le_bytes());
        }
        out.extend_from_slice(&0u16.to_le_bytes());
    }
    out
}

fn rebuild_string_pool(sp: &StringPool, strings: &[String]) -> Option<Vec<u8>> {
    if sp.style_count != 0 {
        return None;
    }
    let hdr_size = 28u32;
    let mut offsets = Vec::with_capacity(strings.len());
    let mut blob = Vec::new();
    for s in strings {
        offsets.push(blob.len() as u32);
        blob.extend_from_slice(&encode_string(s, sp.is_utf8));
    }
    while blob.len() % 4 != 0 {
        blob.push(0);
    }
    let strings_start = hdr_size + (strings.len() as u32) * 4;
    let total_size = strings_start + (blob.len() as u32);
    let mut out = Vec::with_capacity(total_size as usize);
    out.extend_from_slice(&RES_STRING_POOL_TYPE.to_le_bytes());
    out.extend_from_slice(&(hdr_size as u16).to_le_bytes());
    out.extend_from_slice(&total_size.to_le_bytes());
    out.extend_from_slice(&(strings.len() as u32).to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&sp.flags.to_le_bytes());
    out.extend_from_slice(&strings_start.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    for o in offsets {
        out.extend_from_slice(&o.to_le_bytes());
    }
    out.extend_from_slice(&blob);
    Some(out)
}

fn get_str(strings: &[String], idx: u32) -> &str {
    strings.get(idx as usize).map(|s| s.as_str()).unwrap_or("")
}

fn resolve_cls(pkg: &str, name: &str) -> String {
    if name.is_empty() {
        String::new()
    } else if name.starts_with('.') {
        format!("{pkg}{name}")
    } else if !name.contains('.') {
        format!("{pkg}.{name}")
    } else {
        name.to_string()
    }
}

pub fn is_binary_axml(data: &[u8]) -> bool {
    data.len() >= 8 && u16_at(data, 0) == RES_XML_TYPE
}

pub fn inspect_and_patch(data: &[u8], set_extract_native_libs: bool) -> Result<(AxmlInfo, Option<Vec<u8>>)> {
    if !is_binary_axml(data) || u16_at(data, 2) != 8 {
        bail!("not a binary AXML document");
    }
    let total_size = (u32_at(data, 4) as usize).min(data.len());
    let mut chunks = Vec::new();
    let mut pos = 8usize;
    while pos + 8 <= total_size {
        let ct = u16_at(data, pos);
        let ch = u16_at(data, pos + 2) as usize;
        let csz = u32_at(data, pos + 4) as usize;
        if csz < 8 || pos + csz > total_size {
            bail!("corrupt AXML chunk at {pos}");
        }
        chunks.push((ct, ch, pos, csz));
        pos += csz;
    }
    if chunks.is_empty() || chunks[0].0 != RES_STRING_POOL_TYPE {
        bail!("missing AXML string pool");
    }
    let (_, _, sp_off, sp_sz) = chunks[0];
    let sp = parse_string_pool(&data[sp_off..sp_off + sp_sz])?;
    let strings = &sp.strings;

    let mut res_map_idx = None;
    let mut res_ids = Vec::new();
    for (i, &(ct, ch, off, sz)) in chunks.iter().enumerate() {
        if ct == RES_XML_RESOURCE_MAP_TYPE {
            res_map_idx = Some(i);
            let mut p = off + ch;
            while p + 4 <= off + sz {
                res_ids.push(u32_at(data, p));
                p += 4;
            }
            break;
        }
    }

    let mut pkg = String::new();
    let mut app_name = String::new();
    let mut extract_val = None;
    let mut launcher = String::new();
    let mut stack = Vec::<String>::new();
    let mut cur_activity: Option<String> = None;
    let mut has_main = false;
    let mut has_launcher = false;
    let mut app_chunk_idx = None;
    let mut app_attr_patch_off = None;
    let mut app_insert_info: Option<(usize, usize, usize, Vec<(usize, u32)>)> = None;
    let mut android_ns_idx: Option<u32> = None;

    for (i, &(ct, _ch, off, _sz)) in chunks.iter().enumerate() {
        match ct {
            RES_XML_START_ELEMENT_TYPE => {
                let name_idx = u32_at(data, off + 20);
                let attr_start = u16_at(data, off + 24) as usize;
                let attr_size = u16_at(data, off + 26) as usize;
                let attr_count = u16_at(data, off + 28) as usize;
                let tag = get_str(strings, name_idx);

                let mut attrs: HashMap<(&str, &str), (u8, u32, u32, usize, u32)> = HashMap::new();
                let mut attr_rids = Vec::with_capacity(attr_count);
                for ai in 0..attr_count {
                    let ao = off + 16 + attr_start + ai * attr_size;
                    let a_ns = u32_at(data, ao);
                    let a_name = u32_at(data, ao + 4);
                    let a_raw = u32_at(data, ao + 8);
                    let a_vtype = data[ao + 15];
                    let a_vdata = u32_at(data, ao + 16);
                    let ans_str = get_str(strings, a_ns);
                    let an_str = get_str(strings, a_name);
                    if ans_str == ANDROID_NS && android_ns_idx.is_none() {
                        android_ns_idx = Some(a_ns);
                    }
                    let rid = res_ids.get(a_name as usize).copied().unwrap_or(0);
                    attrs.insert((ans_str, an_str), (a_vtype, a_vdata, a_raw, ao, rid));
                    attr_rids.push((ai, rid));
                }
                stack.push(tag.to_string());

                let attr_str = |ns: &str, nm: &str| -> Option<String> {
                    let &(vt, vd, raw, _, _) = attrs.get(&(ns, nm))?;
                    let s = if vt == TYPE_STRING {
                        get_str(strings, vd)
                    } else {
                        get_str(strings, raw)
                    };
                    Some(s.to_string())
                };

                if tag == "manifest" {
                    if let Some(v) = attr_str("", "package") {
                        pkg = v;
                    }
                } else if tag == "application" {
                    app_chunk_idx = Some(i);
                    if let Some(v) = attr_str(ANDROID_NS, "name") {
                        app_name = v;
                    }
                    let ex = attrs
                        .get(&(ANDROID_NS, "extractNativeLibs"))
                        .copied()
                        .or_else(|| {
                            attrs
                                .values()
                                .find(|v| v.4 == RES_ID_EXTRACT_NATIVE_LIBS)
                                .copied()
                        });
                    if let Some((_vt, vd, _raw, ao, _rid)) = ex {
                        extract_val = Some(vd != 0);
                        app_attr_patch_off = Some(ao + 12);
                    } else {
                        app_insert_info = Some((attr_start, attr_size, attr_count, attr_rids));
                    }
                } else if tag == "activity" || tag == "activity-alias" {
                    cur_activity = attr_str(ANDROID_NS, "targetActivity")
                        .or_else(|| attr_str(ANDROID_NS, "name"));
                    has_main = false;
                    has_launcher = false;
                } else if tag == "action"
                    && stack.iter().any(|s| s == "intent-filter")
                    && cur_activity.is_some()
                {
                    if attr_str(ANDROID_NS, "name").as_deref() == Some("android.intent.action.MAIN") {
                        has_main = true;
                    }
                } else if tag == "category"
                    && stack.iter().any(|s| s == "intent-filter")
                    && cur_activity.is_some()
                {
                    if attr_str(ANDROID_NS, "name").as_deref()
                        == Some("android.intent.category.LAUNCHER")
                    {
                        has_launcher = true;
                    }
                }
            }
            RES_XML_END_ELEMENT_TYPE => {
                let name_idx = u32_at(data, off + 20);
                let tag = get_str(strings, name_idx);
                if tag == "intent-filter" && has_main && has_launcher && launcher.is_empty() {
                    if let Some(ref act) = cur_activity {
                        launcher = act.clone();
                    }
                } else if tag == "activity" || tag == "activity-alias" {
                    cur_activity = None;
                }
                stack.pop();
            }
            _ => {}
        }
    }

    let mut info = AxmlInfo {
        orig_app: if app_name.is_empty() {
            "android.app.Application".into()
        } else {
            resolve_cls(&pkg, &app_name)
        },
        launcher: resolve_cls(&pkg, &launcher),
        pkg,
        extract_native_libs: extract_val,
        action: "none".into(),
    };

    if !set_extract_native_libs {
        return Ok((info, Some(data.to_vec())));
    }
    let Some(app_idx) = app_chunk_idx else {
        return Ok((info, None));
    };

    // Case 1: in-place boolean patch
    if let Some(patch_off) = app_attr_patch_off {
        let mut out = data.to_vec();
        put_u16(&mut out, patch_off, 8);
        out[patch_off + 2] = 0;
        out[patch_off + 3] = TYPE_INT_BOOLEAN;
        put_u32(&mut out, patch_off + 4, 0xFFFF_FFFF);
        info.extract_native_libs = Some(true);
        info.action = if extract_val == Some(true) {
            "already_true".into()
        } else {
            "updated_inplace".into()
        };
        return Ok((info, Some(out)));
    }

    // Case 2: insert extractNativeLibs sorted by resource ID
    let (Some(rm_idx), Some(ans_idx), Some((attr_start, attr_size, attr_count, attr_rids))) =
        (res_map_idx, android_ns_idx, app_insert_info)
    else {
        return Ok((info, None));
    };
    if attr_start != 20 || attr_size != 20 {
        return Ok((info, None));
    }

    let mut new_strings = strings.clone();
    let mut new_res_ids = res_ids.clone();
    let existing = new_res_ids
        .iter()
        .enumerate()
        .find(|(idx, &rid)| {
            rid == RES_ID_EXTRACT_NATIVE_LIBS
                && new_strings.get(*idx).map(|s| s.as_str()) == Some("extractNativeLibs")
        })
        .map(|(idx, _)| idx as u32);

    let (ex_str_idx, shifted) = if let Some(idx) = existing {
        (idx, false)
    } else {
        let ins = new_res_ids.len();
        if ins > new_strings.len() {
            return Ok((info, None));
        }
        new_strings.insert(ins, "extractNativeLibs".into());
        new_res_ids.insert(ins, RES_ID_EXTRACT_NATIVE_LIBS);
        (ins as u32, true)
    };

    let remap = |idx: u32| -> u32 {
        if idx == NO_INDEX || !shifted {
            idx
        } else if idx >= ex_str_idx {
            idx + 1
        } else {
            idx
        }
    };

    let Some(new_sp) = rebuild_string_pool(&sp, &new_strings) else {
        return Ok((info, None));
    };

    let mut new_rm = Vec::with_capacity(8 + new_res_ids.len() * 4);
    new_rm.extend_from_slice(&RES_XML_RESOURCE_MAP_TYPE.to_le_bytes());
    new_rm.extend_from_slice(&8u16.to_le_bytes());
    new_rm.extend_from_slice(&((8 + new_res_ids.len() * 4) as u32).to_le_bytes());
    for rid in &new_res_ids {
        new_rm.extend_from_slice(&rid.to_le_bytes());
    }

    let insert_ai = attr_rids
        .iter()
        .find(|&&(_, rid)| rid == 0 || rid > RES_ID_EXTRACT_NATIVE_LIBS)
        .map(|&(ai, _)| ai)
        .unwrap_or(attr_count);

    let mut new_chunks = Vec::with_capacity(chunks.len());
    for (i, &(ct, _ch, off, sz)) in chunks.iter().enumerate() {
        if i == 0 {
            new_chunks.push(new_sp.clone());
            continue;
        }
        if i == rm_idx {
            new_chunks.push(new_rm.clone());
            continue;
        }
        let mut cb = data[off..off + sz].to_vec();
        if shifted {
            let c_idx = u32_at(&cb, 12);
            if c_idx != NO_INDEX {
                put_u32(&mut cb, 12, remap(c_idx));
            }
            match ct {
                RES_XML_START_NS_TYPE | RES_XML_END_NS_TYPE | RES_XML_END_ELEMENT_TYPE => {
                    let a = u32_at(&cb, 16);
                    let b = u32_at(&cb, 20);
                    put_u32(&mut cb, 16, remap(a));
                    put_u32(&mut cb, 20, remap(b));
                }
                RES_XML_CDATA_TYPE => {
                    let d = u32_at(&cb, 16);
                    put_u32(&mut cb, 16, remap(d));
                }
                RES_XML_START_ELEMENT_TYPE => {
                    let ns = u32_at(&cb, 16);
                    let nm = u32_at(&cb, 20);
                    put_u32(&mut cb, 16, remap(ns));
                    put_u32(&mut cb, 20, remap(nm));
                    let a_start = u16_at(&cb, 24) as usize;
                    let a_size = u16_at(&cb, 26) as usize;
                    let a_cnt = u16_at(&cb, 28) as usize;
                    for ai in 0..a_cnt {
                        let ao = 16 + a_start + ai * a_size;
                        let a_ns = u32_at(&cb, ao);
                        let a_nm = u32_at(&cb, ao + 4);
                        let a_raw = u32_at(&cb, ao + 8);
                        let a_vt = cb[ao + 15];
                        let a_vd = u32_at(&cb, ao + 16);
                        put_u32(&mut cb, ao, remap(a_ns));
                        put_u32(&mut cb, ao + 4, remap(a_nm));
                        put_u32(&mut cb, ao + 8, remap(a_raw));
                        if a_vt == TYPE_STRING {
                            put_u32(&mut cb, ao + 16, remap(a_vd));
                        }
                    }
                    if i == app_idx {
                        let bump = |v: u16| -> u16 {
                            if v > 0 && (v as usize - 1) >= insert_ai {
                                v + 1
                            } else {
                                v
                            }
                        };
                        let id_i = u16_at(&cb, 30);
                        let cls_i = u16_at(&cb, 32);
                        let sty_i = u16_at(&cb, 34);
                        put_u16(&mut cb, 30, bump(id_i));
                        put_u16(&mut cb, 32, bump(cls_i));
                        put_u16(&mut cb, 34, bump(sty_i));
                    }
                }
                _ => {}
            }
        }
        if i == app_idx {
            let a_start = u16_at(&cb, 24) as usize;
            let a_size = u16_at(&cb, 26) as usize;
            let a_cnt = u16_at(&cb, 28);
            let mut new_attr = [0u8; 20];
            put_u32(&mut new_attr, 0, remap(ans_idx));
            put_u32(&mut new_attr, 4, ex_str_idx);
            put_u32(&mut new_attr, 8, NO_INDEX);
            put_u16(&mut new_attr, 12, 8);
            new_attr[14] = 0;
            new_attr[15] = TYPE_INT_BOOLEAN;
            put_u32(&mut new_attr, 16, 0xFFFF_FFFF);
            let ins_pos = 16 + a_start + insert_ai * a_size;
            cb.splice(ins_pos..ins_pos, new_attr);
            put_u16(&mut cb, 28, a_cnt + 1);
            let new_len = cb.len() as u32;
            put_u32(&mut cb, 4, new_len);
        }
        new_chunks.push(cb);
    }

    let body_len: usize = new_chunks.iter().map(|c| c.len()).sum();
    let mut out = Vec::with_capacity(8 + body_len);
    out.extend_from_slice(&RES_XML_TYPE.to_le_bytes());
    out.extend_from_slice(&8u16.to_le_bytes());
    out.extend_from_slice(&((8 + body_len) as u32).to_le_bytes());
    for c in new_chunks {
        out.extend_from_slice(&c);
    }
    info.extract_native_libs = Some(true);
    info.action = "inserted".into();
    Ok((info, Some(out)))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_fixture(extract_attr: Option<bool>) -> Vec<u8> {
        let mut strings: Vec<&str> = Vec::new();
        let mut idx = |s: &'static str| -> u32 {
            if let Some(p) = strings.iter().position(|&x| x == s) {
                p as u32
            } else {
                strings.push(s);
                (strings.len() - 1) as u32
            }
        };
        let mut res_ids = Vec::new();
        let i_name = idx("name");
        res_ids.push(0x0101_0003u32);
        let i_ex = extract_attr.map(|_| {
            res_ids.push(RES_ID_EXTRACT_NATIVE_LIBS);
            idx("extractNativeLibs")
        });
        let i_android = idx("android");
        let i_ns = idx(ANDROID_NS);
        let i_manifest = idx("manifest");
        let i_package = idx("package");
        let i_pkg_val = idx("com.test.demo");
        let i_app = idx("application");
        let i_app_val = idx(".DemoApp");

        let sp = StringPool {
            strings: strings.iter().map(|s| s.to_string()).collect(),
            is_utf8: true,
            flags: 1 << 8,
            style_count: 0,
        };
        let sp_bytes = rebuild_string_pool(&sp, &sp.strings).unwrap();
        let mut rm = Vec::new();
        rm.extend_from_slice(&RES_XML_RESOURCE_MAP_TYPE.to_le_bytes());
        rm.extend_from_slice(&8u16.to_le_bytes());
        rm.extend_from_slice(&((8 + res_ids.len() * 4) as u32).to_le_bytes());
        for r in res_ids {
            rm.extend_from_slice(&r.to_le_bytes());
        }
        let mk_ns = |t: u16| -> Vec<u8> {
            let mut b = [0u8; 24];
            put_u16(&mut b, 0, t);
            put_u16(&mut b, 2, 16);
            put_u32(&mut b, 4, 24);
            put_u32(&mut b, 8, 1);
            put_u32(&mut b, 12, NO_INDEX);
            put_u32(&mut b, 16, i_android);
            put_u32(&mut b, 20, i_ns);
            b.to_vec()
        };
        let mk_attr = |ns: u32, nm: u32, raw: u32, vt: u8, vd: u32| -> [u8; 20] {
            let mut a = [0u8; 20];
            put_u32(&mut a, 0, ns);
            put_u32(&mut a, 4, nm);
            put_u32(&mut a, 8, raw);
            put_u16(&mut a, 12, 8);
            a[15] = vt;
            put_u32(&mut a, 16, vd);
            a
        };
        let mk_start = |nm: u32, attrs: Vec<[u8; 20]>| -> Vec<u8> {
            let mut b = Vec::new();
            let sz = (36 + attrs.len() * 20) as u32;
            let mut h = [0u8; 36];
            put_u16(&mut h, 0, RES_XML_START_ELEMENT_TYPE);
            put_u16(&mut h, 2, 16);
            put_u32(&mut h, 4, sz);
            put_u32(&mut h, 8, 1);
            put_u32(&mut h, 12, NO_INDEX);
            put_u32(&mut h, 16, NO_INDEX);
            put_u32(&mut h, 20, nm);
            put_u16(&mut h, 24, 20);
            put_u16(&mut h, 26, 20);
            put_u16(&mut h, 28, attrs.len() as u16);
            b.extend_from_slice(&h);
            for a in attrs {
                b.extend_from_slice(&a);
            }
            b
        };
        let mk_end = |nm: u32| -> Vec<u8> {
            let mut b = [0u8; 24];
            put_u16(&mut b, 0, RES_XML_END_ELEMENT_TYPE);
            put_u16(&mut b, 2, 16);
            put_u32(&mut b, 4, 24);
            put_u32(&mut b, 8, 1);
            put_u32(&mut b, 12, NO_INDEX);
            put_u32(&mut b, 16, NO_INDEX);
            put_u32(&mut b, 20, nm);
            b.to_vec()
        };
        let mut app_attrs = vec![mk_attr(i_ns, i_name, i_app_val, TYPE_STRING, i_app_val)];
        if let (Some(ex_i), Some(val)) = (i_ex, extract_attr) {
            app_attrs.push(mk_attr(
                i_ns,
                ex_i,
                NO_INDEX,
                TYPE_INT_BOOLEAN,
                if val { 0xFFFF_FFFF } else { 0 },
            ));
        }
        let body = [
            sp_bytes,
            rm,
            mk_ns(RES_XML_START_NS_TYPE),
            mk_start(i_manifest, vec![mk_attr(NO_INDEX, i_package, i_pkg_val, TYPE_STRING, i_pkg_val)]),
            mk_start(i_app, app_attrs),
            mk_end(i_app),
            mk_end(i_manifest),
            mk_ns(RES_XML_END_NS_TYPE),
        ]
        .concat();
        let mut out = Vec::new();
        out.extend_from_slice(&RES_XML_TYPE.to_le_bytes());
        out.extend_from_slice(&8u16.to_le_bytes());
        out.extend_from_slice(&((8 + body.len()) as u32).to_le_bytes());
        out.extend_from_slice(&body);
        out
    }

    #[test]
    fn patches_inplace_and_inserts() {
        let m1 = build_fixture(Some(false));
        let (info1, patched1) = inspect_and_patch(&m1, true).unwrap();
        assert_eq!(info1.action, "updated_inplace");
        assert_eq!(info1.pkg, "com.test.demo");
        let (recheck1, _) = inspect_and_patch(&patched1.unwrap(), false).unwrap();
        assert_eq!(recheck1.extract_native_libs, Some(true));

        let m2 = build_fixture(None);
        let (info2, patched2) = inspect_and_patch(&m2, true).unwrap();
        assert_eq!(info2.action, "inserted");
        let (recheck2, _) = inspect_and_patch(&patched2.unwrap(), false).unwrap();
        assert_eq!(recheck2.extract_native_libs, Some(true));
        assert_eq!(recheck2.orig_app, "com.test.demo.DemoApp");
    }
}
