use anyhow::{bail, Context, Result};
use regex::Regex;
use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone)]
pub struct PatchReport {
    pub pkg: String,
    pub launcher: String,
    #[allow(dead_code)]
    pub orig_app: String,
    pub active_targets: Vec<String>,
    pub actions: Vec<String>,
}

pub struct PatchOpts<'a> {
    pub lib_load_name: &'a str,
    pub targets: &'a [String],
    pub debuggable: bool,
    pub cleartext: bool,
    pub user_ca: bool,
    pub wrapper_class: &'a str,
    pub provider_class: &'a str,
    pub authority_spec: &'a str,
    pub nsc_name: &'a str,
    pub same_dex: bool,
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

fn cls_rel(full: &str) -> String {
    format!("{}.smali", full.replace('.', "/"))
}

fn smali_roots(dec: &Path) -> Vec<PathBuf> {
    let mut roots = Vec::new();
    if let Ok(rd) = fs::read_dir(dec) {
        for e in rd.filter_map(|e| e.ok()) {
            let name = e.file_name().to_string_lossy().into_owned();
            if name.starts_with("smali") && e.path().is_dir() {
                roots.push(e.path());
            }
        }
    }
    roots.sort();
    roots
}

fn remove_smali_class(dec: &Path, full: &str) -> bool {
    let rel = cls_rel(full);
    let mut removed = false;
    for r in smali_roots(dec) {
        let p = r.join(&rel);
        if p.is_file() {
            let _ = fs::remove_file(p);
            removed = true;
        }
    }
    removed
}

fn find_smali_root(dec: &Path, rel: Option<&str>) -> (PathBuf, bool) {
    let roots = smali_roots(dec);
    if let Some(r) = rel {
        for d in &roots {
            if d.join(r).is_file() {
                return (d.clone(), true);
            }
        }
    }
    if let Some(first) = roots.first() {
        return (first.clone(), false);
    }
    let d = dec.join("smali");
    let _ = fs::create_dir_all(&d);
    (d, false)
}

fn target_gen_smali_root(dec: &Path, same_dex: bool) -> PathBuf {
    if same_dex {
        return find_smali_root(dec, None).0;
    }
    let re = Regex::new(r"^smali_classes(\d+)$").unwrap();
    let mut max_idx = 0usize;
    for d in smali_roots(dec) {
        let base = d.file_name().unwrap().to_string_lossy();
        if base == "smali" {
            max_idx = max_idx.max(1);
        } else if let Some(cap) = re.captures(&base) {
            if let Ok(n) = cap[1].parse::<usize>() {
                max_idx = max_idx.max(n);
            }
        }
    }
    let next_idx = if max_idx == 0 { 1 } else { max_idx + 1 };
    let name = if next_idx == 1 {
        "smali".into()
    } else {
        format!("smali_classes{next_idx}")
    };
    let out = dec.join(name);
    let _ = fs::create_dir_all(&out);
    out
}

fn strip_final_from_class(dec: &Path, full: &str, actions: &mut Vec<String>) {
    let rel = cls_rel(full);
    let (root, found) = find_smali_root(dec, Some(&rel));
    if !found {
        return;
    }
    let p = root.join(rel);
    let Ok(text) = fs::read_to_string(&p) else {
        return;
    };
    let re = Regex::new(r"\s+\bfinal\b").unwrap();
    let mut lines: Vec<String> = text.split_inclusive('\n').map(|s| s.to_string()).collect();
    for line in &mut lines {
        if line.trim_start().starts_with(".class ") && re.is_match(line) {
            *line = re.replace(line, "").into_owned();
            let _ = fs::write(&p, lines.concat());
            actions.push(format!("stripped final modifier from {full}"));
            return;
        }
    }
}

/// Set or replace an XML attribute inside a single opening tag slice `<tag ...>` or `<tag .../>`.
fn set_tag_attr(tag_slice: &str, attr: &str, value: &str) -> String {
    let pat = format!(r#"(\b{}\s*=\s*")[^"]*(")"#, regex::escape(attr));
    let re = Regex::new(&pat).unwrap();
    if re.is_match(tag_slice) {
        return re
            .replace(tag_slice, |caps: &regex::Captures| {
                format!("{}{}{}", &caps[1], value, &caps[2])
            })
            .into_owned();
    }
    if let Some(pos) = tag_slice.rfind("/>") {
        format!("{} {attr}=\"{value}\" />", &tag_slice[..pos])
    } else if let Some(pos) = tag_slice.rfind('>') {
        format!("{} {attr}=\"{value}\">", &tag_slice[..pos])
    } else {
        tag_slice.to_string()
    }
}

fn get_tag_attr(tag_slice: &str, attr: &str) -> Option<String> {
    let pat = format!(r#"\b{}\s*=\s*"([^"]*)""#, regex::escape(attr));
    let re = Regex::new(&pat).unwrap();
    re.captures(tag_slice).map(|c| c[1].to_string())
}

fn find_android_prefix(xml: &str) -> String {
    let re = Regex::new(r#"xmlns:([A-Za-z_][A-Za-z0-9_.-]*)\s*=\s*"http://schemas\.android\.com/apk/res/android""#).unwrap();
    re.captures(xml)
        .map(|c| c[1].to_string())
        .unwrap_or_else(|| "android".into())
}

/// Locate the launcher activity name using quick-xml event streaming (handles multiline tags & namespaces).
pub fn find_launcher_quick_xml(xml: &str, pkg: &str) -> Option<String> {
    use quick_xml::events::Event;
    use quick_xml::Reader;

    let mut reader = Reader::from_str(xml);
    reader.config_mut().trim_text(true);
    let mut cur_act: Option<String> = None;
    let mut in_filter = false;
    let mut has_main = false;
    let mut has_launcher = false;

    loop {
        match reader.read_event() {
            Ok(Event::Start(ref e)) | Ok(Event::Empty(ref e)) => {
                let tag = String::from_utf8_lossy(e.local_name().as_ref()).into_owned();
                let attr_val = |want: &str| -> Option<String> {
                    for a in e.attributes().filter_map(|a| a.ok()) {
                        let k = String::from_utf8_lossy(a.key.local_name().as_ref()).into_owned();
                        if k == want {
                            if let Ok(v) = a.normalized_value(quick_xml::XmlVersion::Implicit1_0) {
                                return Some(v.into_owned());
                            }
                        }
                    }
                    None
                };
                if tag == "activity" || tag == "activity-alias" {
                    cur_act = attr_val("targetActivity").or_else(|| attr_val("name"));
                    has_main = false;
                    has_launcher = false;
                } else if tag == "intent-filter" && cur_act.is_some() {
                    in_filter = true;
                    has_main = false;
                    has_launcher = false;
                } else if in_filter && tag == "action" {
                    if attr_val("name").as_deref() == Some("android.intent.action.MAIN") {
                        has_main = true;
                    }
                } else if in_filter && tag == "category" {
                    if attr_val("name").as_deref() == Some("android.intent.category.LAUNCHER") {
                        has_launcher = true;
                    }
                }
            }
            Ok(Event::End(ref e)) => {
                let tag = String::from_utf8_lossy(e.local_name().as_ref()).into_owned();
                if tag == "intent-filter" {
                    if has_main && has_launcher {
                        if let Some(act) = cur_act.take() {
                            return Some(resolve_cls(pkg, &act));
                        }
                    }
                    in_filter = false;
                } else if tag == "activity" || tag == "activity-alias" {
                    cur_act = None;
                }
            }
            Ok(Event::Eof) | Err(_) => break,
            _ => {}
        }
    }
    None
}

fn merge_or_write_nsc(
    dec: &Path,
    xml: &mut String,
    apfx: &str,
    nsc_name: &str,
    actions: &mut Vec<String>,
) {
    let res_xml = dec.join("res").join("xml");
    let _ = fs::create_dir_all(&res_xml);
    let app_re = Regex::new(r"(?s)<application\b[^>]*>").unwrap();
    let Some(m) = app_re.find(xml) else {
        return;
    };
    let app_tag = m.as_str().to_string();
    let nsc_attr = format!("{apfx}:networkSecurityConfig");
    let existing_ref = get_tag_attr(&app_tag, &nsc_attr);

    if let Some(ref r) = existing_ref {
        if let Some(res_name) = r.strip_prefix("@xml/") {
            let cand = res_xml.join(format!("{res_name}.xml"));
            if cand.is_file() {
                if let Ok(mut content) = fs::read_to_string(&cand) {
                    if content.contains("<base-config") {
                        let bc_re = Regex::new(r"<base-config\b[^>]*>").unwrap();
                        if let Some(bm) = bc_re.find(&content) {
                            let new_bc = set_tag_attr(bm.as_str(), "cleartextTrafficPermitted", "true");
                            content.replace_range(bm.start()..bm.end(), &new_bc);
                        }
                        if content.contains("<trust-anchors") {
                            let mut ins = String::new();
                            if !content.contains(r#"src="system""#) {
                                ins.push_str("\n            <certificates src=\"system\" />");
                            }
                            if !content.contains(r#"src="user""#) {
                                ins.push_str("\n            <certificates src=\"user\" />");
                            }
                            if !ins.is_empty() {
                                if let Some(pos) = content.find("</trust-anchors>") {
                                    content.insert_str(pos, &format!("{ins}\n        "));
                                }
                            }
                        } else if let Some(pos) = content.find("</base-config>") {
                            content.insert_str(
                                pos,
                                "        <trust-anchors>\n            <certificates src=\"system\" />\n            <certificates src=\"user\" />\n        </trust-anchors>\n    ",
                            );
                        }
                    } else if let Some(bm) = Regex::new(r"<network-security-config\b[^>]*>")
                        .unwrap()
                        .find(&content)
                    {
                        let end = bm.end();
                        content.insert_str(
                            end,
                            "\n    <base-config cleartextTrafficPermitted=\"true\">\n        <trust-anchors>\n            <certificates src=\"system\" />\n            <certificates src=\"user\" />\n        </trust-anchors>\n    </base-config>",
                        );
                    }
                    let _ = fs::write(&cand, content);
                    actions.push(format!("merged user CAs into existing {r} (preserved domain configs)"));
                    return;
                }
            }
        }
    }

    let new_tag = set_tag_attr(&app_tag, &nsc_attr, &format!("@xml/{nsc_name}"));
    xml.replace_range(m.start()..m.end(), &new_tag);
    let out_file = res_xml.join(format!("{nsc_name}.xml"));
    let body = "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n\
<network-security-config>\n\
    <base-config cleartextTrafficPermitted=\"true\">\n\
        <trust-anchors>\n\
            <certificates src=\"system\" />\n\
            <certificates src=\"user\" />\n\
        </trust-anchors>\n\
    </base-config>\n\
</network-security-config>\n";
    let _ = fs::write(&out_file, body);
    actions.push(format!("wrote res/xml/{nsc_name}.xml (user CAs trusted)"));
}

pub fn patch_launcher_smali(path: &Path, lib_load_name: &str) -> Result<String> {
    let mut text = fs::read_to_string(path)?;
    let already_re = Regex::new(&format!(
        r#"const-string[^\n]*"{}"[\s\S]{{0,240}}?loadLibrary"#,
        regex::escape(lib_load_name)
    ))?;
    if already_re.is_match(&text) {
        return Ok("already loads".into());
    }
    let clinit_re = Regex::new(r"(?m)^\.method\s+static\s+constructor\s+<clinit>\(\)V\s*$")?;
    let action = if let Some(m) = clinit_re.find(&text) {
        let end_re = Regex::new(r"(?m)^\.end method\s*$")?;
        let end_m = end_re
            .find(&text[m.end()..])
            .ok_or_else(|| anyhow::anyhow!("malformed smali: <clinit> has no .end method"))?;
        let start = m.start();
        let end = m.end() + end_m.end();
        let mut block = text[start..end].to_string();

        let mut suffix = "fg".to_string();
        let mut n = 0usize;
        while block.contains(&format!(":try_start_{suffix}")) {
            n += 1;
            suffix = format!("fg{n}");
        }
        let snippet = format!(
            "    :try_start_{suffix}\n\
    const-string v0, \"{lib_load_name}\"\n\n\
    invoke-static {{v0}}, Ljava/lang/System;->loadLibrary(Ljava/lang/String;)V\n\
    :try_end_{suffix}\n\
    .catch Ljava/lang/Throwable; {{:try_start_{suffix} .. :try_end_{suffix}}} :catch_{suffix}\n\n\
    goto :goto_{suffix}\n\n\
    :catch_{suffix}\n\
    move-exception v1\n\n\
    :goto_{suffix}\n"
        );
        let reg_re = Regex::new(r"(?m)^(\s*\.(?:locals|registers))\s+(\d+)\s*$")?;
        if let Some(rm) = reg_re.captures(&block) {
            if rm[2].parse::<usize>().unwrap_or(0) < 2 {
                let rep = format!("{} 2", &rm[1]);
                block = reg_re.replace(&block, rep.as_str()).into_owned();
            }
        }
        let lines: Vec<&str> = block.split('\n').collect();
        let ins_idx = lines.iter().enumerate().skip(1).find_map(|(i, l)| {
            let st = l.trim();
            if st.is_empty() || st.starts_with('.') || st.starts_with('#') || st.starts_with(':') {
                None
            } else {
                Some(i)
            }
        });
        let new_block = if let Some(idx) = ins_idx {
            format!("{}\n{}{}", lines[..idx].join("\n"), snippet, lines[idx..].join("\n"))
        } else {
            let ret = block
                .rfind("return-void")
                .ok_or_else(|| anyhow::anyhow!("existing <clinit> has no insertion point"))?;
            let ls = block[..ret].rfind('\n').map(|p| p + 1).unwrap_or(0);
            format!("{}{}{}", &block[..ls], snippet, &block[ls..])
        };
        text.replace_range(start..end, &new_block);
        "patched existing <clinit>".into()
    } else {
        if !text.ends_with('\n') {
            text.push('\n');
        }
        text.push_str(&format!(
            "\n.method static constructor <clinit>()V\n\
    .locals 2\n\n\
    :try_start_fg\n\
    const-string v0, \"{lib_load_name}\"\n\n\
    invoke-static {{v0}}, Ljava/lang/System;->loadLibrary(Ljava/lang/String;)V\n\
    :try_end_fg\n\
    .catch Ljava/lang/Throwable; {{:try_start_fg .. :try_end_fg}} :catch_fg\n\n\
    goto :goto_fg\n\n\
    :catch_fg\n\
    move-exception v1\n\n\
    :goto_fg\n\
    return-void\n\
.end method\n"
        ));
        "added new <clinit>".into()
    };
    fs::write(path, text)?;
    Ok(action)
}

pub fn patch_decoded_dir(dec: &Path, opts: &PatchOpts<'_>) -> Result<PatchReport> {
    let xml_path = dec.join("AndroidManifest.xml");
    let mut xml = fs::read_to_string(&xml_path)
        .with_context(|| format!("Failed to read {}", xml_path.display()))?;
    let apfx = find_android_prefix(&xml);
    let pkg_re = Regex::new(r#"(?s)<manifest\b[^>]*\bpackage\s*=\s*"([^"]+)""#)?;
    let pkg = pkg_re
        .captures(&xml)
        .map(|c| c[1].to_string())
        .ok_or_else(|| anyhow::anyhow!("package attribute not found in AndroidManifest.xml"))?;

    let mut actions = Vec::new();
    let wrapper_names: HashSet<String> = ["FridaApplication", opts.wrapper_class]
        .into_iter()
        .map(|s| s.to_string())
        .collect();
    let provider_names: HashSet<String> = ["FridaProvider", opts.provider_class]
        .into_iter()
        .map(|s| s.to_string())
        .collect();

    let app_re = Regex::new(r"(?s)<application\b[^>]*>")?;
    let app_match = app_re
        .find(&xml)
        .ok_or_else(|| anyhow::anyhow!("no <application> element in AndroidManifest.xml"))?;
    let app_tag = app_match.as_str().to_string();
    let name_attr = format!("{apfx}:name");
    let mut app_name = get_tag_attr(&app_tag, &name_attr);

    // 1. Idempotent cleanup
    if let Some(ref an) = app_name.clone() {
        let full = resolve_cls(&pkg, an);
        let simple = full.rsplit('.').next().unwrap_or("");
        if wrapper_names.contains(simple) {
            let mut super_cls = "android.app.Application".to_string();
            let rel = cls_rel(&full);
            let super_re = Regex::new(r"(?m)^\.super\s+L([^;]+);\s*$")?;
            for r in smali_roots(dec) {
                let p = r.join(&rel);
                if p.is_file() {
                    if let Ok(t) = fs::read_to_string(&p) {
                        if let Some(c) = super_re.captures(&t) {
                            super_cls = c[1].replace('/', ".");
                        }
                    }
                    let _ = fs::remove_file(&p);
                    break;
                }
            }
            let new_tag = set_tag_attr(&app_tag, &name_attr, &super_cls);
            xml.replace_range(app_match.start()..app_match.end(), &new_tag);
            actions.push(format!("removed previous {simple} wrapper (original app: {super_cls})"));
            app_name = Some(super_cls);
        }
    }

    let prov_re = Regex::new(r"(?s)[ \t]*<provider\b(?:[^>]*/>|[^>]*>.*?</provider>)[ \t]*\n?")?;
    for pname in &provider_names {
        let full = format!("{pkg}.{pname}");
        let dot = format!(".{pname}");
        let mut removed = false;
        let updated = prov_re
            .replace_all(&xml, |caps: &regex::Captures| {
                let block = &caps[0];
                let attr_val = get_tag_attr(block, &name_attr);
                if matches!(attr_val.as_deref(), Some(v) if v == full || v == dot) {
                    removed = true;
                    String::new()
                } else {
                    block.to_string()
                }
            })
            .into_owned();
        if removed {
            xml = updated;
            actions.push(format!("removed previous {pname} provider"));
        }
        if remove_smali_class(dec, &full) {
            actions.push(format!("removed previous {pname} smali"));
        }
    }

    // 2. Launcher activity via quick-xml
    let launcher = find_launcher_quick_xml(&xml, &pkg).unwrap_or_default();

    // 3. Manifest flags
    {
        let m = app_re.find(&xml).unwrap();
        let mut tag = m.as_str().to_string();
        tag = set_tag_attr(&tag, &format!("{apfx}:extractNativeLibs"), "true");
        if opts.debuggable {
            tag = set_tag_attr(&tag, &format!("{apfx}:debuggable"), "true");
        }
        if opts.cleartext {
            tag = set_tag_attr(&tag, &format!("{apfx}:usesCleartextTraffic"), "true");
        }
        xml.replace_range(m.start()..m.end(), &tag);
    }
    if opts.user_ca {
        merge_or_write_nsc(dec, &mut xml, &apfx, opts.nsc_name, &mut actions);
    }

    // 4. Resolve targets
    let mut active = Vec::new();
    let raw_targets = if opts.targets.is_empty() {
        vec!["launcher".to_string()]
    } else {
        opts.targets.to_vec()
    };
    if raw_targets.iter().any(|t| t == "none") {
        // leave empty
    } else if raw_targets.iter().any(|t| t == "auto") {
        active.push(if !launcher.is_empty() { "launcher" } else { "application" }.to_string());
    } else {
        for t in raw_targets {
            if matches!(t.as_str(), "launcher" | "application" | "provider")
                && !active.contains(&t)
            {
                active.push(t);
            }
        }
    }

    let orig_app = app_name
        .as_deref()
        .map(|s| resolve_cls(&pkg, s))
        .unwrap_or_else(|| "android.app.Application".into());

    let gen_root = if active.iter().any(|t| t == "application" || t == "provider") {
        Some(target_gen_smali_root(dec, opts.same_dex))
    } else {
        None
    };

    // 5. Wrapper Application
    if active.iter().any(|t| t == "application") {
        if orig_app != "android.app.Application" {
            strip_final_from_class(dec, &orig_app, &mut actions);
        }
        let wrapper_full = format!("{pkg}.{}", opts.wrapper_class);
        let super_desc = orig_app.replace('.', "/");
        let cls_desc = wrapper_full.replace('.', "/");
        let smali = format!(
            ".class public L{cls_desc};\n\
.super L{super_desc};\n\n\
.method public constructor <init>()V\n\
    .locals 0\n\n\
    invoke-direct {{p0}}, L{super_desc};-><init>()V\n\n\
    return-void\n\
.end method\n\n\
.method protected attachBaseContext(Landroid/content/Context;)V\n\
    .locals 1\n\n\
    :try_start_fg\n\
    const-string v0, \"{}\"\n\n\
    invoke-static {{v0}}, Ljava/lang/System;->loadLibrary(Ljava/lang/String;)V\n\
    :try_end_fg\n\
    .catch Ljava/lang/Throwable; {{:try_start_fg .. :try_end_fg}} :catch_fg\n\n\
    goto :goto_fg\n\n\
    :catch_fg\n\
    move-exception v0\n\n\
    :goto_fg\n\
    invoke-super {{p0, p1}}, L{super_desc};->attachBaseContext(Landroid/content/Context;)V\n\n\
    return-void\n\
.end method\n",
            opts.lib_load_name
        );
        let gr = gen_root.as_ref().unwrap();
        let out = gr.join(cls_rel(&wrapper_full));
        fs::create_dir_all(out.parent().unwrap())?;
        fs::write(&out, smali)?;
        let m = app_re.find(&xml).unwrap();
        let new_tag = set_tag_attr(m.as_str(), &name_attr, &wrapper_full);
        xml.replace_range(m.start()..m.end(), &new_tag);
        actions.push(format!(
            "generated {wrapper_full} in {} (extends {orig_app})",
            gr.file_name().unwrap().to_string_lossy()
        ));
    }

    // 6. ContentProvider
    if active.iter().any(|t| t == "provider") {
        let prov_full = format!("{pkg}.{}", opts.provider_class);
        let cls_desc = prov_full.replace('.', "/");
        let smali = format!(
            ".class public L{cls_desc};\n\
.super Landroid/content/ContentProvider;\n\n\
.method public constructor <init>()V\n\
    .locals 1\n\n\
    invoke-direct {{p0}}, Landroid/content/ContentProvider;-><init>()V\n\n\
    :try_start_fg\n\
    const-string v0, \"{}\"\n\n\
    invoke-static {{v0}}, Ljava/lang/System;->loadLibrary(Ljava/lang/String;)V\n\
    :try_end_fg\n\
    .catch Ljava/lang/Throwable; {{:try_start_fg .. :try_end_fg}} :catch_fg\n\n\
    goto :goto_fg\n\n\
    :catch_fg\n\
    move-exception v0\n\n\
    :goto_fg\n\
    return-void\n\
.end method\n\n\
.method public onCreate()Z\n    .locals 1\n    const/4 v0, 0x1\n    return v0\n.end method\n\n\
.method public query(Landroid/net/Uri;[Ljava/lang/String;Ljava/lang/String;[Ljava/lang/String;Ljava/lang/String;)Landroid/database/Cursor;\n    .locals 1\n    const/4 v0, 0x0\n    return-object v0\n.end method\n\n\
.method public getType(Landroid/net/Uri;)Ljava/lang/String;\n    .locals 1\n    const/4 v0, 0x0\n    return-object v0\n.end method\n\n\
.method public insert(Landroid/net/Uri;Landroid/content/ContentValues;)Landroid/net/Uri;\n    .locals 1\n    const/4 v0, 0x0\n    return-object v0\n.end method\n\n\
.method public delete(Landroid/net/Uri;Ljava/lang/String;[Ljava/lang/String;)I\n    .locals 1\n    const/4 v0, 0x0\n    return v0\n.end method\n\n\
.method public update(Landroid/net/Uri;Landroid/content/ContentValues;Ljava/lang/String;[Ljava/lang/String;)I\n    .locals 1\n    const/4 v0, 0x0\n    return v0\n.end method\n",
            opts.lib_load_name
        );
        let gr = gen_root.as_ref().unwrap();
        let out = gr.join(cls_rel(&prov_full));
        fs::create_dir_all(out.parent().unwrap())?;
        fs::write(&out, smali)?;
        let authority = if let Some(suf) = opts.authority_spec.strip_prefix("__SUFFIX__:") {
            format!("{pkg}.{suf}")
        } else if !opts.authority_spec.is_empty() {
            opts.authority_spec.to_string()
        } else {
            format!("{pkg}.fridainject")
        };
        let prov_el = format!(
            "\n        <provider {apfx}:name=\"{prov_full}\" {apfx}:authorities=\"{authority}\" {apfx}:exported=\"false\" />"
        );
        let m = app_re.find(&xml).unwrap();
        xml.insert_str(m.end(), &prov_el);
        actions.push(format!(
            "generated {prov_full} in {} (authorities={authority})",
            gr.file_name().unwrap().to_string_lossy()
        ));
    }

    // 7. Launcher <clinit>
    if active.iter().any(|t| t == "launcher") {
        if launcher.is_empty() {
            bail!("no MAIN/LAUNCHER activity found in AndroidManifest.xml (use --target application/provider/auto)");
        }
        let rel = cls_rel(&launcher);
        let (root, found) = find_smali_root(dec, Some(&rel));
        if !found {
            bail!("smali for launcher activity {launcher} not found ({rel})");
        }
        let act = patch_launcher_smali(&root.join(&rel), opts.lib_load_name)?;
        actions.push(format!("{act} {launcher} <clinit>"));
    }

    fs::write(&xml_path, xml)?;
    Ok(PatchReport {
        pkg,
        launcher,
        orig_app,
        active_targets: active,
        actions,
    })
}

pub fn update_do_not_compress(dec: &Path, mode: &str, lib_base: &str) -> Result<String> {
    if mode == "none" {
        return Ok("compression: none (doNotCompress untouched)".into());
    }
    let yml_path = dec.join("apktool.yml");
    let raw = fs::read_to_string(&yml_path)?;
    let mut lines: Vec<String> = raw.lines().map(|s| s.to_string()).collect();

    let start = match lines.iter().position(|l| l.trim_end() == "doNotCompress:") {
        Some(i) => i,
        None => {
            lines.push("doNotCompress:".into());
            lines.len() - 1
        }
    };
    let mut end = start + 1;
    while end < lines.len() && lines[end].trim_start().starts_with("- ") {
        end += 1;
    }

    let mut entries: Vec<String> = lines[start + 1..end]
        .iter()
        .filter_map(|l| {
            let e = l.trim().strip_prefix("- ")?.trim();
            let e = e
                .strip_prefix('"')
                .and_then(|s| s.strip_suffix('"'))
                .or_else(|| e.strip_prefix('\'').and_then(|s| s.strip_suffix('\'')))
                .unwrap_or(e);
            Some(e.to_string())
        })
        .collect();

    let mut so_files = Vec::new();
    let lib_dir = dec.join("lib");
    if lib_dir.is_dir() {
        for abi_ent in fs::read_dir(&lib_dir)?.filter_map(|e| e.ok()) {
            if abi_ent.path().is_dir() {
                let abi = abi_ent.file_name().to_string_lossy().into_owned();
                for f in fs::read_dir(abi_ent.path())?.filter_map(|e| e.ok()) {
                    let fn_name = f.file_name().to_string_lossy().into_owned();
                    if fn_name.ends_with(".so") {
                        so_files.push(format!("lib/{abi}/{fn_name}"));
                    }
                }
            }
        }
        so_files.sort();
    }

    let gadget_so = format!("{lib_base}.so");
    match mode {
        "gadget" => {
            entries.retain(|e| {
                e != "so" && !(e.starts_with("lib/") && e.ends_with(&format!("/{gadget_so}")))
            });
            for p in so_files {
                if p.rsplit('/').next() != Some(gadget_so.as_str()) && !entries.contains(&p) {
                    entries.push(p);
                }
            }
        }
        "all" => {
            entries.retain(|e| e != "so" && !(e.starts_with("lib/") && e.ends_with(".so")));
        }
        other => bail!("unknown compression mode: {other}"),
    }

    let mut seen = HashSet::new();
    entries.retain(|e| seen.insert(e.clone()));

    let mut out = Vec::with_capacity(lines.len() + entries.len());
    out.extend_from_slice(&lines[..start + 1]);
    for e in &entries {
        out.push(format!("- {e}"));
    }
    out.extend_from_slice(&lines[end..]);
    fs::write(&yml_path, format!("{}\n", out.join("\n")))?;
    Ok(format!("compression: {mode} -> {} doNotCompress entries", entries.len()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn patch_decoded_handles_stealth_final_multidex_nsc_and_idempotency() {
        let td = tempdir().unwrap();
        let dec = td.path();
        fs::create_dir_all(dec.join("smali/com/example/app")).unwrap();
        fs::create_dir_all(dec.join("smali_classes2")).unwrap();
        fs::create_dir_all(dec.join("res/xml")).unwrap();
        fs::write(
            dec.join("AndroidManifest.xml"),
            r#"<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android"
    package="com.example.app">
    <application
        android:name=".MyApp"
        android:networkSecurityConfig="@xml/app_nsc">
        <activity android:name=".MainActivity">
            <intent-filter>
                <action android:name="android.intent.action.MAIN" />
                <category android:name="android.intent.category.LAUNCHER" />
            </intent-filter>
        </activity>
    </application>
</manifest>
"#,
        )
        .unwrap();
        fs::write(
            dec.join("smali/com/example/app/MyApp.smali"),
            ".class public final Lcom/example/app/MyApp;\n.super Landroid/app/Application;\n",
        )
        .unwrap();
        fs::write(
            dec.join("smali/com/example/app/MainActivity.smali"),
            ".class public Lcom/example/app/MainActivity;\n.super Landroid/app/Activity;\n.method static constructor <clinit>()V\n    .locals 1\n    return-void\n.end method\n",
        )
        .unwrap();
        fs::write(
            dec.join("res/xml/app_nsc.xml"),
            "<network-security-config><domain-config><domain>api.example.com</domain></domain-config></network-security-config>\n",
        )
        .unwrap();

        let opts = PatchOpts {
            lib_load_name: "core-runtime",
            targets: &["application".into(), "provider".into(), "launcher".into()],
            debuggable: true,
            cleartext: true,
            user_ca: true,
            wrapper_class: "CoreAppDelegate",
            provider_class: "CoreInitProvider",
            authority_spec: "__SUFFIX__:coreinit",
            nsc_name: "network_sec_cfg",
            same_dex: false,
        };
        let r1 = patch_decoded_dir(dec, &opts).unwrap();
        assert_eq!(r1.pkg, "com.example.app");
        assert!(dec.join("smali_classes3/com/example/app/CoreAppDelegate.smali").is_file());
        assert!(dec.join("smali_classes3/com/example/app/CoreInitProvider.smali").is_file());
        assert!(!fs::read_to_string(dec.join("smali/com/example/app/MyApp.smali")).unwrap().contains(" final "));
        let nsc = fs::read_to_string(dec.join("res/xml/app_nsc.xml")).unwrap();
        assert!(nsc.contains("api.example.com") && nsc.contains("src=\"user\""));
        let r2 = patch_decoded_dir(dec, &opts).unwrap();
        assert!(r2.actions.iter().any(|a| a.contains("removed previous CoreAppDelegate")));
        assert!(r2.actions.iter().any(|a| a.contains("already loads")));
    }
}
