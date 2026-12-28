use crate::cli::Cli;
use anyhow::{bail, Context, Result};
use rand::Rng;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};

pub const SUPPORTED_ABIS: &[&str] = &["arm64-v8a", "armeabi-v7a", "x86_64", "x86"];

pub fn abi_to_frida_tag(abi: &str) -> Option<&'static str> {
    match abi {
        "arm64-v8a" => Some("arm64"),
        "armeabi-v7a" => Some("arm"),
        "x86_64" => Some("x86_64"),
        "x86" => Some("x86"),
        _ => None,
    }
}

pub fn normalize_lib_name(raw: &str) -> Result<(String, String, String)> {
    let base_name = raw.rsplit(['/', '\\']).next().unwrap_or(raw);
    let normalized = if base_name.starts_with("lib") && base_name.ends_with(".so") {
        base_name.to_string()
    } else if base_name.ends_with(".so") {
        format!("lib{base_name}")
    } else if base_name.starts_with("lib") {
        format!("{base_name}.so")
    } else {
        format!("lib{base_name}.so")
    };
    let stem = normalized
        .strip_prefix("lib")
        .and_then(|s| s.strip_suffix(".so"))
        .unwrap_or("");
    if stem.is_empty()
        || !stem
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
    {
        bail!("Invalid library name: {raw} (expected lib*.so with letters/digits/_/-)");
    }
    let lib_base = normalized.strip_suffix(".so").unwrap().to_string();
    let load_name = stem.to_string();
    Ok((normalized, lib_base, load_name))
}

pub fn split_csv(val: &str) -> Vec<String> {
    val.split([',', ' ', '\t'])
        .map(|s| s.trim().trim_matches('"').to_string())
        .filter(|s| !s.is_empty())
        .collect()
}

pub fn parse_targets(val: &str) -> Result<Vec<String>> {
    let mut out = Vec::new();
    for tok in split_csv(val) {
        match tok.to_ascii_lowercase().as_str() {
            "1" | "launcher" | "clinit" => out.push("launcher".into()),
            "2" | "application" | "app" => out.push("application".into()),
            "3" | "provider" | "contentprovider" | "cp" => out.push("provider".into()),
            "4" | "both" | "app+provider" => {
                out.push("application".into());
                out.push("provider".into());
            }
            "5" | "elf" | "patchelf" | "dt_needed" => out.push("elf".into()),
            "6" | "auto" => out.push("auto".into()),
            other => bail!("Invalid target: {other} (launcher|application|provider|both|auto|elf)"),
        }
    }
    let has_elf = out.iter().any(|t| t == "elf");
    let has_auto = out.iter().any(|t| t == "auto");
    if has_elf && out.len() > 1 {
        bail!("--target elf cannot be combined with Java targets");
    }
    if has_auto && out.len() > 1 {
        bail!("--target auto cannot be combined with other targets");
    }
    Ok(out)
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct Profile {
    #[serde(default)]
    pub version: u32,
    #[serde(default)]
    pub apks: Vec<String>,
    #[serde(default)]
    pub from_device: String,
    #[serde(default)]
    pub gadget: String,
    #[serde(default)]
    pub frida_version: String,
    #[serde(default)]
    pub gadget_sha256: String,
    #[serde(default)]
    pub apktool_version: String,
    #[serde(default)]
    pub apktool_sha256: String,
    #[serde(default)]
    pub bundletool: String,
    #[serde(default)]
    pub offline: bool,
    #[serde(default)]
    pub mode: String,
    #[serde(default)]
    pub scripts: Vec<String>,
    #[serde(default)]
    pub builtins: Vec<String>,
    #[serde(default)]
    pub interaction: String,
    #[serde(default)]
    pub bind: String,
    #[serde(default)]
    pub port: String,
    #[serde(default)]
    pub on_load: String,
    #[serde(default)]
    pub connect_host: String,
    #[serde(default)]
    pub connect_port: Option<u16>,
    #[serde(default)]
    pub script_dir: String,
    #[serde(default)]
    pub on_change: String,
    #[serde(default)]
    pub stealth: bool,
    #[serde(default)]
    pub lib_name: String,
    #[serde(default)]
    pub class_name: String,
    #[serde(default)]
    pub provider_name: String,
    #[serde(default)]
    pub authority: String,
    #[serde(default)]
    pub nsc_name: String,
    #[serde(default)]
    pub targets: Vec<String>,
    #[serde(default)]
    pub elf_target: String,
    #[serde(default)]
    pub elf_backend: String,
    #[serde(default)]
    pub fast_elf: bool,
    #[serde(default)]
    pub no_res: bool,
    #[serde(default)]
    pub use_aapt2: bool,
    #[serde(default)]
    pub same_dex: bool,
    #[serde(default)]
    pub page_align: String,
    #[serde(default)]
    pub abis: Vec<String>,
    #[serde(default)]
    pub compress: String,
    #[serde(default)]
    pub ks: String,
    #[serde(default)]
    pub alias: String,
    #[serde(default)]
    pub out: String,
    #[serde(default)]
    pub debuggable: bool,
    #[serde(default)]
    pub cleartext: bool,
    #[serde(default)]
    pub user_ca: bool,
    #[serde(default)]
    pub adb: Option<bool>,
    #[serde(default)]
    pub serial: String,
    #[serde(default)]
    pub keep_work: bool,
}

#[derive(Debug, Clone)]
pub struct AppConfig {
    pub apk_inputs: Vec<PathBuf>,
    pub from_device: Option<String>,
    pub gadget_path: Option<PathBuf>,
    pub frida_version: Option<String>,
    pub gadget_sha256: Option<String>,
    pub apktool_version: Option<String>,
    pub apktool_sha256: Option<String>,
    pub bundletool: Option<PathBuf>,
    pub offline: bool,

    pub mode: Option<String>, // listen | script
    pub interaction: String,  // listen | connect | script-directory
    pub bind_addr: String,
    pub port: String, // numeric | auto | ""
    pub port_final: u16,
    pub on_load: String,
    pub connect_host: String,
    pub connect_port: u16,
    pub script_dir: String,
    pub on_change: String,

    pub scripts_cli: Vec<String>,
    pub builtins_cli: Vec<String>,

    pub stealth: bool,
    pub lib_name: String,
    pub lib_base: String,
    pub lib_load_name: String,
    pub lib_name_explicit: bool,
    pub wrapper_class: String,
    pub provider_class: String,
    pub authority: String,
    pub nsc_name: String,

    pub targets: Vec<String>,
    pub elf_target: Option<String>,
    pub elf_backend: String,
    pub fast_elf: bool,
    pub no_res: bool,
    pub use_aapt2: bool,
    pub same_dex: bool,
    pub page_align: String, // auto | 4 | 16
    pub page_align_final: u16,

    pub abis_sel: Vec<String>,
    pub compress_mode: String,

    pub ks_path: Option<PathBuf>,
    pub ks_alias: Option<String>,
    pub ks_pass_spec: Option<String>,
    pub key_pass_spec: Option<String>,
    pub out_path: Option<PathBuf>,

    pub debuggable: bool,
    pub cleartext: bool,
    pub user_ca: bool,
    pub do_adb: Option<bool>,
    pub adb_serial: Option<String>,

    pub assume_yes: bool,
    pub dry_run: bool,
    pub keep_work: bool,
    pub log_enabled: bool,
    pub log_file: Option<PathBuf>,
    pub save_profile: Option<PathBuf>,
    pub cache_dir: PathBuf,
}

impl AppConfig {
    pub fn from_cli_and_profile(cli: &Cli) -> Result<Self> {
        let mut cfg = Self {
            apk_inputs: Vec::new(),
            from_device: None,
            gadget_path: None,
            frida_version: None,
            gadget_sha256: None,
            apktool_version: None,
            apktool_sha256: None,
            bundletool: None,
            offline: false,
            mode: None,
            interaction: "listen".into(),
            bind_addr: "127.0.0.1".into(),
            port: String::new(),
            port_final: 27043,
            on_load: "wait".into(),
            connect_host: String::new(),
            connect_port: 27042,
            script_dir: String::new(),
            on_change: String::new(),
            scripts_cli: Vec::new(),
            builtins_cli: Vec::new(),
            stealth: false,
            lib_name: "libfrida-gadget.so".into(),
            lib_base: "libfrida-gadget".into(),
            lib_load_name: "frida-gadget".into(),
            lib_name_explicit: false,
            wrapper_class: String::new(),
            provider_class: String::new(),
            authority: String::new(),
            nsc_name: String::new(),
            targets: Vec::new(),
            elf_target: None,
            elf_backend: "auto".into(),
            fast_elf: false,
            no_res: false,
            use_aapt2: false,
            same_dex: false,
            page_align: "auto".into(),
            page_align_final: 4,
            abis_sel: Vec::new(),
            compress_mode: "none".into(),
            ks_path: None,
            ks_alias: None,
            ks_pass_spec: None,
            key_pass_spec: None,
            out_path: None,
            debuggable: false,
            cleartext: false,
            user_ca: false,
            do_adb: None,
            adb_serial: None,
            assume_yes: cli.yes,
            dry_run: cli.dry_run,
            keep_work: cli.keep_work,
            log_enabled: !cli.no_log,
            log_file: cli.log.clone(),
            save_profile: cli.save_profile.clone(),
            cache_dir: std::env::var_os("FRIDA_INJECTOR_CACHE")
                .map(PathBuf::from)
                .unwrap_or_else(|| {
                    dirs::cache_dir()
                        .unwrap_or_else(|| PathBuf::from("."))
                        .join("frida-injector")
                }),
        };

        if let Some(ref prof_path) = cli.profile {
            let text = fs::read_to_string(prof_path)
                .with_context(|| format!("Failed to read profile: {}", prof_path.display()))?;
            let p: Profile = serde_json::from_str(&text)
                .with_context(|| format!("Failed to parse profile JSON: {}", prof_path.display()))?;
            cfg.apply_profile(p);
        }

        // CLI overrides profile
        if !cli.apk_flags.is_empty() || !cli.apks_pos.is_empty() {
            cfg.apk_inputs = cli
                .apk_flags
                .iter()
                .chain(cli.apks_pos.iter())
                .cloned()
                .collect();
        }
        if cli.from_device.is_some() {
            cfg.from_device = cli.from_device.clone();
        }
        if cli.gadget.is_some() {
            cfg.gadget_path = cli.gadget.clone();
        }
        if cli.frida_version.is_some() {
            cfg.frida_version = cli.frida_version.clone();
        }
        if cli.gadget_sha256.is_some() {
            cfg.gadget_sha256 = cli.gadget_sha256.clone();
        }
        if cli.apktool_version.is_some() {
            cfg.apktool_version = cli.apktool_version.clone();
        }
        if cli.apktool_sha256.is_some() {
            cfg.apktool_sha256 = cli.apktool_sha256.clone();
        }
        if cli.bundletool.is_some() {
            cfg.bundletool = cli.bundletool.clone();
        }
        if cli.offline {
            cfg.offline = true;
        }
        if cli.mode.is_some() {
            cfg.mode = cli.mode.clone();
        }
        if cli.interaction.is_some() {
            cfg.interaction = cli.interaction.clone().unwrap();
        }
        if let Some(ref b) = cli.bind {
            cfg.bind_addr = b.clone();
        }
        if let Some(ref p) = cli.port {
            cfg.port = p.clone();
        }
        if let Some(ref ol) = cli.on_load {
            cfg.on_load = ol.clone();
        }
        if let Some(ref h) = cli.connect_host {
            cfg.connect_host = h.clone();
        }
        if let Some(cp) = cli.connect_port {
            cfg.connect_port = cp;
        }
        if let Some(ref sd) = cli.script_dir {
            cfg.script_dir = sd.clone();
            cfg.interaction = "script-directory".into();
        }
        if let Some(ref oc) = cli.on_change {
            cfg.on_change = oc.clone();
        }
        if let Some(ref sc) = cli.scripts {
            cfg.scripts_cli = split_csv(sc);
        }
        if let Some(ref bi) = cli.builtin {
            cfg.builtins_cli = split_csv(bi);
        }
        if cli.stealth {
            cfg.stealth = true;
        }
        if let Some(ref ln) = cli.lib_name {
            let (full, base, load) = normalize_lib_name(ln)?;
            cfg.lib_name = full;
            cfg.lib_base = base;
            cfg.lib_load_name = load;
            cfg.lib_name_explicit = true;
        }
        if let Some(ref cn) = cli.class_name {
            cfg.wrapper_class = cn.clone();
        }
        if let Some(ref pn) = cli.provider_name {
            cfg.provider_class = pn.clone();
        }
        if let Some(ref au) = cli.authority {
            cfg.authority = au.clone();
        }
        if let Some(ref nn) = cli.nsc_name {
            cfg.nsc_name = nn.clone();
        }
        if let Some(ref t) = cli.target {
            cfg.targets = parse_targets(t)?;
        }
        if cli.elf_target.is_some() {
            cfg.elf_target = cli.elf_target.clone();
        }
        if let Some(ref eb) = cli.elf_backend {
            cfg.elf_backend = eb.clone();
        }
        if cli.fast_elf {
            cfg.fast_elf = true;
        }
        if cli.no_res {
            cfg.no_res = true;
        }
        if cli.use_aapt2 {
            cfg.use_aapt2 = true;
        }
        if cli.same_dex {
            cfg.same_dex = true;
        }
        if let Some(ref pa) = cli.page_align {
            cfg.page_align = pa.clone();
        }
        if let Some(ref ab) = cli.abis {
            cfg.abis_sel = split_csv(ab);
        }
        if let Some(ref cm) = cli.compress {
            cfg.compress_mode = cm.clone();
        }
        if cli.ks.is_some() {
            cfg.ks_path = cli.ks.clone();
        }
        if cli.alias.is_some() {
            cfg.ks_alias = cli.alias.clone();
        }
        if cli.ks_pass.is_some() {
            cfg.ks_pass_spec = cli.ks_pass.clone();
        }
        if cli.key_pass.is_some() {
            cfg.key_pass_spec = cli.key_pass.clone();
        }
        if cli.out.is_some() {
            cfg.out_path = cli.out.clone();
        }
        if cli.debuggable {
            cfg.debuggable = true;
        }
        if cli.cleartext {
            cfg.cleartext = true;
        }
        if cli.user_ca {
            cfg.user_ca = true;
        }
        if cli.adb {
            cfg.do_adb = Some(true);
        } else if cli.no_adb {
            cfg.do_adb = Some(false);
        }
        if cli.serial.is_some() {
            cfg.adb_serial = cli.serial.clone();
        }
        if cli.keep_work {
            cfg.keep_work = true;
        }

        cfg.validate()?;
        Ok(cfg)
    }

    fn apply_profile(&mut self, p: Profile) {
        self.apk_inputs = p.apks.into_iter().map(PathBuf::from).collect();
        if !p.from_device.is_empty() {
            self.from_device = Some(p.from_device);
        }
        if !p.gadget.is_empty() {
            self.gadget_path = Some(PathBuf::from(p.gadget));
        }
        if !p.frida_version.is_empty() {
            self.frida_version = Some(p.frida_version);
        }
        if !p.gadget_sha256.is_empty() {
            self.gadget_sha256 = Some(p.gadget_sha256);
        }
        if !p.apktool_version.is_empty() {
            self.apktool_version = Some(p.apktool_version);
        }
        if !p.apktool_sha256.is_empty() {
            self.apktool_sha256 = Some(p.apktool_sha256);
        }
        if !p.bundletool.is_empty() {
            self.bundletool = Some(PathBuf::from(p.bundletool));
        }
        self.offline = p.offline;
        if !p.mode.is_empty() {
            self.mode = Some(p.mode);
        }
        self.scripts_cli = p.scripts;
        self.builtins_cli = p.builtins;
        if !p.interaction.is_empty() {
            self.interaction = p.interaction;
        }
        if !p.bind.is_empty() {
            self.bind_addr = p.bind;
        }
        if !p.port.is_empty() {
            self.port = p.port;
        }
        if !p.on_load.is_empty() {
            self.on_load = p.on_load;
        }
        self.connect_host = p.connect_host;
        if let Some(cp) = p.connect_port {
            self.connect_port = cp;
        }
        self.script_dir = p.script_dir;
        self.on_change = p.on_change;
        self.stealth = p.stealth;
        if !p.lib_name.is_empty() {
            if let Ok((full, base, load)) = normalize_lib_name(&p.lib_name) {
                self.lib_name = full;
                self.lib_base = base;
                self.lib_load_name = load;
                self.lib_name_explicit = true;
            }
        }
        self.wrapper_class = p.class_name;
        self.provider_class = p.provider_name;
        self.authority = p.authority;
        self.nsc_name = p.nsc_name;
        self.targets = p.targets;
        if !p.elf_target.is_empty() {
            self.elf_target = Some(p.elf_target);
        }
        if !p.elf_backend.is_empty() {
            self.elf_backend = p.elf_backend;
        }
        self.fast_elf = p.fast_elf;
        self.no_res = p.no_res;
        self.use_aapt2 = p.use_aapt2;
        self.same_dex = p.same_dex;
        if !p.page_align.is_empty() {
            self.page_align = p.page_align;
        }
        self.abis_sel = p.abis;
        if !p.compress.is_empty() {
            self.compress_mode = p.compress;
        }
        if !p.ks.is_empty() {
            self.ks_path = Some(PathBuf::from(p.ks));
        }
        if !p.alias.is_empty() {
            self.ks_alias = Some(p.alias);
        }
        if !p.out.is_empty() {
            self.out_path = Some(PathBuf::from(p.out));
        }
        self.debuggable = p.debuggable;
        self.cleartext = p.cleartext;
        self.user_ca = p.user_ca;
        self.do_adb = p.adb;
        if !p.serial.is_empty() {
            self.adb_serial = Some(p.serial);
        }
        self.keep_work = p.keep_work;
    }

    pub fn resolve_stealth_names(&mut self) {
        if self.stealth && !self.lib_name_explicit && self.lib_name == "libfrida-gadget.so" {
            if let Ok((full, base, load)) = normalize_lib_name("libcore-runtime.so") {
                self.lib_name = full;
                self.lib_base = base;
                self.lib_load_name = load;
            }
        }
    }

    pub fn eff_wrapper_class(&self) -> &str {
        if !self.wrapper_class.is_empty() {
            &self.wrapper_class
        } else if self.stealth {
            "CoreAppDelegate"
        } else {
            "FridaApplication"
        }
    }

    pub fn eff_provider_class(&self) -> &str {
        if !self.provider_class.is_empty() {
            &self.provider_class
        } else if self.stealth {
            "CoreInitProvider"
        } else {
            "FridaProvider"
        }
    }

    pub fn eff_authority_spec(&self) -> &str {
        if !self.authority.is_empty() {
            &self.authority
        } else if self.stealth {
            "__SUFFIX__:coreinit"
        } else {
            ""
        }
    }

    pub fn eff_nsc_name(&self) -> &str {
        if !self.nsc_name.is_empty() {
            &self.nsc_name
        } else if self.stealth {
            "network_sec_cfg"
        } else {
            "frida_network_security_config"
        }
    }

    pub fn is_elf_target(&self) -> bool {
        self.targets.iter().any(|t| t == "elf")
    }

    pub fn validate(&mut self) -> Result<()> {
        self.resolve_stealth_names();
        let (full, base, load) = normalize_lib_name(&self.lib_name)?;
        self.lib_name = full;
        self.lib_base = base;
        self.lib_load_name = load;

        let wc = self.eff_wrapper_class();
        if !is_java_ident(wc) {
            bail!("Invalid --class-name: {wc}");
        }
        let pc = self.eff_provider_class();
        if !is_java_ident(pc) {
            bail!("Invalid --provider-name: {pc}");
        }
        let nn = self.eff_nsc_name();
        if nn.is_empty()
            || !nn
                .chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
        {
            bail!("Invalid --nsc-name: {nn} (expected lowercase a-z, 0-9, _)");
        }
        if !self.authority.is_empty()
            && !self
                .authority
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
        {
            bail!("Invalid --authority: {}", self.authority);
        }

        self.interaction = match self.interaction.to_ascii_lowercase().as_str() {
            "listen" => "listen".into(),
            "connect" => "connect".into(),
            "script-dir" | "scriptdir" | "script-directory" => "script-directory".into(),
            other => bail!("Invalid interaction: {other} (listen|connect|script-dir)"),
        };
        if self.interaction == "script-directory" && self.script_dir.is_empty() {
            bail!("--interaction script-dir requires --script-dir PATH");
        }
        if !self.on_change.is_empty() {
            self.on_change = match self.on_change.to_ascii_lowercase().as_str() {
                "reload" => "reload".into(),
                "ignore" => "ignore".into(),
                other => bail!("Invalid --on-change: {other} (reload|ignore)"),
            };
        }
        self.on_load = match self.on_load.to_ascii_lowercase().as_str() {
            "wait" => "wait".into(),
            "resume" => "resume".into(),
            other => bail!("Invalid --on-load: {other} (wait|resume)"),
        };
        self.compress_mode = match self.compress_mode.to_ascii_lowercase().as_str() {
            "none" => "none".into(),
            "gadget" => "gadget".into(),
            "all" => "all".into(),
            other => bail!("Invalid --compress: {other} (none|gadget|all)"),
        };
        self.elf_backend = match self.elf_backend.to_ascii_lowercase().as_str() {
            "auto" => "auto".into(),
            "patchelf" => "patchelf".into(),
            "lief" => "lief".into(),
            other => bail!("Invalid --elf-backend: {other} (auto|patchelf|lief)"),
        };
        self.page_align = match self.page_align.to_ascii_lowercase().as_str() {
            "auto" => "auto".into(),
            "4" => "4".into(),
            "16" => "16".into(),
            other => bail!("Invalid --page-align: {other} (auto|4|16)"),
        };
        if let Some(ref mut h) = self.apktool_sha256 {
            *h = h.to_ascii_lowercase();
            if h.len() != 64 || !h.chars().all(|c| c.is_ascii_hexdigit()) {
                bail!("Invalid --apktool-sha256 (expected 64 hex chars)");
            }
        }
        if let Some(ref mut h) = self.gadget_sha256 {
            *h = h.to_ascii_lowercase();
            if h.len() != 64 || !h.chars().all(|c| c.is_ascii_hexdigit()) {
                bail!("Invalid --gadget-sha256 (expected 64 hex chars)");
            }
        }
        if let Some(ref m) = self.mode.clone() {
            self.mode = Some(match m.to_ascii_lowercase().as_str() {
                "listen" | "normal" | "n" => "listen".into(),
                "script" | "s" => "script".into(),
                other => bail!("Invalid --mode: {other} (listen|script)"),
            });
        } else if self.interaction == "script-directory" {
            self.mode = Some("listen".into());
        }
        if !self.port.is_empty() && !self.port.eq_ignore_ascii_case("auto") {
            let p: u16 = self
                .port
                .parse()
                .map_err(|_| anyhow::anyhow!("Invalid --port: {}", self.port))?;
            if p == 0 {
                bail!("Invalid --port: 0 (expected 1-65535 or auto)");
            }
        } else if self.port.eq_ignore_ascii_case("auto") {
            self.port = "auto".into();
        }
        if self.connect_port == 0 {
            bail!("Invalid --connect-port: 0");
        }
        if self.bind_addr.is_empty() {
            bail!("--bind cannot be empty");
        }
        for abi in &self.abis_sel {
            if !SUPPORTED_ABIS.contains(&abi.as_str()) {
                bail!("Unsupported ABI: {abi}");
            }
        }
        if let Some(ref pkg) = self.from_device {
            if pkg.is_empty()
                || !pkg.chars().next().unwrap().is_ascii_alphabetic()
                || !pkg
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '.')
            {
                bail!("Invalid --from-device package name: {pkg}");
            }
        }
        Ok(())
    }

    pub fn resolve_port_final(&mut self) {
        if self.interaction != "listen" {
            return;
        }
        if self.port.is_empty() {
            self.port = "27043".into();
        }
        if self.port == "auto" {
            let mut rng = rand::rng();
            loop {
                let p: u16 = rng.random_range(30000..61000);
                if p != 27042 && p != 27043 {
                    self.port_final = p;
                    break;
                }
            }
        } else {
            self.port_final = self.port.parse().unwrap_or(27043);
        }
    }

    pub fn build_gadget_config_json(&self) -> Result<String> {
        let mode = self.mode.as_deref().unwrap_or("listen");
        let val = if mode == "script" {
            let mut obj = serde_json::json!({
                "type": "script",
                "path": format!("{}.script.so", self.lib_base)
            });
            if !self.on_change.is_empty() {
                obj["on_change"] = serde_json::Value::String(self.on_change.clone());
            }
            serde_json::json!({ "interaction": obj })
        } else if self.interaction == "script-directory" {
            let mut obj = serde_json::json!({
                "type": "script-directory",
                "path": self.script_dir
            });
            if !self.on_change.is_empty() {
                obj["on_change"] = serde_json::Value::String(self.on_change.clone());
            }
            serde_json::json!({ "interaction": obj })
        } else if self.interaction == "connect" {
            serde_json::json!({
                "interaction": {
                    "type": "connect",
                    "address": self.connect_host,
                    "port": self.connect_port,
                    "on_load": self.on_load
                }
            })
        } else {
            serde_json::json!({
                "interaction": {
                    "type": "listen",
                    "address": self.bind_addr,
                    "port": self.port_final,
                    "on_load": self.on_load
                }
            })
        };
        Ok(serde_json::to_string_pretty(&val)?)
    }

    pub fn save_profile_to(&self, path: &Path, apks: &[PathBuf], scripts: &[String], builtins: &[String]) -> Result<()> {
        let p = Profile {
            version: 2,
            apks: apks.iter().map(|p| p.display().to_string()).collect(),
            from_device: self.from_device.clone().unwrap_or_default(),
            gadget: self.gadget_path.as_ref().map(|p| p.display().to_string()).unwrap_or_default(),
            frida_version: self.frida_version.clone().unwrap_or_default(),
            gadget_sha256: self.gadget_sha256.clone().unwrap_or_default(),
            apktool_version: self.apktool_version.clone().unwrap_or_default(),
            apktool_sha256: self.apktool_sha256.clone().unwrap_or_default(),
            bundletool: self.bundletool.as_ref().map(|p| p.display().to_string()).unwrap_or_default(),
            offline: self.offline,
            mode: self.mode.clone().unwrap_or_default(),
            scripts: scripts.to_vec(),
            builtins: builtins.to_vec(),
            interaction: self.interaction.clone(),
            bind: self.bind_addr.clone(),
            port: if self.port == "auto" {
                "auto".into()
            } else {
                self.port_final.to_string()
            },
            on_load: self.on_load.clone(),
            connect_host: self.connect_host.clone(),
            connect_port: Some(self.connect_port),
            script_dir: self.script_dir.clone(),
            on_change: self.on_change.clone(),
            stealth: self.stealth,
            lib_name: self.lib_name.clone(),
            class_name: self.wrapper_class.clone(),
            provider_name: self.provider_class.clone(),
            authority: self.authority.clone(),
            nsc_name: self.nsc_name.clone(),
            targets: self.targets.clone(),
            elf_target: self.elf_target.clone().unwrap_or_default(),
            elf_backend: self.elf_backend.clone(),
            fast_elf: self.fast_elf,
            no_res: self.no_res,
            use_aapt2: self.use_aapt2,
            same_dex: self.same_dex,
            page_align: self.page_align.clone(),
            abis: self.abis_sel.clone(),
            compress: self.compress_mode.clone(),
            ks: self.ks_path.as_ref().map(|p| p.display().to_string()).unwrap_or_default(),
            alias: self.ks_alias.clone().unwrap_or_default(),
            out: self.out_path.as_ref().map(|p| p.display().to_string()).unwrap_or_default(),
            debuggable: self.debuggable,
            cleartext: self.cleartext,
            user_ca: self.user_ca,
            adb: self.do_adb,
            serial: self.adb_serial.clone().unwrap_or_default(),
            keep_work: self.keep_work,
        };
        let text = serde_json::to_string_pretty(&p)?;
        fs::write(path, format!("{text}\n"))
            .with_context(|| format!("Failed to save profile: {}", path.display()))?;
        Ok(())
    }
}

fn is_java_ident(s: &str) -> bool {
    let mut chars = s.chars();
    match chars.next() {
        Some(c) if c.is_ascii_alphabetic() || c == '_' => {}
        _ => return false,
    }
    chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize_lib_variants() {
        assert_eq!(
            normalize_lib_name("core-helper").unwrap(),
            ("libcore-helper.so".into(), "libcore-helper".into(), "core-helper".into())
        );
        assert_eq!(
            normalize_lib_name("libfoo.so").unwrap(),
            ("libfoo.so".into(), "libfoo".into(), "foo".into())
        );
        assert!(normalize_lib_name("bad name!").is_err());
    }

    #[test]
    fn parse_targets_rejects_mixed_elf() {
        assert!(parse_targets("elf,launcher").is_err());
        assert_eq!(parse_targets("both").unwrap(), vec!["application", "provider"]);
    }
}
