use clap::Parser;
use std::path::PathBuf;

#[derive(Parser, Debug, Clone)]
#[command(
    name = "frida-gadget-injector",
    version = "2.1.0",
    about = "Inject Frida Gadget into Android APKs, split bundles, and AABs"
)]
pub struct Cli {
    /// APK, split bundle (.xapk/.apks/.apkm/.zip), or .aab (repeatable)
    #[arg(long = "apk")]
    pub apk_flags: Vec<PathBuf>,

    /// Positional APK/bundle paths
    pub apks_pos: Vec<PathBuf>,

    /// Pull installed package (base + splits) from connected adb device
    #[arg(long)]
    pub from_device: Option<String>,

    /// Target(s): launcher | application | provider | both | auto | elf (comma-separated Java targets allowed)
    #[arg(long)]
    pub target: Option<String>,

    /// Native library to patch with DT_NEEDED for --target elf
    #[arg(long)]
    pub elf_target: Option<String>,

    /// ELF DT_NEEDED backend: auto | patchelf | lief
    #[arg(long)]
    pub elf_backend: Option<String>,

    /// Skip apktool for --target elf via direct ZIP + binary AXML extractNativeLibs patch
    #[arg(long)]
    pub fast_elf: bool,

    /// Use harmless defaults for lib, wrapper, provider, authority, and NSC resource names
    #[arg(long)]
    pub stealth: bool,

    /// Gadget library name (e.g. libfrida-gadget.so or libcore-helper.so)
    #[arg(long)]
    pub lib_name: Option<String>,

    /// Wrapper Application simple class name
    #[arg(long)]
    pub class_name: Option<String>,

    /// ContentProvider simple class name
    #[arg(long)]
    pub provider_name: Option<String>,

    /// ContentProvider authority
    #[arg(long)]
    pub authority: Option<String>,

    /// network_security_config XML resource name
    #[arg(long)]
    pub nsc_name: Option<String>,

    /// Mode: listen | script
    #[arg(long)]
    pub mode: Option<String>,

    /// Interaction: listen | connect | script-dir
    #[arg(long)]
    pub interaction: Option<String>,

    /// Listen bind address (default 127.0.0.1)
    #[arg(long)]
    pub bind: Option<String>,

    /// Listen port (1-65535 or "auto")
    #[arg(long)]
    pub port: Option<String>,

    /// Gadget on_load: wait | resume
    #[arg(long)]
    pub on_load: Option<String>,

    /// Target host for --interaction connect
    #[arg(long)]
    pub connect_host: Option<String>,

    /// Target port for --interaction connect
    #[arg(long)]
    pub connect_port: Option<u16>,

    /// Remote directory for --interaction script-dir (implies script-directory)
    #[arg(long)]
    pub script_dir: Option<String>,

    /// Reload behavior for script / script-directory: reload | ignore
    #[arg(long)]
    pub on_change: Option<String>,

    /// Comma-separated JS scripts to embed in script mode
    #[arg(long)]
    pub scripts: Option<String>,

    /// Comma-separated built-in scripts: generic, ssl, sig
    #[arg(long)]
    pub builtin: Option<String>,

    /// Use a specific local Frida Gadget .so (single ABI)
    #[arg(long)]
    pub gadget: Option<PathBuf>,

    /// Pin Frida Gadget version to download instead of latest GitHub release
    #[arg(long)]
    pub frida_version: Option<String>,

    /// Expected SHA-256 for downloaded Frida Gadget .so.xz or .so
    #[arg(long)]
    pub gadget_sha256: Option<String>,

    /// Pin apktool version
    #[arg(long)]
    pub apktool_version: Option<String>,

    /// Expected SHA-256 for downloaded apktool JAR
    #[arg(long)]
    pub apktool_sha256: Option<String>,

    /// Path to bundletool JAR or wrapper executable (for .aab inputs)
    #[arg(long)]
    pub bundletool: Option<PathBuf>,

    /// Disable network access; require local/cached apktool and gadgets
    #[arg(long)]
    pub offline: bool,

    /// Comma-separated ABI subset (arm64-v8a,armeabi-v7a,x86_64,x86)
    #[arg(long)]
    pub abis: Option<String>,

    /// Native .so compression: none | gadget | all
    #[arg(long)]
    pub compress: Option<String>,

    /// zipalign page alignment for .so files: auto | 4 | 16
    #[arg(long)]
    pub page_align: Option<String>,

    /// Pass -r to apktool decode (skips resource decoding)
    #[arg(long)]
    pub no_res: bool,

    /// Pass --use-aapt2 to apktool build
    #[arg(long)]
    pub use_aapt2: bool,

    /// Place generated classes in smali/ instead of a new smali_classesN/
    #[arg(long)]
    pub same_dex: bool,

    /// Signing keystore (.keystore/.jks/.p12)
    #[arg(long)]
    pub ks: Option<PathBuf>,

    /// Keystore password (PASS or env:VAR)
    #[arg(long)]
    pub ks_pass: Option<String>,

    /// Key alias
    #[arg(long)]
    pub alias: Option<String>,

    /// Key password (PASS or env:VAR; defaults to keystore password)
    #[arg(long)]
    pub key_pass: Option<String>,

    /// Output file (single APK) or directory (batch)
    #[arg(long)]
    pub out: Option<PathBuf>,

    /// Set android:debuggable="true"
    #[arg(long)]
    pub debuggable: bool,

    /// Set android:usesCleartextTraffic="true"
    #[arg(long)]
    pub cleartext: bool,

    /// Add or merge networkSecurityConfig trusting user CAs
    #[arg(long)]
    pub user_ca: bool,

    /// Enable adb device handoff
    #[arg(long, conflicts_with = "no_adb")]
    pub adb: bool,

    /// Disable adb device handoff
    #[arg(long, conflicts_with = "adb")]
    pub no_adb: bool,

    /// Target adb device serial
    #[arg(long)]
    pub serial: Option<String>,

    /// Non-interactive mode using defaults
    #[arg(short = 'y', long)]
    pub yes: bool,

    /// Resolve settings, print plan, and exit without building
    #[arg(long)]
    pub dry_run: bool,

    /// Keep temporary work directory after exit
    #[arg(long)]
    pub keep_work: bool,

    /// Custom run log path
    #[arg(long)]
    pub log: Option<PathBuf>,

    /// Disable run log
    #[arg(long)]
    pub no_log: bool,

    /// Load settings from a JSON profile
    #[arg(long)]
    pub profile: Option<PathBuf>,

    /// Save resolved settings to a JSON profile (passwords excluded)
    #[arg(long)]
    pub save_profile: Option<PathBuf>,
}
