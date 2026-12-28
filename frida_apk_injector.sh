#!/usr/bin/env bash
# =============================================================================
#  frida_apk_injector.sh  v2.0.0
#  Interactive + scriptable Frida Gadget injector for Android APKs
#
#  Base workflow (unchanged from v1, fully interactive):
#    1. Lists the APKs in the current folder and asks which one to inject.
#    2. Uses an existing Frida Gadget .so in the folder or downloads one from
#       github.com/frida/frida/releases (all ABIs the APK ships).
#    3. Uses apktool*.jar from the folder (or the cache) or downloads the
#       latest apktool from bitbucket.org/iBotPeaches/apktool/downloads/.
#    4. Asks for the mode:
#         normal (1) -> Gadget listens on 127.0.0.1:<port> with on_load=wait;
#         script (2) -> lists the .js files in the folder, lets you pick one or
#                       more (numbers, 'a' = all, 0 = manual path, 'l' = built-in
#                       library) and embeds them (combined in IIFE wrappers).
#    5. Decompiles with apktool, adds the gadget + config (+ script), sets
#       extractNativeLibs=true, injects System.loadLibrary into the launcher
#       <clinit>, rebuilds and zipaligns.
#    6. Lists the keystores in the folder, asks which one (or 0 = path,
#       g = generate debug/release), asks the password and alias, preflights
#       the signing credentials, signs, verifies and writes
#       <name>-frida-<mode>.apk.
#
#  v2 adds OPTIONAL features. In interactive mode they are all reachable from
#  the "Advanced options" menu (press Enter / 'c' to keep v1 behaviour). Every
#  feature also has a CLI flag (see --help) so the whole run can be scripted.
#
#   1) Stealth / gadget config
#        - rename the gadget (--lib-name libcore-helper.so): library, config
#          (libcore-helper.config.so) and script (libcore-helper.script.so) are
#          renamed and System.loadLibrary() uses the new name
#        - listen address (--bind), port or random free port (--port auto),
#          on_load wait|resume (--on-load)
#        - connect-back interaction (--interaction connect --connect-host H
#          --connect-port P) for devices you cannot adb-forward to
#   2) Injection target(s) (--target)
#        - launcher <clinit> (default), wrapper Application class + manifest
#          android:name, generated ContentProvider (runs before
#          Application.onCreate), both, auto (launcher if present, else
#          application), or ELF DT_NEEDED via patchelf (--target elf, no
#          loadLibrary string in dex at all; needs patchelf)
#   3) Size / compatibility
#        - ABI subset (--abis arm64-v8a), compression of native libs
#          (--compress none|gadget|all) through apktool.yml doNotCompress
#        - split bundles (.xapk/.apks/.apkm/.zip): the base APK is injected and
#          all splits are re-signed with the same key; output stays a bundle
#        - idempotent re-injection: existing gadget files / wrapper / provider
#          are replaced cleanly instead of failing or double-injecting
#   4) Build correctness / preflight
#        - signing credentials preflighted BEFORE the long build (wrong store
#          or key password is caught immediately); passwords are passed to
#          keytool/apksigner via env: so they never appear in `ps`
#        - post-build assertions: gadget files present, config JSON valid,
#          loadLibrary name present in classes*.dex, unzip -t, zipalign check,
#          old vs new signer certificate reported, --v4-signing-enabled false
#          (no .idsig)
#        - combined script checked with `node --check` when node is available
#        - scripts deduped by SHA-256, load order can be changed
#        - disk-space check, plan summary + "Proceed?", --dry-run
#   5) CLI / automation
#        - --help, --version, flags for every setting, repeatable --apk for
#          batch, JSON profile (--profile / --save-profile)
#        - caches apktool and gadgets in ~/.cache/frida-injector
#          (override: FRIDA_INJECTOR_CACHE), GITHUB_TOKEN for API rate limits,
#          --frida-version to pin the Gadget version, run log file
#   6) Device handoff (--adb / advanced menu option 5, needs adb + a device)
#        - uninstall when the signature differs, install, launch, adb forward
#          for listen mode + printed frida command, logcat hint for script mode
#   7) Pentest conveniences (opt-in flags / menu option 4)
#        - --debuggable, --cleartext, --user-ca (networkSecurityConfig trusting
#          user CAs)
#        - built-in script library (menu 'l' / advanced option 6): generic
#          root/Frida bypass (if generic_root_frida_bypass.js is present), SSL
#          unpinning, signature-check bypass reporting the ORIGINAL cert
#
#  Requirements: bash 4+, java, python3, curl, unzip, xz, keytool, zipalign and
#  apksigner (Android build-tools, PATH or ANDROID_HOME). Optional: patchelf
#  (--target elf), node (script syntax check), adb (device handoff).
# =============================================================================
set -euo pipefail

VERSION="2.1.0"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" 2>/dev/null && pwd || echo "$PWD")"

# ---------------------------------------------------------------- ui helpers
if [ -t 1 ]; then
    C_RESET=$'\033[0m'; C_BOLD=$'\033[1m'; C_RED=$'\033[31m'
    C_GREEN=$'\033[32m'; C_YELLOW=$'\033[33m'; C_CYAN=$'\033[36m'
else
    C_RESET=''; C_BOLD=''; C_RED=''; C_GREEN=''; C_YELLOW=''; C_CYAN=''
fi

info() { printf '%s[*]%s %s\n' "$C_CYAN" "$C_RESET" "$*" >&2; }
ok()   { printf '%s[+]%s %s\n' "$C_GREEN" "$C_RESET" "$*" >&2; }
warn() { printf '%s[!]%s %s\n' "$C_YELLOW" "$C_RESET" "$*" >&2; }
die()  { printf '%s[x]%s %s\n' "$C_RED" "$C_RESET" "$*" >&2; exit 1; }

# read a line with a default; result in REPLY
read_answer() {
    local prompt="$1" def="${2:-}" ans=""
    if [ -n "$def" ]; then
        read -r -e -p "$prompt [$def]: " ans || true
        [ -z "$ans" ] && ans="$def"
    else
        read -r -e -p "$prompt: " ans || true
    fi
    REPLY="$ans"
}

# ask y/n; returns 0 for yes; default is Y or N
ask_yn() {
    local prompt="$1" def="${2:-Y}" hint ans=""
    if [ "$def" = "Y" ]; then hint="Y/n"; else hint="y/N"; fi
    read -r -p "$prompt [$hint] " ans || true
    [ -z "$ans" ] && ans="$def"
    case "$ans" in
        y|Y|yes|YES|Yes) return 0 ;;
        *) return 1 ;;
    esac
}

# read a password without echo into a variable
read_secret() {
    local prompt="$1" var="$2" val=""
    read -r -s -p "$prompt" val || true
    printf '\n' >&2
    printf -v "$var" '%s' "$val"
}

usage() {
    cat <<'EOF'
Frida APK Injector v2.1.0 - inject Frida Gadget into an Android APK, rebuild, align, sign.

Usage: frida_apk_injector.sh [options] [app.apk ...]

Run without arguments for the fully interactive flow (plus an "Advanced options" menu
where every feature is optional - press Enter to continue with the defaults). Every
option below can also be set on the command line.

Target selection
  --apk FILE               APK, split bundle (.xapk/.apks/.apkm/.zip), or .aab (needs
                           bundletool) to inject; repeatable for batch processing
  --from-device PKG        Pull PKG (base + splits) from a connected adb device and patch it
  --target LIST            launcher (default) | application | provider | both | auto | elf
                           both = wrapper Application + ContentProvider
                           auto = launcher if present, else application
                           Comma-separated Java targets are allowed (e.g. launcher,provider)
  --elf-target LIB         Native library to patch with DT_NEEDED when --target elf
                           (default: auto - libflutter.so if present, else first .so)
  --elf-backend MODE       ELF DT_NEEDED backend: auto (default) | patchelf | lief
  --fast-elf               Skip apktool for --target elf (direct ZIP + binary AXML
                           extractNativeLibs patch; falls back to apktool if needed)

Stealth / gadget configuration
  --stealth                Use harmless defaults for lib, wrapper class, provider class,
                           authority, and network_security_config resource name
  --lib-name NAME          Gadget library name (default libfrida-gadget.so; e.g. libcore-helper.so)
  --class-name NAME        Wrapper Application simple class name (default FridaApplication)
  --provider-name NAME     ContentProvider simple class name (default FridaProvider)
  --authority NAME         ContentProvider authority (default <pkg>.fridainject)
  --nsc-name NAME          network_security_config XML resource name
                           (default frida_network_security_config)
  --mode MODE              listen (default) | script
  --interaction TYPE       listen (default) | connect | script-dir
  --bind ADDR              Listen address (default 127.0.0.1; 0.0.0.0 = all interfaces)
  --port N|auto            Listen port (default 27043; auto = random high port)
  --on-load wait|resume    Gadget on_load (default wait)
  --connect-host HOST      Host the gadget connects back to (--interaction connect)
  --connect-port N         Port for connect-back (default 27042)
  --script-dir PATH        Remote directory for --interaction script-dir (live reload)
  --on-change MODE         Script reload behavior: reload | ignore (script / script-dir)
  --scripts a.js,b.js      Scripts to embed in script mode (order kept, deduped by SHA-256)
  --builtin LIST           Built-in scripts for script mode, comma-separated:
                           generic = generic_root_frida_bypass.js (root/Frida bypass)
                           ssl     = SSL unpinning (TrustManager/OkHttp/BoringSSL)
                           sig     = signature-check bypass (reports each APK's original cert)
                           Added before --scripts in the given order
  --gadget FILE            Use this local Frida Gadget .so (single ABI)
  --frida-version VER      Download this Frida Gadget version instead of latest
  --gadget-sha256 HEX      Verify downloaded Frida Gadget .so.xz/.so SHA-256
  --apktool-version VER    Pin apktool version (looks in $PWD/cache, or downloads from Bitbucket)
  --apktool-sha256 HEX     Verify downloaded apktool JAR SHA-256
  --bundletool PATH        Path to bundletool JAR or wrapper (for .aab inputs)
  --offline                Never access the network; require local/cached apktool and gadgets

Size / compatibility
  --abis LIST              ABIs to inject, comma-separated (default: all ABIs in APK/splits)
  --compress MODE          none (default, all stored) | gadget | all  (.so compression)
  --page-align 4|16|auto   zipalign page alignment for .so files (default: auto -> 16 KB if
                           build-tools supports -P 16, else 4 KB)
  --no-res                 Pass -r to apktool decode (skips resource decoding; useful for
                           obfuscated APKs when manifest XML edits are not needed)
  --use-aapt2              Pass --use-aapt2 to apktool build
  --same-dex               Place generated classes in smali/ instead of a new smali_classesN/

Signing
  --ks FILE                Keystore (.keystore/.jks/.p12)
  --ks-pass PASS|env:VAR   Keystore password (prefer env:VAR so it stays out of `ps`)
  --alias NAME             Key alias
  --key-pass PASS|env:VAR  Key password (defaults to the keystore password)
  --out PATH               Output file (single APK) or directory (batch)

Pentest flags (opt-in)
  --debuggable             Set android:debuggable="true"
  --cleartext              Set android:usesCleartextTraffic="true"
  --user-ca                Add or merge networkSecurityConfig trusting user CAs

Automation / handoff
  --adb                    Hand the result to a connected device: uninstall when the
                           signature differs, install, launch, adb forward, print frida command
  --no-adb                 Never offer adb handoff
  --serial SERIAL          adb device serial (multi-device)
  -y, --yes                Non-interactive: defaults for everything, no questions
                           (missing --ks => auto debug keystore; pass --ks-pass/--key-pass
                           with --ks for a fully unattended run)
  --dry-run                Resolve everything, print the plan and exit without building
  --keep-work              Keep the temporary work directory
  --log FILE               Run log path (default: ./frida-injector-<timestamp>.log)
  --no-log                 Disable the run log
  --profile FILE           Load settings from a JSON profile
  --save-profile FILE      Save the resolved settings to a JSON profile (no passwords)
  --dump-helpers DIR       Write embedded Python helper scripts to DIR and exit
  -h, --help               Show this help
  --version                Show the version

Examples
  ./frida_apk_injector.sh
  ./frida_apk_injector.sh app.apk -y --mode script --scripts bypass.js \
      --ks my.keystore --ks-pass env:KS_PASS
  ./frida_apk_injector.sh app.apk --stealth --target provider \
      --abis arm64-v8a --compress gadget
  ./frida_apk_injector.sh app.apk --target elf --fast-elf --elf-target libflutter.so
  ./frida_apk_injector.sh app.xapk --target elf --user-ca
  ./frida_apk_injector.sh --from-device com.example.app -y --script-dir /data/local/tmp/scripts --adb
EOF
}

# ------------------------------------------------------------- global state
CACHE_DIR="${FRIDA_INJECTOR_CACHE:-$HOME/.cache/frida-injector}"

APK_INPUTS=()          # CLI-provided APKs
APK_LIST=()            # resolved APKs to process (batch)
JS_CLI=()              # scripts given via --scripts / profile
BUILTIN_CLI=()         # built-in library keys given via --builtin / profile
TARGETS=()             # launcher | application | provider | elf | auto
ABIS_SEL=()            # ABI filter (empty = all)
APK_ABIS=()            # ABIs of the current APK
INJECT_ABIS=()         # ABIs actually injected for the current APK
JS_FILES=()            # scripts to embed (load order)
PAYLOAD_FILES=()       # per-APK materialized scripts
GADGET_FILES=()        # local gadget files
GADGET_ABIS=()         # local gadget ABIs
OUTPUTS=()             # final outputs of this run
BUNDLE_SPLITS_REL=()   # feeds for split bundle handling
declare -A GADGET_BY_ABI=()   # abi -> downloaded gadget path
declare -A GADGET_FOR_ABI=()  # abi -> gadget path for current APK
declare -A GADGET_ASSET_SHA256=() # abi -> sha256 from GitHub release API
declare -A BUNDLE_ABI_OWNER=()    # abi -> split rel path (or "base")
declare -A MODIFIED_SPLITS=()     # split rel path -> "1"
declare -A SPLIT_STAGED_FILES=()  # split rel path -> staging dir

MODE=""                # listen | script
INTERACTION="listen"   # listen | connect | script-directory
BIND_ADDR="127.0.0.1"
PORT=""                # numeric | auto | empty (=27043)
PORT_FINAL=""          # resolved numeric port
ON_LOAD="wait"
CONNECT_HOST=""
CONNECT_PORT="27042"
SCRIPT_DIR_REMOTE=""
ON_CHANGE=""           # "" | reload | ignore

LIB_NAME="libfrida-gadget.so"
LIB_BASE="libfrida-gadget"
LIB_LOAD_NAME="frida-gadget"
LIB_NAME_EXPLICIT=0
STEALTH_MODE=0
WRAPPER_CLASS=""
PROVIDER_CLASS=""
PROVIDER_AUTHORITY=""
NSC_NAME=""

EFF_WRAPPER_CLASS="FridaApplication"
EFF_PROVIDER_CLASS="FridaProvider"
EFF_PROVIDER_AUTHORITY=""
EFF_NSC_NAME="frida_network_security_config"

GADGET_PATH=""
GADGET_SOURCE=""       # local | download
FRIDA_VERSION=""
GADGET_DOWNLOAD=0
GADGET_SHA256=""
APKTOOL_VERSION=""
APKTOOL_SHA256=""
BUNDLETOOL_PATH=""
OFFLINE=0

ELF_TARGET=""
ELF_BACKEND="auto"     # auto | patchelf | lief
FAST_ELF=0
NO_RES=0
USE_AAPT2=0
SAME_DEX=0
PAGE_ALIGN="auto"      # auto | 4 | 16
PAGE_ALIGN_FINAL="4"
ZIPALIGN_HAS_P=0
COMPRESS_MODE="none"
DEBUGGABLE=0
CLEARTEXT=0
USERCERT=0

KS_PATH=""; KS_ALIAS=""; KS_PASS=""; KEY_PASS=""
KS_PASS_SPEC=""; KEY_PASS_SPEC=""

OUT_PATH=""
DO_ADB=""              # "" unset | 0 | 1
ADB_SERIAL=""
FROM_DEVICE_PKG=""
ASSUME_YES=0
DRY_RUN=0
KEEP_WORK=0
LOG_ENABLED=1
LOG_FILE=""
PROFILE_LOAD=""
PROFILE_SAVE=""
DUMP_HELPERS_DIR=""

APKTOOL_JAR=""
APKTOOL=()
APKTOOL_SOURCE=""
WORK=""
APSIG_PY=""
ELF_PY=""
SPLIT_PY=""
AXML_PY=""
ADB_BIN=""
TINY_APK=""

# per-APK state
APK_PATH=""
APK_WORK=""
SRC_APK=""
BUNDLE_MODE=0
BUNDLE_KIND=""
BUNDLE_DIR=""
BUNDLE_BASE_REL=""
OLD_SIGNER_SHA=""
OLD_CERT_B64=""
NEW_SIGNER_SHA=""
CUR_COMBINED_JS=""
GADGET_CONFIG_JSON=""
HAVE_JAVA_TARGET=0
ACTIVE_TARGETS=""
ELF_INJECTED=""
APP_PACKAGE=""
LAUNCHER_ACTIVITY=""
ORIG_APP_NAME=""
FINAL_APK=""

WORK_BUILTIN_DIR=""
BUILTIN_SSL_JS=""
BUILTIN_SIG_JS=""

declare -A ABI_TO_FRIDA_TAG=(
    [arm64-v8a]=arm64
    [armeabi-v7a]=arm
    [x86_64]=x86_64
    [x86]=x86
)

cleanup() {
    if [ -n "$WORK" ] && [ -d "$WORK" ]; then
        if [ "${KEEP_WORK:-0}" = "1" ]; then
            warn "Keeping work directory: $WORK"
        else
            rm -rf "$WORK"
        fi
    fi
}
trap cleanup EXIT

# ------------------------------------------------------------ small helpers
normalize_lib_name() {
    local n="$1"
    n="${n##*/}"
    case "$n" in
        lib*.so) ;;
        *.so)    n="lib$n" ;;
        lib*)    n="$n.so" ;;
        *)       n="lib$n.so" ;;
    esac
    if [[ ! "$n" =~ ^lib[A-Za-z0-9_-]+\.so$ ]]; then
        return 1
    fi
    LIB_NAME="$n"
    LIB_BASE="${n%.so}"
    LIB_LOAD_NAME="${LIB_BASE#lib}"
    return 0
}

find_build_tool() {
    local name="$1" p sdk
    if command -v "$name" >/dev/null 2>&1; then
        command -v "$name"
        return 0
    fi
    for sdk in "${ANDROID_HOME:-}" "${ANDROID_SDK_ROOT:-}" "$HOME/Android/Sdk" "/opt/android-sdk" "/usr/lib/android-sdk"; do
        [ -n "$sdk" ] || continue
        [ -d "$sdk/build-tools" ] || continue
        p=$(find "$sdk/build-tools" -maxdepth 2 -type f -name "$name" 2>/dev/null | sort -V | tail -n 1)
        if [ -n "$p" ]; then
            echo "$p"
            return 0
        fi
    done
    return 1
}

detect_gadget_abi() {
    local f="$1" mach=""
    if [ -n "${ELF_PY:-}" ] && [ -f "$ELF_PY" ]; then
        if python3 "$ELF_PY" abi "$f" 2>/dev/null; then
            return 0
        fi
    fi
    if command -v readelf >/dev/null 2>&1; then
        mach=$(readelf -h "$f" 2>/dev/null | sed -n 's/^ *Machine: *//p' | head -n 1)
    fi
    if [ -z "$mach" ] && command -v file >/dev/null 2>&1; then
        mach=$(file -b "$f" 2>/dev/null || true)
    fi
    case "$mach" in
        *AArch64*)          echo "arm64-v8a" ;;
        *ARM*)              echo "armeabi-v7a" ;;
        *X86-64*|*x86-64*)  echo "x86_64" ;;
        *80386*)            echo "x86" ;;
        *)                  return 1 ;;
    esac
}

# Prints the supported lib/<abi>/ entries of an APK, split bundle (all splits + base), or .aab.
detect_abis_for() {
    python3 - "$1" <<'PY'
import io, os, sys, zipfile

path = sys.argv[1]
ext = os.path.splitext(path)[1].lower()

def abis_from_zip(zf, prefix='lib/'):
    out = set()
    for n in zf.namelist():
        if not n.startswith(prefix):
            continue
        p = n[len(prefix):].split('/')
        if len(p) >= 2 and p[0]:
            out.add(p[0])
    return out

abis = set()
try:
    if ext == '.aab':
        with zipfile.ZipFile(path) as z:
            abis = abis_from_zip(z, prefix='base/lib/')
    elif ext in ('.xapk', '.apks', '.apkm', '.zip'):
        with zipfile.ZipFile(path) as z:
            for n in z.namelist():
                if not n.lower().endswith('.apk'):
                    continue
                try:
                    with zipfile.ZipFile(io.BytesIO(z.read(n))) as zs:
                        abis |= abis_from_zip(zs)
                except Exception:
                    pass
    else:
        with zipfile.ZipFile(path) as z:
            abis = abis_from_zip(z)
except Exception as e:
    sys.stderr.write('ABI detection failed: %s\n' % e)

for a in ('arm64-v8a', 'armeabi-v7a', 'x86_64', 'x86'):
    if a in abis:
        print(a)
PY
}

# Resolves an apktool.yml section list entry (quoted or plain) - helper in python.
resolve_pass_spec() {
    local spec="$1"
    if [ "${spec#env:}" != "$spec" ]; then
        local var="${spec#env:}"
        if [ -z "${!var:-}" ]; then
            die "Environment variable '$var' (from env:$var) is empty or not set"
        fi
        printf '%s' "${!var}"
    elif [ "${spec#pass:}" != "$spec" ]; then
        printf '%s' "${spec#pass:}"
    else
        printf '%s' "$spec"
    fi
}

# ------------------------------------------------------------ tool checks
write_helper_scripts() {
    APSIG_PY="$WORK/apsig.py"
    cat > "$APSIG_PY" <<'PY'
#!/usr/bin/env python3
"""Print the APK Signature Scheme v2/v3/v3.1 signer certificate of an APK."""
import base64, hashlib, struct, sys

def lp(buf, off):
    n = struct.unpack_from('<I', buf, off)[0]
    off += 4
    if off + n > len(buf):
        raise ValueError('truncated length-prefixed field')
    return buf[off:off+n], off+n

def find_blocks(path):
    with open(path, 'rb') as f:
        f.seek(0, 2); size = f.tell()
        tail_len = min(size, 65557)
        f.seek(size - tail_len); tail = f.read(tail_len)
        i = tail.rfind(b'PK\x05\x06')
        if i < 0:
            return []
        cd_off = struct.unpack_from('<I', tail, i + 16)[0]
        if cd_off < 32 or cd_off > size:
            return []
        f.seek(cd_off - 24); footer = f.read(24)
        if len(footer) != 24:
            return []
        sz, magic = struct.unpack('<Q16s', footer)
        if magic != b'APK Sig Block 42':
            return []
        total = sz + 8
        start = cd_off - total
        if start < 0:
            return []
        f.seek(start); blk = f.read(total)
    if len(blk) != total:
        return []
    pos = 8; end = total - 24; out = []
    while pos + 12 <= end:
        plen = struct.unpack_from('<Q', blk, pos)[0]; pos += 8
        if plen < 4:
            break
        bid = struct.unpack_from('<I', blk, pos)[0]; pos += 4
        vlen = plen - 4
        if pos + vlen > end:
            break
        out.append((bid, blk[pos:pos+vlen])); pos += vlen
    return out

def certs_from_scheme(val):
    seq, _ = lp(val, 0)
    off = 0; certs = []
    while off < len(seq):
        signer, off = lp(seq, off)
        signed, _ = lp(signer, 0)
        _dig, o = lp(signed, 0)
        cert_seq, o = lp(signed, o)
        co = 0
        while co < len(cert_seq):
            cert, co = lp(cert_seq, co)
            certs.append(cert)
    return certs

SCHEMES = [(0x1b93ad61, 'v3.1'), (0xf05368c0, 'v3'), (0x7109871a, 'v2')]

def main():
    if len(sys.argv) < 2:
        sys.stderr.write('usage: apsig.py <apk>\n')
        return 2
    try:
        blocks = find_blocks(sys.argv[1])
    except Exception as e:
        sys.stderr.write('error: %s\n' % e)
        return 2
    seen = {}
    for bid, val in blocks:
        seen.setdefault(bid, val)
    for bid, name in SCHEMES:
        if bid not in seen:
            continue
        try:
            certs = certs_from_scheme(seen[bid])
        except Exception:
            certs = []
        if certs:
            der = certs[0]
            print('scheme=%s sha256=%s cert_b64=%s' % (
                name, hashlib.sha256(der).hexdigest(),
                base64.b64encode(der).decode()))
            return 0
    return 1

if __name__ == '__main__':
    sys.exit(main())
PY
    chmod +x "$APSIG_PY"

    TINY_APK="$WORK/tiny.apk"
    python3 - "$TINY_APK" <<'PY'
import sys, zipfile
with zipfile.ZipFile(sys.argv[1], 'w') as z:
    z.writestr('preflight.txt', 'frida-apk-injector signing preflight\n')
PY

    WORK_BUILTIN_DIR="$WORK/builtin"
    mkdir -p "$WORK_BUILTIN_DIR"
    BUILTIN_SSL_JS="$WORK_BUILTIN_DIR/ssl_unpinning.js"
    BUILTIN_SIG_JS="$WORK_BUILTIN_DIR/sig_bypass.js"
}

write_elf_helper() {
    ELF_PY="$WORK/elf_helper.py"
    cat > "$ELF_PY" <<'PY'
#!/usr/bin/env python3
"""ELF inspector and DT_NEEDED patcher (patchelf or LIEF) with PT_LOAD p_align checks."""
import argparse
import os
import shutil
import struct
import subprocess
import sys

EM_TO_ABI = {
    183: 'arm64-v8a',
    40: 'armeabi-v7a',
    62: 'x86_64',
    3: 'x86',
}

PT_LOAD = 1
PT_DYNAMIC = 2
DT_NULL = 0
DT_NEEDED = 1
DT_STRTAB = 5


def read_elf_meta(path):
    with open(path, 'rb') as f:
        ident = f.read(16)
        if len(ident) < 16 or ident[:4] != b'\x7fELF':
            raise ValueError('not an ELF file: %s' % path)
        ei_class = ident[4]
        ei_data = ident[5]
        if ei_data == 1:
            end = '<'
        elif ei_data == 2:
            end = '>'
        else:
            raise ValueError('invalid ELF endianness')

        if ei_class == 2:  # ELF64
            hdr = f.read(48)
            e_type, e_machine, e_version, e_entry, e_phoff, e_shoff, e_flags, \
                e_ehsize, e_phentsize, e_phnum = struct.unpack_from(end + 'HHIQQQIHHH', hdr, 0)
            ph_fmt = end + 'IIQQQQQQ'
        elif ei_class == 1:  # ELF32
            hdr = f.read(36)
            e_type, e_machine, e_version, e_entry, e_phoff, e_shoff, e_flags, \
                e_ehsize, e_phentsize, e_phnum = struct.unpack_from(end + 'HHIIIIIHHH', hdr, 0)
            ph_fmt = end + 'IIIIIIII'
        else:
            raise ValueError('invalid ELF class')

        loads = []
        dyn_info = None
        for i in range(e_phnum):
            f.seek(e_phoff + i * e_phentsize)
            raw = f.read(struct.calcsize(ph_fmt))
            if len(raw) < struct.calcsize(ph_fmt):
                break
            if ei_class == 2:
                p_type, p_flags, p_offset, p_vaddr, p_paddr, p_filesz, p_memsz, p_align = \
                    struct.unpack(ph_fmt, raw)
            else:
                p_type, p_offset, p_vaddr, p_paddr, p_filesz, p_memsz, p_flags, p_align = \
                    struct.unpack(ph_fmt, raw)
            if p_type == PT_LOAD:
                loads.append({
                    'offset': p_offset,
                    'vaddr': p_vaddr,
                    'filesz': p_filesz,
                    'memsz': p_memsz,
                    'align': p_align,
                    'congruent': (p_align == 0) or ((p_offset % p_align) == (p_vaddr % p_align)),
                })
            elif p_type == PT_DYNAMIC:
                dyn_info = (p_offset, p_filesz)

        needed = []
        if dyn_info is not None:
            d_off, d_sz = dyn_info
            f.seek(d_off)
            d_raw = f.read(d_sz)
            step = 16 if ei_class == 2 else 8
            dfmt = (end + 'qQ') if ei_class == 2 else (end + 'iI')
            strtab_va = None
            needed_offs = []
            for pos in range(0, len(d_raw) - step + 1, step):
                tag, val = struct.unpack_from(dfmt, d_raw, pos)
                if tag == DT_NULL:
                    break
                if tag == DT_NEEDED:
                    needed_offs.append(val)
                elif tag == DT_STRTAB:
                    strtab_va = val
            if strtab_va is not None and needed_offs:
                strtab_off = None
                for seg in loads:
                    if seg['vaddr'] <= strtab_va < seg['vaddr'] + seg['filesz']:
                        strtab_off = seg['offset'] + (strtab_va - seg['vaddr'])
                        break
                if strtab_off is not None:
                    for off in needed_offs:
                        f.seek(strtab_off + off)
                        chunk = f.read(512)
                        nul = chunk.find(b'\x00')
                        if nul >= 0:
                            chunk = chunk[:nul]
                        needed.append(chunk.decode('utf-8', errors='replace'))

    min_align = min((s['align'] for s in loads), default=0)
    all_congruent = all(s['congruent'] for s in loads)
    return {
        'class': 64 if ei_class == 2 else 32,
        'machine': e_machine,
        'abi': EM_TO_ABI.get(e_machine, ''),
        'loads': loads,
        'min_align': min_align,
        'all_congruent': all_congruent,
        'needed': needed,
    }


def _have_lief():
    try:
        import lief  # noqa: F401
        return True
    except Exception:
        return False


def _patch_with_lief(path, add_lib, remove_libs):
    import lief
    binary = lief.ELF.parse(path)
    if binary is None:
        raise RuntimeError('lief.ELF.parse returned None for %s' % path)
    existing = list(binary.libraries)
    for rem in remove_libs:
        if rem in existing:
            binary.remove_library(rem)
    if add_lib and add_lib not in list(binary.libraries):
        binary.add_library(add_lib)
    tmp = path + '.lief.tmp'
    binary.write(tmp)
    os.replace(tmp, path)


def _patch_with_patchelf(path, add_lib, remove_libs):
    patchelf = shutil.which('patchelf')
    if not patchelf:
        raise RuntimeError('patchelf not found in PATH')
    cur = subprocess.check_output([patchelf, '--print-needed', path], text=True, stderr=subprocess.DEVNULL).split()
    for rem in remove_libs:
        if rem in cur:
            subprocess.check_call([patchelf, '--remove-needed', rem, path])
    if add_lib and add_lib not in cur:
        subprocess.check_call([patchelf, '--add-needed', add_lib, path])


def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest='cmd', required=True)

    p_abi = sub.add_parser('abi')
    p_abi.add_argument('path')

    p_need = sub.add_parser('needed')
    p_need.add_argument('path')

    p_chk = sub.add_parser('check-align')
    p_chk.add_argument('path')
    p_chk.add_argument('--min', type=int, default=16384, dest='min_align')

    p_pat = sub.add_parser('patch')
    p_pat.add_argument('path')
    p_pat.add_argument('--add', required=True)
    p_pat.add_argument('--remove', default='')
    p_pat.add_argument('--backend', default='auto', choices=('auto', 'patchelf', 'lief'))
    p_pat.add_argument('--min-align', type=int, default=0)

    args = ap.parse_args()
    if args.cmd == 'abi':
        meta = read_elf_meta(args.path)
        if not meta['abi']:
            return 1
        print(meta['abi'])
        return 0
    if args.cmd == 'needed':
        meta = read_elf_meta(args.path)
        for n in meta['needed']:
            print(n)
        return 0
    if args.cmd == 'check-align':
        meta = read_elf_meta(args.path)
        print('min_align=%d congruent=%s' % (meta['min_align'], 'true' if meta['all_congruent'] else 'false'))
        if meta['min_align'] < args.min_align or not meta['all_congruent']:
            return 1
        return 0
    if args.cmd == 'patch':
        before = read_elf_meta(args.path)
        remove_libs = [x for x in args.remove.split(',') if x and x != args.add]
        backup = args.path + '.orig.bak'
        shutil.copy2(args.path, backup)
        have_pe = shutil.which('patchelf') is not None
        have_lf = _have_lief()
        used = None
        try:
            if args.backend == 'lief':
                if not have_lf:
                    raise RuntimeError('python lief module not installed')
                _patch_with_lief(args.path, args.add, remove_libs)
                used = 'lief'
            elif args.backend == 'patchelf':
                _patch_with_patchelf(args.path, args.add, remove_libs)
                used = 'patchelf'
            else:
                if have_pe:
                    _patch_with_patchelf(args.path, args.add, remove_libs)
                    used = 'patchelf'
                    after_try = read_elf_meta(args.path)
                    # If patchelf degraded PT_LOAD alignment and LIEF is available, retry with LIEF.
                    if have_lf and (
                        after_try['min_align'] < before['min_align'] or not after_try['all_congruent']
                    ):
                        shutil.copy2(backup, args.path)
                        _patch_with_lief(args.path, args.add, remove_libs)
                        used = 'lief'
                elif have_lf:
                    _patch_with_lief(args.path, args.add, remove_libs)
                    used = 'lief'
                else:
                    raise RuntimeError('neither patchelf nor python lief is available')
            after = read_elf_meta(args.path)
            if args.add not in after['needed']:
                raise RuntimeError('DT_NEEDED %s missing after %s patch' % (args.add, used))
            warn = ''
            if after['min_align'] < before['min_align'] or not after['all_congruent']:
                warn = 'align_degraded(%d->%d,congruent=%s)' % (
                    before['min_align'], after['min_align'], after['all_congruent']
                )
            elif args.min_align and after['min_align'] < args.min_align:
                warn = 'align_below_target(%d<%d)' % (after['min_align'], args.min_align)
            print('backend=%s before_align=%d after_align=%d congruent=%s warn=%s' % (
                used, before['min_align'], after['min_align'],
                'true' if after['all_congruent'] else 'false', warn
            ))
            return 0
        finally:
            if os.path.exists(backup):
                os.remove(backup)
    return 1


if __name__ == '__main__':
    sys.exit(main())
PY
    chmod +x "$ELF_PY"
}

write_split_helper() {
    SPLIT_PY="$WORK/split_lib.py"
    cat > "$SPLIT_PY" <<'PY'
#!/usr/bin/env python3
"""Split APK bundle inspector and compression-preserving ZIP rewriter."""
import argparse
import io
import json
import os
import sys
import zipfile

SUPPORTED_ABIS = ('arm64-v8a', 'armeabi-v7a', 'x86_64', 'x86')


def find_apks(bundle_dir):
    apks = []
    for dp, _dn, fns in os.walk(bundle_dir):
        for fn in fns:
            if fn.lower().endswith('.apk'):
                p = os.path.join(dp, fn)
                apks.append((os.path.relpath(p, bundle_dir), os.path.getsize(p)))
    apks.sort(key=lambda t: t[0])
    return apks


def pick_base(apks):
    for rel, sz in apks:
        low = rel.lower()
        if low == 'base.apk' or low.endswith('/base.apk'):
            return rel
    cand = [(rel, sz) for rel, sz in apks if '.config.' not in rel.lower()]
    if len(cand) == 1:
        return cand[0][0]
    if cand:
        return max(cand, key=lambda t: t[1])[0]
    return max(apks, key=lambda t: t[1])[0]


def inspect_bundle(bundle_dir):
    apks = find_apks(bundle_dir)
    if not apks:
        raise RuntimeError('no .apk files found in bundle')
    base = pick_base(apks)
    splits = [rel for rel, _sz in apks if rel != base]
    abi_owners = {}
    so_locations = {}
    abis_found = set()
    for rel in [base] + splits:
        full = os.path.join(bundle_dir, rel)
        owner = 'base' if rel == base else rel
        try:
            with zipfile.ZipFile(full) as z:
                for n in z.namelist():
                    parts = n.split('/')
                    if len(parts) >= 3 and parts[0] == 'lib' and parts[1]:
                        abi = parts[1]
                        if abi in SUPPORTED_ABIS:
                            abis_found.add(abi)
                            abi_owners.setdefault(abi, owner)
                        if n.endswith('.so'):
                            so_locations.setdefault(n, owner)
        except Exception as e:
            sys.stderr.write('split_lib: warning reading %s: %s\n' % (rel, e))
    return {
        'base': base,
        'splits': splits,
        'abis': [a for a in SUPPORTED_ABIS if a in abis_found],
        'abi_owners': abi_owners,
        'so_locations': so_locations,
    }


def parse_kv(items):
    out = {}
    for item in items or []:
        if '=' not in item:
            raise ValueError('expected KEY=VAL, got %r' % item)
        k, v = item.split('=', 1)
        out[k] = v
    return out


def patch_zip(in_apk, out_apk, mode, lib_base, remove_names, add_map, replace_map):
    rem_set = set(x for x in remove_names if x)
    # add_map: arc_path -> local_file, replace_map: arc_path -> local_file
    incoming = {}
    incoming.update(add_map)
    incoming.update(replace_map)

    def compress_for(arc_name, orig_type):
        if not arc_name.endswith('.so') or not arc_name.startswith('lib/'):
            return orig_type
        if mode == 'all':
            return zipfile.ZIP_DEFLATED
        if mode == 'gadget':
            if os.path.basename(arc_name) == lib_base + '.so':
                return zipfile.ZIP_DEFLATED
            return zipfile.ZIP_STORED
        # none: keep native libs stored (uncompressed) for page alignment
        return zipfile.ZIP_STORED

    tmp_out = out_apk + '.tmp'
    written = set()
    with zipfile.ZipFile(in_apk, 'r') as zin, zipfile.ZipFile(tmp_out, 'w', allowZip64=True) as zout:
        for info in zin.infolist():
            name = info.filename
            # Drop old META-INF v1 signature files when modifying an APK so apksigner signs cleanly.
            upper = name.upper()
            if upper.startswith('META-INF/') and (
                upper.endswith('.SF') or upper.endswith('.RSA') or upper.endswith('.DSA')
                or upper.endswith('.EC') or upper == 'META-INF/MANIFEST.MF'
            ):
                continue
            if name in rem_set and name not in incoming:
                continue
            zi = zipfile.ZipInfo(name, date_time=info.date_time)
            zi.external_attr = info.external_attr
            zi.create_system = info.create_system
            if name in incoming:
                src = incoming[name]
                data = open(src, 'rb').read()
                zi.compress_type = compress_for(name, info.compress_type)
                zout.writestr(zi, data)
                written.add(name)
            else:
                data = zin.read(name)
                zi.compress_type = compress_for(name, info.compress_type)
                zout.writestr(zi, data)
                written.add(name)

        for name, src in sorted(incoming.items()):
            if name in written:
                continue
            zi = zipfile.ZipInfo(name, date_time=(1981, 1, 1, 1, 1, 2))
            zi.external_attr = 0o644 << 16
            zi.compress_type = compress_for(name, zipfile.ZIP_STORED)
            zout.writestr(zi, open(src, 'rb').read())
            written.add(name)

    os.replace(tmp_out, out_apk)


def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest='cmd', required=True)

    p_ins = sub.add_parser('inspect')
    p_ins.add_argument('bundle_dir')

    p_pz = sub.add_parser('patch-zip')
    p_pz.add_argument('in_apk')
    p_pz.add_argument('out_apk')
    p_pz.add_argument('--mode', default='none', choices=('none', 'gadget', 'all'))
    p_pz.add_argument('--lib-base', required=True)
    p_pz.add_argument('--remove', action='append', default=[], help='archive paths to remove')
    p_pz.add_argument('--add', action='append', default=[], help='ARC_PATH=LOCAL_FILE')
    p_pz.add_argument('--replace', action='append', default=[], help='ARC_PATH=LOCAL_FILE')

    args = ap.parse_args()
    if args.cmd == 'inspect':
        print(json.dumps(inspect_bundle(args.bundle_dir), indent=2))
        return 0
    if args.cmd == 'patch-zip':
        add_map = parse_kv(args.add)
        rep_map = parse_kv(args.replace)
        patch_zip(args.in_apk, args.out_apk, args.mode, args.lib_base, args.remove, add_map, rep_map)
        return 0
    return 1


if __name__ == '__main__':
    sys.exit(main())
PY
    chmod +x "$SPLIT_PY"
}

write_axml_helper() {
    AXML_PY="$WORK/axml_patch.py"
    cat > "$AXML_PY" <<'PY'
#!/usr/bin/env python3
"""Minimal binary Android XML (AXML) inspector and extractNativeLibs patcher.

Used by --fast-elf (no-apktool path) and --no-res. Handles both:
  - In-place patching when android:extractNativeLibs already exists on <application>
  - Clean attribute insertion when android:extractNativeLibs is absent
Exits with code 3 when the AXML layout cannot be safely mutated in place.
"""
import argparse
import json
import struct
import sys

RES_XML_TYPE = 0x0003
RES_STRING_POOL_TYPE = 0x0001
RES_XML_RESOURCE_MAP_TYPE = 0x0180
RES_XML_START_ELEMENT_TYPE = 0x0102
RES_XML_END_ELEMENT_TYPE = 0x0103

TYPE_STRING = 0x03
TYPE_INT_BOOLEAN = 0x12
NO_INDEX = 0xFFFFFFFF
RES_ID_EXTRACT_NATIVE_LIBS = 0x010104EA
ANDROID_NS = 'http://schemas.android.com/apk/res/android'


def read_u16(b, o):
    return struct.unpack_from('<H', b, o)[0]


def read_u32(b, o):
    return struct.unpack_from('<I', b, o)[0]


def decode_len8(b, o):
    v = b[o]
    if v & 0x80:
        return ((v & 0x7F) << 8) | b[o + 1], 2
    return v, 1


def decode_len16(b, o):
    v = read_u16(b, o)
    if v & 0x8000:
        return ((v & 0x7FFF) << 16) | read_u16(b, o + 2), 4
    return v, 2


def parse_string_pool(chunk):
    _typ, hdr_size, _sz = struct.unpack_from('<HHI', chunk, 0)
    string_count, style_count, flags, strings_start, styles_start = struct.unpack_from('<IIIII', chunk, 8)
    is_utf8 = bool(flags & (1 << 8))
    offsets = [read_u32(chunk, hdr_size + i * 4) for i in range(string_count)]
    strings = []
    for off in offsets:
        pos = strings_start + off
        if is_utf8:
            _u16len, n1 = decode_len8(chunk, pos)
            blen, n2 = decode_len8(chunk, pos + n1)
            raw = chunk[pos + n1 + n2:pos + n1 + n2 + blen]
            strings.append(raw.decode('utf-8', errors='replace'))
        else:
            ulen, n1 = decode_len16(chunk, pos)
            raw = chunk[pos + n1:pos + n1 + ulen * 2]
            strings.append(raw.decode('utf-16le', errors='replace'))
    return {
        'strings': strings,
        'is_utf8': is_utf8,
        'flags': flags,
        'style_count': style_count,
        'styles_start': styles_start,
        'strings_start': strings_start,
        'hdr_size': hdr_size,
    }


def encode_string(s, is_utf8):
    if is_utf8:
        raw = s.encode('utf-8')
        u16_len = len(s.encode('utf-16le')) // 2
        b_len = len(raw)

        def enc8(n):
            return bytes([n]) if n < 0x80 else bytes([0x80 | (n >> 8), n & 0xFF])

        return enc8(u16_len) + enc8(b_len) + raw + b'\x00'
    raw = s.encode('utf-16le')
    u16_len = len(raw) // 2

    def enc16(n):
        return struct.pack('<H', n) if n < 0x8000 else struct.pack('<HH', 0x8000 | (n >> 16), n & 0xFFFF)

    return enc16(u16_len) + raw + b'\x00\x00'


def rebuild_string_pool(pool_chunk, pool_info, new_strings):
    if pool_info['style_count'] != 0:
        return None  # don't risk shifting style offsets
    is_utf8 = pool_info['is_utf8']
    hdr_size = 28
    offsets = []
    blob = bytearray()
    for s in new_strings:
        offsets.append(len(blob))
        blob.extend(encode_string(s, is_utf8))
    while len(blob) % 4 != 0:
        blob.append(0)
    strings_start = hdr_size + len(new_strings) * 4
    total_size = strings_start + len(blob)
    out = bytearray()
    out.extend(struct.pack('<HHI', RES_STRING_POOL_TYPE, hdr_size, total_size))
    out.extend(struct.pack('<IIIII', len(new_strings), 0, pool_info['flags'], strings_start, 0))
    for off in offsets:
        out.extend(struct.pack('<I', off))
    out.extend(blob)
    return bytes(out)


def parse_chunks(data):
    typ, hdr_size, total_size = struct.unpack_from('<HHI', data, 0)
    if typ != RES_XML_TYPE or hdr_size != 8:
        raise ValueError('not a binary AXML document')
    chunks = []
    pos = hdr_size
    limit = min(total_size, len(data))
    while pos + 8 <= limit:
        ctyp, chdr, csz = struct.unpack_from('<HHI', data, pos)
        if csz < 8 or pos + csz > len(data):
            raise ValueError('corrupt AXML chunk at offset %d' % pos)
        chunks.append((ctyp, chdr, pos, csz))
        pos += csz
    return chunks


def get_str(strings, idx):
    if 0 <= idx < len(strings):
        return strings[idx]
    return ''


def inspect_and_patch(data, set_extract_native_libs=False):
    chunks = parse_chunks(data)
    if not chunks or chunks[0][0] != RES_STRING_POOL_TYPE:
        raise ValueError('missing AXML string pool')
    sp_idx = 0
    _ct, _ch, sp_off, sp_sz = chunks[sp_idx]
    sp_info = parse_string_pool(data[sp_off:sp_off + sp_sz])
    strings = sp_info['strings']

    res_map_idx = None
    res_ids = []
    for i, (ct, ch, off, sz) in enumerate(chunks):
        if ct == RES_XML_RESOURCE_MAP_TYPE:
            res_map_idx = i
            res_ids = [read_u32(data, p) for p in range(off + ch, off + sz, 4)]
            break

    pkg = ''
    app_name = ''
    extract_val = None
    launcher = ''
    stack = []
    cur_activity = None
    has_main = False
    has_launcher = False
    app_chunk_idx = None
    app_attr_patch_off = None
    app_insert_info = None
    android_ns_idx = -1

    for i, (ct, ch, off, sz) in enumerate(chunks):
        if ct == RES_XML_START_ELEMENT_TYPE:
            ns_idx, name_idx, attr_start, attr_size, attr_count = struct.unpack_from('<IIHHH', data, off + 16)
            tag = get_str(strings, name_idx)
            attrs = {}
            attrs_list = []
            for ai in range(attr_count):
                ao = off + 16 + attr_start + ai * attr_size
                a_ns, a_name, a_raw, a_vsize, _a_res0, a_vtype, a_vdata = struct.unpack_from('<IIIHBBI', data, ao)
                an_str = get_str(strings, a_name)
                ans_str = get_str(strings, a_ns)
                if ans_str == ANDROID_NS and android_ns_idx < 0:
                    android_ns_idx = a_ns
                rid = res_ids[a_name] if a_name < len(res_ids) else 0
                attrs[(ans_str, an_str)] = (a_vtype, a_vdata, a_raw, ao, rid)
                attrs_list.append((ai, rid, a_ns, a_name, a_vtype, a_vdata, ao))
            stack.append(tag)
            if tag == 'manifest':
                raw_pkg = attrs.get(('', 'package'))
                if raw_pkg:
                    pkg = get_str(strings, raw_pkg[1]) if raw_pkg[0] == TYPE_STRING else get_str(strings, raw_pkg[2])
            elif tag == 'application':
                app_chunk_idx = i
                nm = attrs.get((ANDROID_NS, 'name'))
                if nm:
                    app_name = get_str(strings, nm[1]) if nm[0] == TYPE_STRING else get_str(strings, nm[2])
                ex = attrs.get((ANDROID_NS, 'extractNativeLibs'))
                if ex is None:
                    for item in attrs_list:
                        if item[1] == RES_ID_EXTRACT_NATIVE_LIBS:
                            ex = attrs[(get_str(strings, item[2]), get_str(strings, item[3]))]
                            break
                if ex is not None:
                    extract_val = (ex[1] != 0)
                    app_attr_patch_off = ex[3] + 12  # offset of TypedValue (size,res0,dataType,data)
                else:
                    app_insert_info = (attr_start, attr_size, attr_count, attrs_list)
            elif tag in ('activity', 'activity-alias'):
                target_attr = attrs.get((ANDROID_NS, 'targetActivity')) or attrs.get((ANDROID_NS, 'name'))
                if target_attr:
                    cur_activity = get_str(strings, target_attr[1]) if target_attr[0] == TYPE_STRING else get_str(strings, target_attr[2])
                else:
                    cur_activity = None
                has_main = False
                has_launcher = False
            elif tag == 'action' and 'intent-filter' in stack and cur_activity:
                nm = attrs.get((ANDROID_NS, 'name'))
                val = (get_str(strings, nm[1]) if nm[0] == TYPE_STRING else get_str(strings, nm[2])) if nm else ''
                if val == 'android.intent.action.MAIN':
                    has_main = True
            elif tag == 'category' and 'intent-filter' in stack and cur_activity:
                nm = attrs.get((ANDROID_NS, 'name'))
                val = (get_str(strings, nm[1]) if nm[0] == TYPE_STRING else get_str(strings, nm[2])) if nm else ''
                if val == 'android.intent.category.LAUNCHER':
                    has_launcher = True
        elif ct == RES_XML_END_ELEMENT_TYPE:
            _ns, name_idx = struct.unpack_from('<II', data, off + 16)
            tag = get_str(strings, name_idx)
            if tag == 'intent-filter' and cur_activity and has_main and has_launcher and not launcher:
                launcher = cur_activity
            elif tag in ('activity', 'activity-alias'):
                cur_activity = None
            if stack:
                stack.pop()

    def resolve_cls(c):
        if not c:
            return ''
        if c.startswith('.'):
            return pkg + c
        if '.' not in c:
            return pkg + '.' + c
        return c

    info = {
        'pkg': pkg,
        'orig_app': resolve_cls(app_name) if app_name else 'android.app.Application',
        'launcher': resolve_cls(launcher),
        'extract_native_libs': extract_val,
        'action': 'none',
    }
    if not set_extract_native_libs:
        return info, data
    if app_chunk_idx is None:
        return info, None

    if app_attr_patch_off is not None:
        out = bytearray(data)
        struct.pack_into('<HBBI', out, app_attr_patch_off, 8, 0, TYPE_INT_BOOLEAN, 0xFFFFFFFF)
        info['extract_native_libs'] = True
        info['action'] = 'updated_inplace' if extract_val is not True else 'already_true'
        return info, bytes(out)

    # Insert android:extractNativeLibs="true" into <application>
    if res_map_idx is None or android_ns_idx < 0 or app_insert_info is None:
        return info, None
    attr_start, attr_size, attr_count, attrs_list = app_insert_info
    if attr_size != 20 or attr_start != 20:
        return info, None

    # Find or add "extractNativeLibs" string at index == len(res_ids) (so res map stays aligned)
    new_strings = list(strings)
    new_res_ids = list(res_ids)
    ex_str_idx = None
    for idx, rid in enumerate(new_res_ids):
        if rid == RES_ID_EXTRACT_NATIVE_LIBS and idx < len(new_strings) and new_strings[idx] == 'extractNativeLibs':
            ex_str_idx = idx
            break
    if ex_str_idx is None:
        insert_pos = len(new_res_ids)
        if insert_pos > len(new_strings):
            return info, None
        new_strings.insert(insert_pos, 'extractNativeLibs')
        new_res_ids.insert(insert_pos, RES_ID_EXTRACT_NATIVE_LIBS)
        ex_str_idx = insert_pos
        shifted = True
    else:
        shifted = False

    def remap(idx):
        if idx == NO_INDEX or not shifted:
            return idx
        return idx + 1 if idx >= ex_str_idx else idx

    new_sp = rebuild_string_pool(data[sp_off:sp_off + sp_sz], sp_info, new_strings)
    if new_sp is None:
        return info, None

    # Build new resource map chunk
    rm_body = b''.join(struct.pack('<I', r) for r in new_res_ids)
    new_rm = struct.pack('<HHI', RES_XML_RESOURCE_MAP_TYPE, 8, 8 + len(rm_body)) + rm_body

    # Determine sorted insertion slot by resource ID
    insert_ai = attr_count
    for ai, rid, _ans, _an, _vt, _vd, _ao in attrs_list:
        if rid == 0 or rid > RES_ID_EXTRACT_NATIVE_LIBS:
            insert_ai = ai
            break

    new_chunks = []
    for i, (ct, ch, off, sz) in enumerate(chunks):
        if i == sp_idx:
            new_chunks.append(new_sp)
            continue
        if i == res_map_idx:
            new_chunks.append(new_rm)
            continue
        chunk_bytes = bytearray(data[off:off + sz])
        if shifted:
            # Remap string pool indices in all XML chunks
            comment_idx = read_u32(chunk_bytes, 12)
            if comment_idx != NO_INDEX:
                struct.pack_into('<I', chunk_bytes, 12, remap(comment_idx))
            if ct in (0x0100, 0x0101):  # start/end namespace
                p_idx, u_idx = struct.unpack_from('<II', chunk_bytes, 16)
                struct.pack_into('<II', chunk_bytes, 16, remap(p_idx), remap(u_idx))
            elif ct == RES_XML_END_ELEMENT_TYPE:
                ns_idx, nm_idx = struct.unpack_from('<II', chunk_bytes, 16)
                struct.pack_into('<II', chunk_bytes, 16, remap(ns_idx), remap(nm_idx))
            elif ct == 0x0104:  # CDATA
                d_idx = read_u32(chunk_bytes, 16)
                struct.pack_into('<I', chunk_bytes, 16, remap(d_idx))
            elif ct == RES_XML_START_ELEMENT_TYPE:
                ns_idx, nm_idx = struct.unpack_from('<II', chunk_bytes, 16)
                struct.pack_into('<II', chunk_bytes, 16, remap(ns_idx), remap(nm_idx))
                a_start, a_size, a_cnt = struct.unpack_from('<HHH', chunk_bytes, 24)
                for ai in range(a_cnt):
                    ao = 16 + a_start + ai * a_size
                    a_ns, a_nm, a_raw, _vs, _r0, a_vt, a_vd = struct.unpack_from('<IIIHBBI', chunk_bytes, ao)
                    struct.pack_into('<III', chunk_bytes, ao, remap(a_ns), remap(a_nm), remap(a_raw))
                    if a_vt == TYPE_STRING:
                        struct.pack_into('<I', chunk_bytes, ao + 16, remap(a_vd))
                id_i, cls_i, sty_i = struct.unpack_from('<HHH', chunk_bytes, 30)
                if i == app_chunk_idx:
                    # Attribute indices are 1-based; shift those after insert_ai
                    def bump(v):
                        return v + 1 if v > 0 and (v - 1) >= insert_ai else v
                    struct.pack_into('<HHH', chunk_bytes, 30, bump(id_i), bump(cls_i), bump(sty_i))
        if i == app_chunk_idx:
            a_start, a_size, a_cnt = struct.unpack_from('<HHH', chunk_bytes, 24)
            new_attr = struct.pack(
                '<IIIHBBI',
                remap(android_ns_idx),
                ex_str_idx,
                NO_INDEX,
                8,
                0,
                TYPE_INT_BOOLEAN,
                0xFFFFFFFF,
            )
            ins_pos = 16 + a_start + insert_ai * a_size
            chunk_bytes = chunk_bytes[:ins_pos] + new_attr + chunk_bytes[ins_pos:]
            struct.pack_into('<H', chunk_bytes, 28, a_cnt + 1)
            struct.pack_into('<I', chunk_bytes, 4, len(chunk_bytes))
        new_chunks.append(bytes(chunk_bytes))

    body = b''.join(new_chunks)
    out = struct.pack('<HHI', RES_XML_TYPE, 8, 8 + len(body)) + body
    info['extract_native_libs'] = True
    info['action'] = 'inserted'
    return info, out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('in_xml')
    ap.add_argument('--out', default='')
    ap.add_argument('--set-extract-native-libs', action='store_true')
    args = ap.parse_args()

    data = open(args.in_xml, 'rb').read()
    info, patched = inspect_and_patch(data, set_extract_native_libs=args.set_extract_native_libs)
    if args.set_extract_native_libs:
        if patched is None:
            sys.stderr.write('axml_patch: cannot safely patch binary AXML\n')
            return 3
        target = args.out or args.in_xml
        with open(target, 'wb') as fh:
            fh.write(patched)
    print(json.dumps(info))
    return 0


if __name__ == '__main__':
    sys.exit(main())
PY
    chmod +x "$AXML_PY"
}

check_tools() {
    local missing=()
    local t
    for t in java python3 curl unzip xz keytool sha256sum; do
        command -v "$t" >/dev/null 2>&1 || missing+=("$t")
    done
    if [ ${#missing[@]} -gt 0 ]; then
        die "Missing required tool(s): ${missing[*]}"
    fi
    ZIPALIGN=$(find_build_tool zipalign) || die "zipalign not found (install Android build-tools or add it to PATH)"
    APKSIGNER=$(find_build_tool apksigner) || die "apksigner not found (install Android build-tools or add it to PATH)"
    local za_help
    za_help=$("$ZIPALIGN" 2>&1 || true)
    if [[ "$za_help" == *'-P <pagesize_kb>'* ]]; then
        ZIPALIGN_HAS_P=1
    else
        ZIPALIGN_HAS_P=0
    fi
    if [ "$PAGE_ALIGN" = "auto" ]; then
        if [ "$ZIPALIGN_HAS_P" = 1 ]; then PAGE_ALIGN_FINAL="16"; else PAGE_ALIGN_FINAL="4"; fi
    elif [ "$PAGE_ALIGN" = "16" ]; then
        if [ "$ZIPALIGN_HAS_P" = 1 ]; then
            PAGE_ALIGN_FINAL="16"
        else
            warn "Installed zipalign does not support -P 16 (needs build-tools 35+) - falling back to 4 KB (-p)"
            PAGE_ALIGN_FINAL="4"
        fi
    else
        PAGE_ALIGN_FINAL="4"
    fi
    WORK=$(mktemp -d "$PWD/.frida-inject.XXXXXX") || die "Cannot create a work directory in $PWD"
    write_helper_scripts
    write_elf_helper
    write_split_helper
    write_axml_helper
    write_patch_helper
    write_compress_helper
    mkdir -p "$CACHE_DIR" 2>/dev/null || true
    ADB_BIN=$(command -v adb 2>/dev/null || true)
}

dump_helpers() {
    local dir="$1"
    mkdir -p "$dir" || die "Cannot create helper dump dir: $dir"
    WORK="$dir"
    write_helper_scripts
    write_elf_helper
    write_split_helper
    write_axml_helper
    write_patch_helper
    write_compress_helper
    rm -rf "$WORK/builtin" "$WORK/tiny.apk"
    WORK=""
    ok "Dumped Python helpers to $dir"
}

# ------------------------------------------------------------ profile (JSON)
load_profile() {
    local file="$1" code
    [ -f "$file" ] || die "Profile not found: $file"
    code=$(python3 - "$file" <<'PY'
import json, shlex, sys
p = json.load(open(sys.argv[1], encoding='utf-8'))
q = shlex.quote
def arr(name, vals):
    vals = [str(v) for v in (vals or [])]
    print('%s=( %s )' % (name, ' '.join(q(v) for v in vals)) if vals else '%s=()' % name)
def scalar(name, val):
    if val is not None:
        print('%s=%s' % (name, q(str(val))))
arr('APK_INPUTS', p.get('apks'))
arr('JS_CLI', p.get('scripts'))
arr('BUILTIN_CLI', p.get('builtins'))
arr('TARGETS', p.get('targets'))
arr('ABIS_SEL', p.get('abis'))
scalar('GADGET_PATH', p.get('gadget'))
scalar('FRIDA_VERSION', p.get('frida_version'))
scalar('GADGET_SHA256', p.get('gadget_sha256'))
scalar('APKTOOL_VERSION', p.get('apktool_version'))
scalar('APKTOOL_SHA256', p.get('apktool_sha256'))
scalar('BUNDLETOOL_PATH', p.get('bundletool'))
scalar('MODE', p.get('mode'))
scalar('INTERACTION', p.get('interaction'))
scalar('BIND_ADDR', p.get('bind'))
scalar('PORT', p.get('port'))
scalar('ON_LOAD', p.get('on_load'))
scalar('CONNECT_HOST', p.get('connect_host'))
scalar('CONNECT_PORT', p.get('connect_port'))
scalar('SCRIPT_DIR_REMOTE', p.get('script_dir'))
scalar('ON_CHANGE', p.get('on_change'))
scalar('LIB_NAME', p.get('lib_name'))
if p.get('lib_name'):
    print('LIB_NAME_EXPLICIT=1')
scalar('WRAPPER_CLASS', p.get('class_name'))
scalar('PROVIDER_CLASS', p.get('provider_name'))
scalar('PROVIDER_AUTHORITY', p.get('authority'))
scalar('NSC_NAME', p.get('nsc_name'))
scalar('ELF_TARGET', p.get('elf_target'))
scalar('ELF_BACKEND', p.get('elf_backend'))
scalar('COMPRESS_MODE', p.get('compress'))
scalar('PAGE_ALIGN', p.get('page_align'))
scalar('KS_PATH', p.get('ks'))
scalar('KS_ALIAS', p.get('alias'))
scalar('OUT_PATH', p.get('out'))
scalar('ADB_SERIAL', p.get('serial'))
scalar('FROM_DEVICE_PKG', p.get('from_device'))
for key, var in (('debuggable', 'DEBUGGABLE'), ('cleartext', 'CLEARTEXT'),
                 ('user_ca', 'USERCERT'), ('keep_work', 'KEEP_WORK'),
                 ('stealth', 'STEALTH_MODE'), ('fast_elf', 'FAST_ELF'),
                 ('no_res', 'NO_RES'), ('use_aapt2', 'USE_AAPT2'),
                 ('same_dex', 'SAME_DEX'), ('offline', 'OFFLINE')):
    if key in p:
        print('%s=%s' % (var, '1' if p[key] else '0'))
if 'adb' in p and p['adb'] is not None:
    print('DO_ADB=%s' % ('1' if p['adb'] else '0'))
PY
) || die "Failed to read profile: $file"
    eval "$code"
    info "Loaded profile: $file"
}

save_profile() {
    local file="$1" f
    _join_sep() { local sep=$'\x1f'; local IFS="$sep"; printf '%s' "$*"; }
    local -a _PF_SCRIPTS=() _PF_BUILTINS=("${BUILTIN_CLI[@]}") _pf_tmp=()
    local _pf_dup _pf_b
    for f in "${JS_FILES[@]}"; do
        if [ "$f" = "${BUILTIN_SSL_JS:-__none__}" ]; then
            _pf_tmp+=("ssl")
        elif [ "$f" = "${BUILTIN_SIG_JS:-__none__}" ]; then
            _pf_tmp+=("sig")
        else
            _PF_SCRIPTS+=("$f")
        fi
    done
    for _pf_b in "${_pf_tmp[@]}"; do
        _pf_dup=0
        for f in "${_PF_BUILTINS[@]}"; do [ "$f" = "$_pf_b" ] && _pf_dup=1; done
        [ "$_pf_dup" = 0 ] && _PF_BUILTINS+=("$_pf_b")
    done
    PF_APKS="$(_join_sep "${APK_LIST[@]}")" \
    PF_GADGET="${GADGET_PATH}" PF_FRIDA_VERSION="${FRIDA_VERSION}" \
    PF_GADGET_SHA256="${GADGET_SHA256}" PF_APKTOOL_VERSION="${APKTOOL_VERSION}" \
    PF_APKTOOL_SHA256="${APKTOOL_SHA256}" PF_BUNDLETOOL="${BUNDLETOOL_PATH}" \
    PF_OFFLINE="${OFFLINE}" \
    PF_MODE="${MODE}" PF_SCRIPTS="$(_join_sep "${_PF_SCRIPTS[@]}")" PF_BUILTINS="$(_join_sep "${_PF_BUILTINS[@]}")" \
    PF_INTERACTION="${INTERACTION}" PF_BIND="${BIND_ADDR}" \
    PF_PORT="${PORT_FINAL:-${PORT}}" PF_ON_LOAD="${ON_LOAD}" \
    PF_CONNECT_HOST="${CONNECT_HOST}" PF_CONNECT_PORT="${CONNECT_PORT}" \
    PF_SCRIPT_DIR="${SCRIPT_DIR_REMOTE}" PF_ON_CHANGE="${ON_CHANGE}" \
    PF_LIB_NAME="${LIB_NAME}" PF_STEALTH="${STEALTH_MODE}" \
    PF_WRAPPER_CLASS="${WRAPPER_CLASS}" PF_PROVIDER_CLASS="${PROVIDER_CLASS}" \
    PF_AUTHORITY="${PROVIDER_AUTHORITY}" PF_NSC_NAME="${NSC_NAME}" \
    PF_TARGETS="$(_join_sep "${TARGETS[@]}")" \
    PF_ELF_TARGET="${ELF_TARGET}" PF_ELF_BACKEND="${ELF_BACKEND}" \
    PF_FAST_ELF="${FAST_ELF}" PF_NO_RES="${NO_RES}" PF_USE_AAPT2="${USE_AAPT2}" \
    PF_SAME_DEX="${SAME_DEX}" PF_PAGE_ALIGN="${PAGE_ALIGN}" \
    PF_ABIS="$(_join_sep "${ABIS_SEL[@]}")" \
    PF_COMPRESS="${COMPRESS_MODE}" PF_KS="${KS_PATH}" PF_ALIAS="${KS_ALIAS}" \
    PF_OUT="${OUT_PATH}" PF_DEBUGGABLE="${DEBUGGABLE}" PF_CLEARTEXT="${CLEARTEXT}" \
    PF_USERCERT="${USERCERT}" PF_DO_ADB="${DO_ADB}" PF_ADB_SERIAL="${ADB_SERIAL}" \
    PF_FROM_DEVICE="${FROM_DEVICE_PKG}" \
    PF_KEEP_WORK="${KEEP_WORK}" \
    python3 - "$file" <<'PY'
import json, os, sys
def env(name, default=''):
    return os.environ.get(name, default)
def arr(name):
    v = env(name)
    return [x for x in v.split('\x1f') if x] if v else []
p = {
    'version': 2,
    'apks': arr('PF_APKS'),
    'from_device': env('PF_FROM_DEVICE'),
    'gadget': env('PF_GADGET'),
    'frida_version': env('PF_FRIDA_VERSION'),
    'gadget_sha256': env('PF_GADGET_SHA256'),
    'apktool_version': env('PF_APKTOOL_VERSION'),
    'apktool_sha256': env('PF_APKTOOL_SHA256'),
    'bundletool': env('PF_BUNDLETOOL'),
    'offline': env('PF_OFFLINE') == '1',
    'mode': env('PF_MODE'),
    'scripts': arr('PF_SCRIPTS'),
    'builtins': arr('PF_BUILTINS'),
    'interaction': env('PF_INTERACTION'),
    'bind': env('PF_BIND'),
    'port': env('PF_PORT'),
    'on_load': env('PF_ON_LOAD'),
    'connect_host': env('PF_CONNECT_HOST'),
    'connect_port': env('PF_CONNECT_PORT'),
    'script_dir': env('PF_SCRIPT_DIR'),
    'on_change': env('PF_ON_CHANGE'),
    'stealth': env('PF_STEALTH') == '1',
    'lib_name': env('PF_LIB_NAME'),
    'class_name': env('PF_WRAPPER_CLASS'),
    'provider_name': env('PF_PROVIDER_CLASS'),
    'authority': env('PF_AUTHORITY'),
    'nsc_name': env('PF_NSC_NAME'),
    'targets': arr('PF_TARGETS'),
    'elf_target': env('PF_ELF_TARGET'),
    'elf_backend': env('PF_ELF_BACKEND'),
    'fast_elf': env('PF_FAST_ELF') == '1',
    'no_res': env('PF_NO_RES') == '1',
    'use_aapt2': env('PF_USE_AAPT2') == '1',
    'same_dex': env('PF_SAME_DEX') == '1',
    'page_align': env('PF_PAGE_ALIGN'),
    'abis': arr('PF_ABIS'),
    'compress': env('PF_COMPRESS'),
    'ks': env('PF_KS'),
    'alias': env('PF_ALIAS'),
    'out': env('PF_OUT'),
    'debuggable': env('PF_DEBUGGABLE') == '1',
    'cleartext': env('PF_CLEARTEXT') == '1',
    'user_ca': env('PF_USERCERT') == '1',
    'adb': env('PF_DO_ADB') == '1',
    'serial': env('PF_ADB_SERIAL'),
    'keep_work': env('PF_KEEP_WORK') == '1',
}
with open(sys.argv[1], 'w', encoding='utf-8') as fh:
    json.dump(p, fh, indent=2)
    fh.write('\n')
PY
    ok "Saved profile: $file"
}

# -------------------------------------------------------------- CLI parsing
_csv_append() {
    # appends comma/space separated tokens of $1 into the array named $2
    local val="$1"
    local -n _arr="$2"
    local p
    local -a parts=()
    val="${val//,/ }"
    read -r -a parts <<< "$val" || true
    for p in "${parts[@]}"; do
        p="${p#\"}"; p="${p%\"}"
        if [ -n "$p" ]; then
            _arr+=("$p")
        fi
    done
}

parse_targets_value() {
    local val="$1"
    local -a toks=() new=()
    val="${val//,/ }"
    read -r -a toks <<< "$val" || true
    local t
    for t in "${toks[@]}"; do
        case "${t,,}" in
            1|launcher|clinit) new+=(launcher) ;;
            2|application|app) new+=(application) ;;
            3|provider|contentprovider|cp) new+=(provider) ;;
            4|both|app+provider) new+=(application provider) ;;
            5|elf|patchelf|dt_needed) new+=(elf) ;;
            6|auto) new+=(auto) ;;
            *) new+=("$t") ;;
        esac
    done
    TARGETS=("${new[@]}")
}

preload_profile_from_args() {
    local prev="" arg path=""
    for arg in "$@"; do
        case "$arg" in
            -h|--help|--version) return 0 ;;
        esac
    done
    for arg in "$@"; do
        if [ "$prev" = "--profile" ]; then path="$arg"; fi
        case "$arg" in
            --profile=*) path="${arg#*=}" ;;
        esac
        prev="$arg"
    done
    if [ -n "$path" ]; then
        PROFILE_LOAD="$path"
        load_profile "$path"
    fi
}

parse_args() {
    while [ $# -gt 0 ]; do
        case "$1" in
            -h|--help) usage; exit 0 ;;
            --version) printf 'frida_apk_injector.sh %s\n' "$VERSION"; exit 0 ;;
            --apk) [ $# -ge 2 ] || die "--apk needs a value"; APK_INPUTS+=("$2"); shift 2 ;;
            --apk=*) APK_INPUTS+=("${1#*=}"); shift ;;
            --gadget) [ $# -ge 2 ] || die "--gadget needs a value"; GADGET_PATH="$2"; shift 2 ;;
            --gadget=*) GADGET_PATH="${1#*=}"; shift ;;
            --from-device) [ $# -ge 2 ] || die "--from-device needs a package name"; FROM_DEVICE_PKG="$2"; shift 2 ;;
            --from-device=*) FROM_DEVICE_PKG="${1#*=}"; shift ;;
            --frida-version) [ $# -ge 2 ] || die "--frida-version needs a value"; FRIDA_VERSION="$2"; shift 2 ;;
            --frida-version=*) FRIDA_VERSION="${1#*=}"; shift ;;
            --gadget-sha256) [ $# -ge 2 ] || die "--gadget-sha256 needs a value"; GADGET_SHA256="$2"; shift 2 ;;
            --gadget-sha256=*) GADGET_SHA256="${1#*=}"; shift ;;
            --apktool-version) [ $# -ge 2 ] || die "--apktool-version needs a value"; APKTOOL_VERSION="$2"; shift 2 ;;
            --apktool-version=*) APKTOOL_VERSION="${1#*=}"; shift ;;
            --apktool-sha256) [ $# -ge 2 ] || die "--apktool-sha256 needs a value"; APKTOOL_SHA256="$2"; shift 2 ;;
            --apktool-sha256=*) APKTOOL_SHA256="${1#*=}"; shift ;;
            --bundletool) [ $# -ge 2 ] || die "--bundletool needs a value"; BUNDLETOOL_PATH="$2"; shift 2 ;;
            --bundletool=*) BUNDLETOOL_PATH="${1#*=}"; shift ;;
            --offline) OFFLINE=1; shift ;;
            --mode) [ $# -ge 2 ] || die "--mode needs a value"; MODE="$2"; shift 2 ;;
            --mode=*) MODE="${1#*=}"; shift ;;
            --scripts) [ $# -ge 2 ] || die "--scripts needs a value"; _csv_append "$2" JS_CLI; shift 2 ;;
            --scripts=*) _csv_append "${1#*=}" JS_CLI; shift ;;
            --builtin) [ $# -ge 2 ] || die "--builtin needs a value"; _csv_append "$2" BUILTIN_CLI; shift 2 ;;
            --builtin=*) _csv_append "${1#*=}" BUILTIN_CLI; shift ;;
            --interaction) [ $# -ge 2 ] || die "--interaction needs a value"; INTERACTION="$2"; shift 2 ;;
            --interaction=*) INTERACTION="${1#*=}"; shift ;;
            --bind) [ $# -ge 2 ] || die "--bind needs a value"; BIND_ADDR="$2"; shift 2 ;;
            --bind=*) BIND_ADDR="${1#*=}"; shift ;;
            --port) [ $# -ge 2 ] || die "--port needs a value"; PORT="$2"; shift 2 ;;
            --port=*) PORT="${1#*=}"; shift ;;
            --on-load) [ $# -ge 2 ] || die "--on-load needs a value"; ON_LOAD="$2"; shift 2 ;;
            --on-load=*) ON_LOAD="${1#*=}"; shift ;;
            --connect-host) [ $# -ge 2 ] || die "--connect-host needs a value"; CONNECT_HOST="$2"; shift 2 ;;
            --connect-host=*) CONNECT_HOST="${1#*=}"; shift ;;
            --connect-port) [ $# -ge 2 ] || die "--connect-port needs a value"; CONNECT_PORT="$2"; shift 2 ;;
            --connect-port=*) CONNECT_PORT="${1#*=}"; shift ;;
            --script-dir) [ $# -ge 2 ] || die "--script-dir needs a value"; SCRIPT_DIR_REMOTE="$2"; INTERACTION="script-directory"; shift 2 ;;
            --script-dir=*) SCRIPT_DIR_REMOTE="${1#*=}"; INTERACTION="script-directory"; shift ;;
            --on-change) [ $# -ge 2 ] || die "--on-change needs a value"; ON_CHANGE="$2"; shift 2 ;;
            --on-change=*) ON_CHANGE="${1#*=}"; shift ;;
            --target) [ $# -ge 2 ] || die "--target needs a value"; parse_targets_value "$2"; shift 2 ;;
            --target=*) parse_targets_value "${1#*=}"; shift ;;
            --elf-target) [ $# -ge 2 ] || die "--elf-target needs a value"; ELF_TARGET="$2"; shift 2 ;;
            --elf-target=*) ELF_TARGET="${1#*=}"; shift ;;
            --elf-backend) [ $# -ge 2 ] || die "--elf-backend needs a value"; ELF_BACKEND="$2"; shift 2 ;;
            --elf-backend=*) ELF_BACKEND="${1#*=}"; shift ;;
            --fast-elf) FAST_ELF=1; shift ;;
            --no-res) NO_RES=1; shift ;;
            --use-aapt2) USE_AAPT2=1; shift ;;
            --same-dex) SAME_DEX=1; shift ;;
            --page-align) [ $# -ge 2 ] || die "--page-align needs a value"; PAGE_ALIGN="$2"; shift 2 ;;
            --page-align=*) PAGE_ALIGN="${1#*=}"; shift ;;
            --abis) [ $# -ge 2 ] || die "--abis needs a value"; _csv_append "$2" ABIS_SEL; shift 2 ;;
            --abis=*) _csv_append "${1#*=}" ABIS_SEL; shift ;;
            --compress) [ $# -ge 2 ] || die "--compress needs a value"; COMPRESS_MODE="$2"; shift 2 ;;
            --compress=*) COMPRESS_MODE="${1#*=}"; shift ;;
            --stealth) STEALTH_MODE=1; shift ;;
            --lib-name) [ $# -ge 2 ] || die "--lib-name needs a value"; normalize_lib_name "$2" || die "Invalid library name: $2 (expected lib*.so with letters/digits/_/-)"; LIB_NAME_EXPLICIT=1; shift 2 ;;
            --lib-name=*) normalize_lib_name "${1#*=}" || die "Invalid library name: ${1#*=}"; LIB_NAME_EXPLICIT=1; shift ;;
            --class-name) [ $# -ge 2 ] || die "--class-name needs a value"; WRAPPER_CLASS="$2"; shift 2 ;;
            --class-name=*) WRAPPER_CLASS="${1#*=}"; shift ;;
            --provider-name) [ $# -ge 2 ] || die "--provider-name needs a value"; PROVIDER_CLASS="$2"; shift 2 ;;
            --provider-name=*) PROVIDER_CLASS="${1#*=}"; shift ;;
            --authority) [ $# -ge 2 ] || die "--authority needs a value"; PROVIDER_AUTHORITY="$2"; shift 2 ;;
            --authority=*) PROVIDER_AUTHORITY="${1#*=}"; shift ;;
            --nsc-name) [ $# -ge 2 ] || die "--nsc-name needs a value"; NSC_NAME="$2"; shift 2 ;;
            --nsc-name=*) NSC_NAME="${1#*=}"; shift ;;
            --dump-helpers) [ $# -ge 2 ] || die "--dump-helpers needs a directory"; DUMP_HELPERS_DIR="$2"; shift 2 ;;
            --dump-helpers=*) DUMP_HELPERS_DIR="${1#*=}"; shift ;;
            --ks) [ $# -ge 2 ] || die "--ks needs a value"; KS_PATH="$2"; shift 2 ;;
            --ks=*) KS_PATH="${1#*=}"; shift ;;
            --ks-pass) [ $# -ge 2 ] || die "--ks-pass needs a value"; KS_PASS_SPEC="$2"; shift 2 ;;
            --ks-pass=*) KS_PASS_SPEC="${1#*=}"; shift ;;
            --alias) [ $# -ge 2 ] || die "--alias needs a value"; KS_ALIAS="$2"; shift 2 ;;
            --alias=*) KS_ALIAS="${1#*=}"; shift ;;
            --key-pass) [ $# -ge 2 ] || die "--key-pass needs a value"; KEY_PASS_SPEC="$2"; shift 2 ;;
            --key-pass=*) KEY_PASS_SPEC="${1#*=}"; shift ;;
            --out) [ $# -ge 2 ] || die "--out needs a value"; OUT_PATH="$2"; shift 2 ;;
            --out=*) OUT_PATH="${1#*=}"; shift ;;
            --debuggable) DEBUGGABLE=1; shift ;;
            --cleartext) CLEARTEXT=1; shift ;;
            --user-ca) USERCERT=1; shift ;;
            --adb) DO_ADB=1; shift ;;
            --no-adb) DO_ADB=0; shift ;;
            --serial) [ $# -ge 2 ] || die "--serial needs a value"; ADB_SERIAL="$2"; shift 2 ;;
            --serial=*) ADB_SERIAL="${1#*=}"; shift ;;
            -y|--yes) ASSUME_YES=1; shift ;;
            --dry-run) DRY_RUN=1; shift ;;
            --keep-work) KEEP_WORK=1; shift ;;
            --log) [ $# -ge 2 ] || die "--log needs a value"; LOG_FILE="$2"; LOG_ENABLED=1; shift 2 ;;
            --log=*) LOG_FILE="${1#*=}"; LOG_ENABLED=1; shift ;;
            --no-log) LOG_ENABLED=0; shift ;;
            --profile) [ $# -ge 2 ] || die "--profile needs a value"; PROFILE_LOAD="$2"; shift 2 ;;
            --profile=*) PROFILE_LOAD="${1#*=}"; shift ;;
            --save-profile) [ $# -ge 2 ] || die "--save-profile needs a value"; PROFILE_SAVE="$2"; shift 2 ;;
            --save-profile=*) PROFILE_SAVE="${1#*=}"; shift ;;
            --) shift; while [ $# -gt 0 ]; do APK_INPUTS+=("$1"); shift; done ;;
            -*) die "Unknown option: $1 (see --help)" ;;
            *) APK_INPUTS+=("$1"); shift ;;
        esac
    done
}

resolve_stealth_names() {
    if [ "$STEALTH_MODE" = 1 ]; then
        if [ "$LIB_NAME_EXPLICIT" != 1 ] && [ "$LIB_NAME" = "libfrida-gadget.so" ]; then
            normalize_lib_name "libcore-runtime.so" || true
        fi
        EFF_WRAPPER_CLASS="${WRAPPER_CLASS:-CoreAppDelegate}"
        EFF_PROVIDER_CLASS="${PROVIDER_CLASS:-CoreInitProvider}"
        EFF_PROVIDER_AUTHORITY="${PROVIDER_AUTHORITY:-__SUFFIX__:coreinit}"
        EFF_NSC_NAME="${NSC_NAME:-network_sec_cfg}"
    else
        EFF_WRAPPER_CLASS="${WRAPPER_CLASS:-FridaApplication}"
        EFF_PROVIDER_CLASS="${PROVIDER_CLASS:-FridaProvider}"
        EFF_PROVIDER_AUTHORITY="${PROVIDER_AUTHORITY:-}"
        EFF_NSC_NAME="${NSC_NAME:-frida_network_security_config}"
    fi
}

validate_static_options() {
    resolve_stealth_names
    normalize_lib_name "$LIB_NAME" || die "Invalid gadget library name: $LIB_NAME (expected lib*.so with letters/digits/_/-)"
    if [[ ! "$EFF_WRAPPER_CLASS" =~ ^[A-Za-z_][A-Za-z0-9_]*$ ]]; then
        die "Invalid --class-name: $EFF_WRAPPER_CLASS (Java identifier expected)"
    fi
    if [[ ! "$EFF_PROVIDER_CLASS" =~ ^[A-Za-z_][A-Za-z0-9_]*$ ]]; then
        die "Invalid --provider-name: $EFF_PROVIDER_CLASS (Java identifier expected)"
    fi
    if [[ ! "$EFF_NSC_NAME" =~ ^[a-z0-9_]+$ ]]; then
        die "Invalid --nsc-name: $EFF_NSC_NAME (Android resource name: lowercase a-z, 0-9, _)"
    fi
    if [ -n "$PROVIDER_AUTHORITY" ] && [[ ! "$PROVIDER_AUTHORITY" =~ ^[A-Za-z0-9._-]+$ ]]; then
        die "Invalid --authority: $PROVIDER_AUTHORITY"
    fi
    INTERACTION="${INTERACTION,,}"
    case "$INTERACTION" in
        listen|connect) ;;
        script-dir|scriptdir|script-directory) INTERACTION="script-directory" ;;
        *) die "Invalid interaction: $INTERACTION (listen|connect|script-dir)" ;;
    esac
    if [ "$INTERACTION" = "script-directory" ] && [ -z "$SCRIPT_DIR_REMOTE" ]; then
        die "--interaction script-dir requires --script-dir PATH"
    fi
    if [ -n "$ON_CHANGE" ]; then
        ON_CHANGE="${ON_CHANGE,,}"
        case "$ON_CHANGE" in
            reload|ignore) ;;
            *) die "Invalid --on-change: $ON_CHANGE (reload|ignore)" ;;
        esac
    fi
    ON_LOAD="${ON_LOAD,,}"
    case "$ON_LOAD" in
        wait|resume) ;;
        *) die "Invalid on_load: $ON_LOAD (wait|resume)" ;;
    esac
    COMPRESS_MODE="${COMPRESS_MODE,,}"
    case "$COMPRESS_MODE" in
        none|gadget|all) ;;
        *) die "Invalid compression mode: $COMPRESS_MODE (none|gadget|all)" ;;
    esac
    ELF_BACKEND="${ELF_BACKEND,,}"
    case "$ELF_BACKEND" in
        auto|patchelf|lief) ;;
        *) die "Invalid --elf-backend: $ELF_BACKEND (auto|patchelf|lief)" ;;
    esac
    PAGE_ALIGN="${PAGE_ALIGN,,}"
    case "$PAGE_ALIGN" in
        auto|4|16) ;;
        *) die "Invalid --page-align: $PAGE_ALIGN (auto|4|16)" ;;
    esac
    if [ -n "$APKTOOL_SHA256" ] && [[ ! "$APKTOOL_SHA256" =~ ^[0-9a-fA-F]{64}$ ]]; then
        die "Invalid --apktool-sha256 (expected 64 hex characters)"
    fi
    APKTOOL_SHA256="${APKTOOL_SHA256,,}"
    if [ -n "$GADGET_SHA256" ] && [[ ! "$GADGET_SHA256" =~ ^[0-9a-fA-F]{64}$ ]]; then
        die "Invalid --gadget-sha256 (expected 64 hex characters)"
    fi
    GADGET_SHA256="${GADGET_SHA256,,}"
    if [ -n "$MODE" ]; then
        case "${MODE,,}" in
            listen|normal|n) MODE="listen" ;;
            script|s) MODE="script" ;;
            *) die "Invalid mode: $MODE (listen|script)" ;;
        esac
    elif [ "$INTERACTION" = "script-directory" ]; then
        MODE="listen"
    fi
    if [ -n "$PORT" ] && [ "${PORT,,}" != "auto" ]; then
        if ! [[ "$PORT" =~ ^[0-9]+$ ]] || [ "$PORT" -lt 1 ] || [ "$PORT" -gt 65535 ]; then
            die "Invalid port: $PORT (1-65535 or auto)"
        fi
    elif [ "${PORT,,}" = "auto" ]; then
        PORT="auto"
    fi
    if ! [[ "$CONNECT_PORT" =~ ^[0-9]+$ ]] || [ "$CONNECT_PORT" -lt 1 ] || [ "$CONNECT_PORT" -gt 65535 ]; then
        die "Invalid connect port: $CONNECT_PORT (1-65535)"
    fi
    [ -n "$BIND_ADDR" ] || die "--bind cannot be empty"
    if [ "$DO_ADB" != "" ] && [ "$DO_ADB" != "0" ] && [ "$DO_ADB" != "1" ]; then
        die "Invalid --adb value: $DO_ADB"
    fi
    if [ -n "$FROM_DEVICE_PKG" ] && [[ ! "$FROM_DEVICE_PKG" =~ ^[A-Za-z][A-Za-z0-9_.]*$ ]]; then
        die "Invalid package name for --from-device: $FROM_DEVICE_PKG"
    fi
    # targets
    local t has_elf=0 has_auto=0
    for t in "${TARGETS[@]}"; do
        case "$t" in
            launcher|application|provider) ;;
            elf) has_elf=1 ;;
            auto) has_auto=1 ;;
            *) die "Invalid target: $t (launcher|application|provider|both|auto|elf)" ;;
        esac
    done
    if [ "$has_elf" = 1 ] && [ ${#TARGETS[@]} -gt 1 ]; then
        die "--target elf cannot be combined with Java targets"
    fi
    if [ "$has_auto" = 1 ] && [ ${#TARGETS[@]} -gt 1 ]; then
        die "--target auto cannot be combined with other targets"
    fi
    local abi
    for abi in "${ABIS_SEL[@]}"; do
        case "$abi" in
            arm64-v8a|armeabi-v7a|x86_64|x86) ;;
            *) die "Unsupported ABI in selection: $abi (arm64-v8a|armeabi-v7a|x86_64|x86)" ;;
        esac
    done
}

# ------------------------------------------------------- input / tool setup
select_apk() {
    shopt -s nullglob nocaseglob
    local files=( *.apk *.xapk *.apks *.apkm )
    shopt -u nullglob nocaseglob
    local list=() f
    for f in "${files[@]}"; do
        case "$f" in
            *-frida-listen.*|*-frida-script.*) continue ;;
        esac
        [ -f "$f" ] && list+=("$f")
    done
    if [ ${#list[@]} -eq 0 ]; then
        die "No .apk / .xapk / .apks / .apkm files found in $PWD"
    fi
    printf '\n%sAPKs / bundles in %s:%s\n' "$C_BOLD" "$PWD" "$C_RESET" >&2
    local i=1
    for f in "${list[@]}"; do
        printf '  %2d) %s\n' "$i" "$f" >&2
        i=$((i + 1))
    done
    printf '   0) enter a path manually\n' >&2
    local choice p
    while true; do
        read -r -p "Select the APK to inject [1-${#list[@]}]: " choice || die "No input"
        choice="${choice//[[:space:]]/}"
        if [ "$choice" = "0" ]; then
            read -r -e -p "Path to APK: " p || die "No input"
            p="${p/#\~/$HOME}"
            if [ -f "$p" ]; then
                APK_PATH="$(cd "$(dirname "$p")" && pwd)/$(basename "$p")"
                break
            fi
            warn "File not found: $p"
            continue
        fi
        if [[ "$choice" =~ ^[0-9]+$ ]] && [ "$choice" -ge 1 ] && [ "$choice" -le ${#list[@]} ]; then
            APK_PATH="$PWD/${list[$((choice - 1))]}"
            break
        fi
        warn "Invalid selection: $choice"
    done
    ok "APK: $APK_PATH"
}

resolve_bundletool() {
    if [ -n "$BUNDLETOOL_PATH" ]; then
        BUNDLETOOL_PATH="${BUNDLETOOL_PATH/#\~/$HOME}"
        [ -f "$BUNDLETOOL_PATH" ] || die "bundletool not found: $BUNDLETOOL_PATH"
        return 0
    fi
    local bt
    bt=$(command -v bundletool 2>/dev/null || true)
    if [ -n "$bt" ]; then
        BUNDLETOOL_PATH="$bt"
        return 0
    fi
    bt=$(find "$PWD" "$CACHE_DIR" -maxdepth 1 -type f -iname 'bundletool*.jar' 2>/dev/null | sort -V | tail -n 1 || true)
    if [ -n "$bt" ]; then
        BUNDLETOOL_PATH="$bt"
        return 0
    fi
    return 1
}

verify_sha256_file() {
    local file="$1" expected="$2" label="$3"
    [ -n "$expected" ] || return 0
    local actual
    actual=$(sha256sum "$file" | awk '{print $1}')
    if [ "${actual,,}" != "${expected,,}" ]; then
        die "SHA-256 verification failed for $label: expected $expected, got $actual"
    fi
    ok "SHA-256 verified for $label: $actual"
}

resolve_apktool() {
    local pinned="${APKTOOL_VERSION#v}"
    if [ -n "$pinned" ]; then
        local exact_name="apktool_${pinned}.jar"
        if [ -f "$PWD/$exact_name" ]; then
            APKTOOL_JAR="$PWD/$exact_name"
            APKTOOL=(java -jar "$APKTOOL_JAR")
            APKTOOL_SOURCE="local pinned: $APKTOOL_JAR"
            ok "Using pinned apktool: $APKTOOL_JAR"
            return 0
        fi
        if [ -f "$CACHE_DIR/$exact_name" ]; then
            local cp_to="$PWD/$exact_name"
            ln -f "$CACHE_DIR/$exact_name" "$cp_to" 2>/dev/null || cp -f "$CACHE_DIR/$exact_name" "$cp_to" 2>/dev/null || true
            if [ -f "$cp_to" ]; then APKTOOL_JAR="$cp_to"; else APKTOOL_JAR="$CACHE_DIR/$exact_name"; fi
            APKTOOL=(java -jar "$APKTOOL_JAR")
            APKTOOL_SOURCE="cached pinned: $APKTOOL_JAR"
            ok "Using cached pinned apktool: $(basename "$APKTOOL_JAR")"
            return 0
        fi
        if [ "$OFFLINE" = 1 ]; then
            die "--offline set and pinned $exact_name was not found in $PWD or $CACHE_DIR"
        fi
    else
        APKTOOL_JAR=$(find "$PWD" -maxdepth 1 -type f -iname 'apktool*.jar' 2>/dev/null | sort -V | tail -n 1 || true)
        if [ -n "$APKTOOL_JAR" ]; then
            APKTOOL=(java -jar "$APKTOOL_JAR")
            APKTOOL_SOURCE="local file: $APKTOOL_JAR"
            ok "Using apktool: $APKTOOL_JAR"
            return 0
        fi

        local cached
        cached=$(find "$CACHE_DIR" -maxdepth 1 -type f -iname 'apktool_*.jar' 2>/dev/null | sort -V | tail -n 1 || true)
        if [ -n "$cached" ]; then
            local cp_to="$PWD/$(basename "$cached")"
            ln -f "$cached" "$cp_to" 2>/dev/null || cp -f "$cached" "$cp_to" 2>/dev/null || true
            if [ -f "$cp_to" ]; then
                APKTOOL_JAR="$cp_to"
            else
                APKTOOL_JAR="$cached"
            fi
            APKTOOL=(java -jar "$APKTOOL_JAR")
            APKTOOL_SOURCE="cache: $APKTOOL_JAR"
            ok "Using cached apktool: $(basename "$APKTOOL_JAR")"
            return 0
        fi
        if [ "$OFFLINE" = 1 ]; then
            die "--offline set and no apktool*.jar found in $PWD or $CACHE_DIR"
        fi
    fi

    # No matching apktool*.jar in the current folder or cache -> fetch from
    # https://bitbucket.org/iBotPeaches/apktool/downloads/ (a distro `apktool` in
    # PATH is intentionally NOT used: it is often outdated).
    info "Fetching apktool metadata from bitbucket.org/iBotPeaches/apktool/downloads ..."
    local api="https://api.bitbucket.org/2.0/repositories/iBotPeaches/apktool/downloads?pagelen=100"
    if ! curl -fsSL --max-time 60 -H "User-Agent: frida-apk-injector" "$api" -o "$WORK/bb_apktool.json"; then
        die "Could not query the Bitbucket downloads API for apktool. Download apktool manually from https://bitbucket.org/iBotPeaches/apktool/downloads/ and put apktool_*.jar in $PWD"
    fi
    local meta url name api_sha=""
    meta=$(python3 - "$WORK/bb_apktool.json" "$pinned" <<'PY'
import json, re, sys
data = json.load(open(sys.argv[1], encoding='utf-8'))
pinned = sys.argv[2]
best = None
for item in data.get('values', []):
    name = item.get('name', '')
    m = re.match(r'^apktool_(\d+)\.(\d+)\.(\d+)\.jar$', name)
    if not m:
        continue
    if pinned and name != ('apktool_%s.jar' % pinned):
        continue
    key = tuple(int(x) for x in m.groups())
    href = item.get('links', {}).get('self', {}).get('href')
    sha = ''
    for k in ('sha256', 'hash'):
        v = item.get(k)
        if isinstance(v, str) and re.fullmatch(r'[0-9a-fA-F]{64}', v):
            sha = v.lower()
            break
    if href and (best is None or key > best[0]):
        best = (key, name, href, sha)
if best is None:
    sys.exit(1)
print('%s\t%s\t%s' % (best[1], best[2], best[3]))
PY
) || die "Could not find ${pinned:+apktool_${pinned}.jar }download URL in Bitbucket API response"
    IFS=$'\t' read -r name url api_sha <<< "$meta"
    info "Downloading $name ..."
    if ! curl -fsSL --retry 3 --max-time 600 -H "User-Agent: frida-apk-injector" "$url" -o "$PWD/$name"; then
        rm -f "$PWD/$name"
        die "apktool download failed. Download it manually from https://bitbucket.org/iBotPeaches/apktool/downloads/"
    fi
    if [ "$(head -c 2 "$PWD/$name" | od -An -tx1 | tr -d ' \n')" != "504b" ] || ! unzip -tqq "$PWD/$name" >/dev/null 2>&1; then
        rm -f "$PWD/$name"
        die "Downloaded apktool file failed JAR/zip integrity check"
    fi
    if [ -n "$APKTOOL_SHA256" ]; then
        if ! (verify_sha256_file "$PWD/$name" "$APKTOOL_SHA256" "$name"); then
            rm -f "$PWD/$name"
            exit 1
        fi
    elif [ -n "$api_sha" ]; then
        verify_sha256_file "$PWD/$name" "$api_sha" "$name"
    else
        warn "Bitbucket API did not supply a SHA-256 for $name (zip integrity passed; use --apktool-sha256 to pin)"
    fi
    cp -f "$PWD/$name" "$CACHE_DIR/$name" 2>/dev/null || true
    APKTOOL_JAR="$PWD/$name"
    APKTOOL=(java -jar "$APKTOOL_JAR")
    APKTOOL_SOURCE="downloaded from Bitbucket: $APKTOOL_JAR"
    ok "Downloaded apktool: $APKTOOL_JAR"
}

# ------------------------------------------------------------ gadget source
select_gadget() {
    shopt -s nullglob nocaseglob
    local files=( *gadget*.so )
    shopt -u nullglob nocaseglob
    local list=() f
    local ranked=()
    for f in "${files[@]}"; do
        case "$f" in
            *.config.so|*.script.so) continue ;;
        esac
        local rank=9 gab
        gab=$(detect_gadget_abi "$f" || true)
        case "$gab" in
            arm64-v8a) rank=1 ;;
            armeabi-v7a) rank=2 ;;
            x86_64) rank=3 ;;
            x86) rank=4 ;;
        esac
        ranked+=("${rank}"$'\t'"${f}")
    done
    if [ ${#ranked[@]} -gt 0 ]; then
        mapfile -t list < <(printf '%s\n' "${ranked[@]}" | sort -t$'\t' -k1,1n -k2,2 | cut -f2-)
    fi

    if [ ${#list[@]} -eq 0 ]; then
        printf '\nNo Frida Gadget .so file found in %s\n' "$PWD" >&2
        if [ "$ASSUME_YES" = 0 ] && ask_yn "Download the latest Frida Gadget from GitHub (frida/frida releases)?" Y; then
            GADGET_DOWNLOAD=1
            GADGET_SOURCE="download"
            return 0
        fi
        die "No gadget selected"
    fi

    printf '\n%sFrida Gadget files in %s:%s\n' "$C_BOLD" "$PWD" "$C_RESET" >&2
    local i=1 abi
    for f in "${list[@]}"; do
        abi=$(detect_gadget_abi "$f" || true)
        printf '  %2d) %s%s\n' "$i" "$f" "${abi:+  [$abi]}" >&2
        i=$((i + 1))
    done
    local dl_idx=$(( ${#list[@]} + 1 ))
    printf '  %2d) Download the latest Frida Gadget from GitHub (frida/frida releases)\n' "$dl_idx" >&2

    local choice
    while true; do
        read -r -p "Select the gadget [1-${dl_idx}]: " choice || die "No input"
        choice="${choice//[[:space:]]/}"
        if [[ "$choice" =~ ^[0-9]+$ ]]; then
            if [ "$choice" -ge 1 ] && [ "$choice" -le ${#list[@]} ]; then
                local chosen="${list[$((choice - 1))]}"
                local cabi
                cabi=$(detect_gadget_abi "$chosen" || true)
                if [ -z "$cabi" ]; then
                    warn "Could not detect the ABI of $chosen."
                    local pick
                    read_answer "ABI of this gadget (arm64-v8a / armeabi-v7a / x86_64 / x86)" "arm64-v8a"
                    cabi="$REPLY"
                fi
                case "$cabi" in
                    arm64-v8a|armeabi-v7a|x86_64|x86) ;;
                    *) die "Unsupported ABI: $cabi" ;;
                esac
                GADGET_FILES=("$PWD/$chosen")
                GADGET_ABIS=("$cabi")
                GADGET_PATH="$PWD/$chosen"
                GADGET_SOURCE="local"
                ok "Using existing gadget: $chosen [$cabi]"
                return 0
            fi
            if [ "$choice" -eq "$dl_idx" ]; then
                GADGET_DOWNLOAD=1
                GADGET_SOURCE="download"
                return 0
            fi
        fi
        warn "Invalid selection: $choice"
    done
}

resolve_gadget_source() {
    if [ -n "$GADGET_PATH" ]; then
        [ -f "$GADGET_PATH" ] || die "Gadget not found: $GADGET_PATH"
        GADGET_PATH="$(cd "$(dirname "$GADGET_PATH")" && pwd)/$(basename "$GADGET_PATH")"
        local abi
        abi=$(detect_gadget_abi "$GADGET_PATH" || true)
        if [ -z "$abi" ]; then
            if [ "$ASSUME_YES" = 1 ]; then
                die "Could not detect the ABI of $GADGET_PATH (pass a valid gadget .so)"
            fi
            warn "Could not detect the ABI of $GADGET_PATH"
            read_answer "ABI of this gadget (arm64-v8a / armeabi-v7a / x86_64 / x86)" "arm64-v8a"
            abi="$REPLY"
        fi
        case "$abi" in
            arm64-v8a|armeabi-v7a|x86_64|x86) ;;
            *) die "Unsupported gadget ABI: $abi" ;;
        esac
        GADGET_FILES=("$GADGET_PATH")
        GADGET_ABIS=("$abi")
        GADGET_SOURCE="local"
        ok "Using gadget: $GADGET_PATH [$abi]"
        return 0
    fi
    if [ -n "$FRIDA_VERSION" ]; then
        GADGET_SOURCE="download"
        GADGET_DOWNLOAD=1
        ok "Frida Gadget will be downloaded (version ${FRIDA_VERSION#v})"
        return 0
    fi
    if [ "$ASSUME_YES" = 1 ]; then
        GADGET_SOURCE="download"
        GADGET_DOWNLOAD=1
        return 0
    fi
    select_gadget
}

_record_gh_asset_digests() {
    local rjson="$1"
    [ -f "$rjson" ] || return 0
    local line abi digest
    while IFS=$'\t' read -r abi digest; do
        [ -n "$abi" ] && [ -n "$digest" ] && GADGET_ASSET_SHA256[$abi]="$digest"
    done < <(python3 - "$rjson" <<'PY' 2>/dev/null || true
import json, re, sys
tag_to_abi = {'arm64': 'arm64-v8a', 'arm': 'armeabi-v7a', 'x86_64': 'x86_64', 'x86': 'x86'}
data = json.load(open(sys.argv[1], encoding='utf-8'))
for a in data.get('assets', []):
    name = a.get('name', '')
    m = re.match(r'^frida-gadget-[^-]+-android-(arm64|arm|x86_64|x86)\.so\.xz$', name)
    if not m:
        continue
    dig = a.get('digest') or ''
    if dig.startswith('sha256:') and re.fullmatch(r'[0-9a-fA-F]{64}', dig[7:]):
        print('%s\t%s' % (tag_to_abi[m.group(1)], dig[7:].lower()))
PY
)
}

resolve_frida_version() {
    if [ "$OFFLINE" = 1 ]; then
        if [ -n "$FRIDA_VERSION" ]; then
            FRIDA_VERSION="${FRIDA_VERSION#v}"
            return 0
        fi
        local best
        best=$(find "$CACHE_DIR/gadgets" "$PWD" -maxdepth 1 -type f -name 'frida-gadget-*-android-*.so' 2>/dev/null \
            | sed -n 's|.*/frida-gadget-\([0-9][0-9.]*\)-android-.*\.so$|\1|p' | sort -V | tail -n 1 || true)
        if [ -z "$best" ]; then
            die "--offline set and no cached Frida Gadget found in $CACHE_DIR/gadgets or $PWD (pass --gadget FILE)"
        fi
        FRIDA_VERSION="$best"
        ok "Offline mode: using cached Frida Gadget version $FRIDA_VERSION"
        return 0
    fi
    local rjson="$WORK/gh_release.json" ver=""
    local curl_args=(-fsSL --max-time 60 -H "User-Agent: frida-apk-injector" -H "Accept: application/vnd.github+json")
    if [ -n "${GITHUB_TOKEN:-}" ]; then
        curl_args+=(-H "Authorization: Bearer $GITHUB_TOKEN")
    fi
    if [ -n "$FRIDA_VERSION" ]; then
        FRIDA_VERSION="${FRIDA_VERSION#v}"
        if curl "${curl_args[@]}" "https://api.github.com/repos/frida/frida/releases/tags/${FRIDA_VERSION}" -o "$rjson" 2>/dev/null; then
            _record_gh_asset_digests "$rjson"
        fi
        return 0
    fi
    local ans="latest"
    if [ "$ASSUME_YES" = 0 ]; then
        read_answer "Frida Gadget version to download ('latest' = newest GitHub release)" "latest"
        ans="$REPLY"
    fi
    if [ -n "$ans" ] && [ "${ans,,}" != "latest" ]; then
        FRIDA_VERSION="${ans#v}"
        if curl "${curl_args[@]}" "https://api.github.com/repos/frida/frida/releases/tags/${FRIDA_VERSION}" -o "$rjson" 2>/dev/null; then
            _record_gh_asset_digests "$rjson"
        fi
        GADGET_DOWNLOAD=1
        ok "Pinned Frida Gadget version: $FRIDA_VERSION"
        return 0
    fi
    if curl "${curl_args[@]}" "https://api.github.com/repos/frida/frida/releases/latest" -o "$rjson" 2>/dev/null; then
        ver=$(python3 - "$rjson" <<'PY' 2>/dev/null || true
import json, sys
print(json.load(open(sys.argv[1], encoding='utf-8')).get('tag_name', ''))
PY
)
        _record_gh_asset_digests "$rjson"
    fi
    if [ -z "$ver" ]; then
        warn "Could not query the GitHub API for the latest Frida release."
        if [ "$ASSUME_YES" = 1 ]; then
            ver="17.32.3"
        else
            read_answer "Frida version to download" "17.32.3"
            ver="$REPLY"
        fi
    fi
    FRIDA_VERSION="${ver#v}"
    [ -n "$FRIDA_VERSION" ] || die "No Frida version given"
    GADGET_DOWNLOAD=1
    ok "Frida Gadget version: $FRIDA_VERSION"
}

ensure_gadget_file() {
    local abi="$1" atag fname cached url tmp
    if [ -n "${GADGET_BY_ABI[$abi]:-}" ] && [ -f "${GADGET_BY_ABI[$abi]}" ]; then
        return 0
    fi
    atag="${ABI_TO_FRIDA_TAG[$abi]:-}"
    [ -n "$atag" ] || die "No Frida Gadget build available for ABI $abi"
    fname="frida-gadget-${FRIDA_VERSION}-android-${atag}.so"
    if [ -f "$PWD/$fname" ]; then
        GADGET_BY_ABI[$abi]="$PWD/$fname"
        info "Using existing $fname"
        return 0
    fi
    cached="$CACHE_DIR/gadgets/$fname"
    if [ -f "$cached" ]; then
        ln -f "$cached" "$PWD/$fname" 2>/dev/null || cp -f "$cached" "$PWD/$fname"
        GADGET_BY_ABI[$abi]="$PWD/$fname"
        ok "Using cached gadget: $fname [$abi]"
        return 0
    fi
    if [ "$OFFLINE" = 1 ]; then
        die "--offline set and $fname is not cached in $CACHE_DIR/gadgets or present in $PWD"
    fi
    url="https://github.com/frida/frida/releases/download/${FRIDA_VERSION}/frida-gadget-${FRIDA_VERSION}-android-${atag}.so.xz"
    tmp="$WORK/dl-${atag}.so.xz"
    info "Downloading $fname ..."
    local curl_args=(-fsSL --retry 3 --max-time 600 -H "User-Agent: frida-apk-injector")
    if [ -n "${GITHUB_TOKEN:-}" ]; then
        curl_args+=(-H "Authorization: Bearer $GITHUB_TOKEN")
    fi
    if ! curl "${curl_args[@]}" "$url" -o "$tmp"; then
        rm -f "$tmp"
        die "Gadget download failed for $abi ($url)"
    fi
    if ! xz -t "$tmp" >/dev/null 2>&1; then
        rm -f "$tmp"
        die "Downloaded gadget archive failed xz integrity check for $fname"
    fi
    local api_dig="${GADGET_ASSET_SHA256[$abi]:-}"
    if [ -n "$api_dig" ]; then
        verify_sha256_file "$tmp" "$api_dig" "$fname.xz"
    elif [ -z "$GADGET_SHA256" ]; then
        warn "GitHub API did not supply a SHA-256 digest for $fname.xz (xz integrity passed; use --gadget-sha256 to pin)"
    fi
    if ! xz -dc "$tmp" > "$PWD/$fname"; then
        rm -f "$tmp" "$PWD/$fname"
        die "xz decompression failed for $fname"
    fi
    if [ -n "$GADGET_SHA256" ]; then
        local xz_sha so_sha
        xz_sha=$(sha256sum "$tmp" | awk '{print $1}')
        so_sha=$(sha256sum "$PWD/$fname" | awk '{print $1}')
        if [ "$xz_sha" != "$GADGET_SHA256" ] && [ "$so_sha" != "$GADGET_SHA256" ]; then
            rm -f "$tmp" "$PWD/$fname"
            die "SHA-256 verification failed for $fname (expected $GADGET_SHA256, got xz=$xz_sha so=$so_sha)"
        fi
        ok "SHA-256 verified for $fname"
    fi
    rm -f "$tmp"
    chmod +r "$PWD/$fname"
    mkdir -p "$CACHE_DIR/gadgets" 2>/dev/null || true
    cp -f "$PWD/$fname" "$cached" 2>/dev/null || true
    GADGET_BY_ABI[$abi]="$PWD/$fname"
    ok "Downloaded gadget: $fname [$abi]"
}

# ------------------------------------------------------------- scripts menu
# Adds a script unless an identical file (same SHA-256) is already selected.
_js_add() {
    local p="$1" x sha_new sha_old
    sha_new=$(sha256sum "$p" | awk '{print $1}')
    for x in "${JS_FILES[@]}"; do
        sha_old=$(sha256sum "$x" | awk '{print $1}')
        if [ "$sha_old" = "$sha_new" ]; then
            info "Skipping duplicate script (same SHA-256): $p"
            return 1
        fi
    done
    JS_FILES+=("$p")
    return 0
}

dedupe_js_files() {
    local -a kept=()
    local f x sha_f sha_x dup
    for f in "${JS_FILES[@]}"; do
        sha_f=$(sha256sum "$f" | awk '{print $1}')
        dup=0
        for x in "${kept[@]}"; do
            sha_x=$(sha256sum "$x" | awk '{print $1}')
            if [ "$sha_x" = "$sha_f" ]; then
                info "Removing duplicate script (same SHA-256): $f"
                dup=1
                break
            fi
        done
        [ "$dup" = 0 ] && kept+=("$f")
    done
    JS_FILES=("${kept[@]}")
}

build_builtin_ssl_js() {
    cat > "$BUILTIN_SSL_JS" <<'JS'
/* Built-in SSL unpinning payload (Java TrustManagers/OkHttp + best-effort native BoringSSL hooks). */
(function () {
  'use strict';
  function log(m) { try { console.log('[ssl-unpin] ' + m); } catch (e) {} }
  if (typeof Java === 'undefined') { log('Java bridge not available'); return; }

  Java.perform(function () {
    // --- Conscrypt / platform trust managers
    try {
      var TMI = Java.use('com.android.org.conscrypt.TrustManagerImpl');
      ['checkTrustedRecursive', 'checkTrusted'].forEach(function (m) {
        try {
          TMI[m].overloads.forEach(function (ov) {
            ov.implementation = function () {
              log('TrustManagerImpl.' + m + '() bypassed');
              return Java.use('java.util.ArrayList').$new();
            };
          });
        } catch (e) {}
      });
      ['checkServerTrusted', 'verifyChain'].forEach(function (m) {
        try {
          TMI[m].overloads.forEach(function (ov) {
            ov.implementation = function () {
              log('TrustManagerImpl.' + m + '() bypassed');
            };
          });
        } catch (e) {}
      });
    } catch (e) {}
    try {
      var SunTMI = Java.use('sun.security.ssl.X509TrustManagerImpl');
      SunTMI.checkServerTrusted.overloads.forEach(function (ov) {
        ov.implementation = function () {
          log('sun.security.ssl.X509TrustManagerImpl.checkServerTrusted() bypassed');
        };
      });
    } catch (e) {}

    // --- OkHttp CertificatePinner
    try {
      var Pinner = Java.use('okhttp3.CertificatePinner');
      Pinner.check.overloads.forEach(function (ov) {
        ov.implementation = function () {
          log('OkHttp CertificatePinner.check() bypassed');
        };
      });
    } catch (e) {}

    // --- Force a trust-all TrustManager into every 3-arg SSLContext.init()
    try {
      var X509TM = Java.use('javax.net.ssl.X509TrustManager');
      var TrustAll = Java.registerClass({
        name: 'com.fgi.TrustAllManager',
        implements: [X509TM],
        methods: {
          checkClientTrusted: function () {},
          checkServerTrusted: function () {},
          getAcceptedIssuers: function () { return []; }
        }
      });
      var SSLContext = Java.use('javax.net.ssl.SSLContext');
      SSLContext.init.overloads.forEach(function (ov) {
        if (ov.argumentTypes.length !== 3) { return; }
        try {
          ov.implementation = function (km, tm, sr) {
            log('SSLContext.init() forced trust-all');
            var arr = Java.array('javax.net.ssl.TrustManager', [TrustAll.$new()]);
            return ov.call(this, km, arr, sr);
          };
        } catch (e) {}
      });
    } catch (e) {}

    // --- Best-effort native hooks (BoringSSL users such as Flutter/Dart)
    try {
      ['SSL_get_verify_result', 'X509_verify_cert'].forEach(function (sym) {
        Process.enumerateModules().forEach(function (m) {
          var addr = null;
          try { addr = Module.findExportByName(m.name, sym); } catch (e) {}
          if (!addr) { try { addr = m.findExportByName(sym); } catch (e) {} }
          if (!addr) { return; }
          try {
            if (sym === 'SSL_get_verify_result') {
              Interceptor.replace(addr, new NativeCallback(function (ssl) { return 0; }, 'long', ['pointer']));
            } else {
              Interceptor.replace(addr, new NativeCallback(function (ctx) { return 1; }, 'int', ['pointer']));
            }
            log('native ' + sym + ' hooked in ' + m.name);
          } catch (e) {}
        });
      });
    } catch (e) {}
  });
})();
JS
}

build_builtin_sig_js() {
    cat > "$BUILTIN_SIG_JS" <<'JS'
/* Built-in signature-check bypass: reports the APK's ORIGINAL signer certificate.
 * __ORIG_CERT_B64__ is replaced per APK with the real certificate when the payload is built. */
(function () {
  'use strict';
  function log(m) { try { console.log('[sig-bypass] ' + m); } catch (e) {} }
  var ORIG_B64 = '__ORIG_CERT_B64__';
  if (!ORIG_B64 || ORIG_B64.indexOf('__ORIG') === 0) {
    log('no original certificate embedded - nothing to do');
    return;
  }
  if (typeof Java === 'undefined') { log('Java bridge not available'); return; }

  Java.perform(function () {
    var origSig;
    try {
      var Base64 = Java.use('android.util.Base64');
      var Signature = Java.use('android.content.pm.Signature');
      origSig = Signature.$new(Base64.decode(ORIG_B64, 0));
    } catch (e) {
      log('failed to build Signature from the embedded cert: ' + e);
      return;
    }
    function sigArray() {
      return Java.array('android.content.pm.Signature', [origSig]);
    }

    // android.content.pm.SigningInfo (API 28+)
    try {
      var SI = Java.use('android.content.pm.SigningInfo');
      SI.getApkContentsSigners.implementation = function () { return sigArray(); };
      SI.getSigningCertificateHistory.implementation = function () { return sigArray(); };
      SI.hasMultipleSigners.implementation = function () { return false; };
      SI.hasPastSigningCertificates.implementation = function () { return false; };
      log('hooked SigningInfo');
    } catch (e) {}

    // PackageManager.getPackageInfo(...) -> replace the signatures / signingInfo
    try {
      var PM = Java.use('android.content.pm.PackageManager');
      PM.getPackageInfo.overloads.forEach(function (ov) {
        var pkgIdx = -1;
        try {
          if (ov.argumentTypes.length >= 1 && ov.argumentTypes[0].className === 'java.lang.String') { pkgIdx = 0; }
        } catch (e) {}
        if (pkgIdx < 0) { return; }
        try {
          ov.implementation = function () {
            var res = ov.apply(this, arguments);
            try { res.signatures.value = sigArray(); } catch (e1) {}
            try {
              var si = res.signingInfo;
              if (si && si.value) {
                var info = si.value;
                var details = info.getSigningDetails ? info.getSigningDetails() : null;
                if (details) {
                  try { details.signatures.value = sigArray(); } catch (e2) {}
                  try { details.pastSigningCertificates.value = sigArray(); } catch (e3) {}
                }
              }
            } catch (e4) {}
            return res;
          };
        } catch (e) {}
      });
      log('hooked PackageManager.getPackageInfo');
    } catch (e) {}

    // PackageManager.getPackageArchiveInfo(...)
    try {
      var PM2 = Java.use('android.content.pm.PackageManager');
      PM2.getPackageArchiveInfo.overloads.forEach(function (ov) {
        try {
          ov.implementation = function () {
            var res = ov.apply(this, arguments);
            try { res.signatures.value = sigArray(); } catch (e) {}
            return res;
          };
        } catch (e) {}
      });
    } catch (e) {}
  });
})();
JS
}

add_builtin_script() {
    local tok="$1"
    case "$tok" in
        generic|1)
            local g="" c
            for c in "$PWD/generic_root_frida_bypass.js" "$SCRIPT_DIR/generic_root_frida_bypass.js"; do
                if [ -f "$c" ]; then g="$c"; break; fi
            done
            if [ -z "$g" ]; then
                die "Built-in 'generic' needs generic_root_frida_bypass.js in $PWD or $SCRIPT_DIR (copy it there, or pass the path with --scripts)"
            fi
            _js_add "$g" || true
            ;;
        ssl|2)
            build_builtin_ssl_js
            _js_add "$BUILTIN_SSL_JS" || true
            ;;
        sig|3)
            build_builtin_sig_js
            _js_add "$BUILTIN_SIG_JS" || true
            ;;
        *)
            die "Unknown --builtin '$tok' (valid: generic, ssl, sig)"
            ;;
    esac
}

select_library_scripts() {
    printf '\n%sBuilt-in script library:%s\n' "$C_BOLD" "$C_RESET" >&2
    printf '  1) Generic root/Frida bypass  (uses generic_root_frida_bypass.js in this folder or next to the injector)\n' >&2
    printf '  2) SSL unpinning               (Java TrustManager/OkHttp + best-effort BoringSSL native hooks)\n' >&2
    printf '  3) Signature-check bypass      (reports the ORIGINAL signing certificate of each APK)\n' >&2
    printf '  0) none / back\n' >&2
    read_answer "Select built-in script(s) [numbers, e.g. 2 3]" ""
    local sel="${REPLY//,/ }" tok
    local -a toks=()
    read -r -a toks <<< "$sel" || true
    if [ ${#toks[@]} -eq 0 ]; then
        return 0
    fi
    for tok in "${toks[@]}"; do
        case "$tok" in
            1)
                local g="" c
                for c in "$PWD/generic_root_frida_bypass.js" "$SCRIPT_DIR/generic_root_frida_bypass.js"; do
                    if [ -f "$c" ]; then g="$c"; break; fi
                done
                if [ -n "$g" ]; then
                    if _js_add "$g"; then ok "Added generic root/Frida bypass: $g"; fi
                else
                    warn "generic_root_frida_bypass.js not found in $PWD or $SCRIPT_DIR - copy it there or add it with 0 (manual path)"
                fi
                ;;
            2)
                build_builtin_ssl_js
                if _js_add "$BUILTIN_SSL_JS"; then ok "Added built-in SSL unpinning script"; fi
                ;;
            3)
                build_builtin_sig_js
                if _js_add "$BUILTIN_SIG_JS"; then ok "Added built-in signature-check bypass (uses each APK's original cert)"; fi
                ;;
            0|"")
                ;;
            *)
                warn "Invalid selection: $tok"
                ;;
        esac
    done
    if [ ${#JS_FILES[@]} -gt 0 ]; then
        printf '\nScripts selected so far (%d):\n' "${#JS_FILES[@]}" >&2
        local n=1 f
        for f in "${JS_FILES[@]}"; do
            printf '  %d) %s\n' "$n" "$f" >&2
            n=$((n + 1))
        done
    fi
}

maybe_reorder_scripts() {
    if [ ${#JS_FILES[@]} -lt 2 ]; then
        return 0
    fi
    printf '\n%sScripts to embed (%d, in load order):%s\n' "$C_BOLD" "${#JS_FILES[@]}" "$C_RESET" >&2
    local n=1 f
    for f in "${JS_FILES[@]}"; do
        printf '  %d) %s\n' "$n" "$f" >&2
        n=$((n + 1))
    done
    if ! ask_yn "Keep this load order?" Y; then
        while true; do
            local -a toks=() new=()
            local order=""
            read -r -e -p "New order (numbers, e.g. 2 1 3): " order || die "No input"
            order="${order//,/ }"
            read -r -a toks <<< "$order" || true
            if [ ${#toks[@]} -ne ${#JS_FILES[@]} ]; then
                warn "Expected ${#JS_FILES[@]} numbers"
                continue
            fi
            local okperm=1 t idx
            local -a used=()
            for t in "${toks[@]}"; do
                if ! [[ "$t" =~ ^[0-9]+$ ]] || [ "$t" -lt 1 ] || [ "$t" -gt ${#JS_FILES[@]} ]; then
                    okperm=0; break
                fi
            done
            if [ "$okperm" = 1 ]; then
                local sorted
                sorted=$(printf '%s\n' "${toks[@]}" | sort -n | tr '\n' ' ')
                local expect=""
                for ((idx = 1; idx <= ${#JS_FILES[@]}; idx++)); do expect+="$idx "; done
                if [ "$sorted" != "$expect" ]; then okperm=0; fi
            fi
            if [ "$okperm" != 1 ]; then
                warn "Not a valid permutation of 1..${#JS_FILES[@]}"
                continue
            fi
            for t in "${toks[@]}"; do
                new+=("${JS_FILES[$((t - 1))]}")
            done
            JS_FILES=("${new[@]}")
            ok "Load order updated"
            break
        done
        printf '\n%sScripts to embed (%d, in load order):%s\n' "$C_BOLD" "${#JS_FILES[@]}" "$C_RESET" >&2
        n=1
        for f in "${JS_FILES[@]}"; do
            printf '  %d) %s\n' "$n" "$f" >&2
            n=$((n + 1))
        done
    fi
}

# Lists the .js files in the current folder and lets the user pick one or more
# (numbers separated by spaces/commas, 'a' = all, 0 = a manual path, 'l' = the
# built-in script library). Repeats until the user answers "no" to "Add another script?".
select_scripts() {
    shopt -s nullglob nocaseglob
    local files=( *.js )
    shopt -u nullglob nocaseglob
    local menu=() f
    for f in "${files[@]}"; do
        if [ -f "$f" ]; then
            menu+=("$f")
        fi
    done

    if [ ${#menu[@]} -eq 0 ]; then
        info "No .js files found in $PWD - you will be asked for a path or can use the built-in library"
    fi

    while true; do
        local sel=""
        if [ ${#menu[@]} -gt 0 ]; then
            printf '\n%sJS files in %s:%s\n' "$C_BOLD" "$PWD" "$C_RESET" >&2
            local i=1
            for f in "${menu[@]}"; do
                printf '  %2d) %s\n' "$i" "$f" >&2
                i=$((i + 1))
            done
            printf '   0) enter a path manually\n' >&2
            printf '   l) built-in script library (generic bypass / SSL unpinning / signature bypass)\n' >&2
            if [ ${#JS_FILES[@]} -eq 0 ]; then
                read_answer "Select the script(s) to embed [numbers, e.g. 1 3 or 1,3; 'a' = all; l = library]" ""
            else
                read_answer "Select more script(s) [numbers; 'a' = all; 0 = path; l = library]" ""
            fi
            sel="$REPLY"
        else
            printf '\n%sNo .js in this folder - options:%s\n' "$C_BOLD" "$C_RESET" >&2
            printf '   0) enter a path manually\n' >&2
            printf '   l) built-in script library (SSL unpinning / signature bypass)\n' >&2
            read_answer "Select [0 = path, l = built-in library]" "0"
            sel="$REPLY"
        fi

        local -a tokens=()
        local norm="${sel//,/ }"
        read -r -a tokens <<< "$norm" || true
        if [ ${#tokens[@]} -eq 0 ]; then
            if [ ${#menu[@]} -gt 0 ]; then
                warn "Nothing selected"
                continue
            fi
            tokens=( 0 )
        fi

        local bad=0 tok
        for tok in "${tokens[@]}"; do
            case "$tok" in
                a|A|all|ALL|0|l|L|lib|library)
                    ;;
                *[!0-9]*|'')
                    warn "Invalid selection: $tok"
                    bad=1
                    ;;
                *)
                    if [ $((10#$tok)) -lt 1 ] || [ $((10#$tok)) -gt ${#menu[@]} ]; then
                        warn "Selection out of range: $tok"
                        bad=1
                    fi
                    ;;
            esac
        done
        if [ "$bad" = "1" ]; then
            continue
        fi

        local added=0
        for tok in "${tokens[@]}"; do
            case "$tok" in
                a|A|all|ALL)
                    for f in "${menu[@]}"; do
                        if _js_add "$PWD/$f"; then added=$((added + 1)); fi
                    done
                    ;;
                0)
                    local p
                    while true; do
                        read -r -e -p "Path to the .js file: " p || die "No input"
                        p="${p/#\~/$HOME}"
                        if [ -f "$p" ]; then
                            break
                        fi
                        warn "File not found: $p"
                    done
                    if _js_add "$(cd "$(dirname "$p")" && pwd)/$(basename "$p")"; then
                        added=$((added + 1))
                    fi
                    ;;
                l|L|lib|library)
                    local before=${#JS_FILES[@]}
                    select_library_scripts
                    added=$((added + ${#JS_FILES[@]} - before))
                    ;;
                *)
                    local idx=$((10#$tok))
                    if _js_add "$PWD/${menu[$((idx - 1))]}"; then
                        added=$((added + 1))
                    fi
                    ;;
            esac
        done
        if [ "$added" -eq 0 ]; then
            warn "No new script was added"
        fi

        if ! ask_yn "Add another script?" N; then
            break
        fi
    done

    if [ ${#JS_FILES[@]} -eq 0 ]; then
        die "No scripts selected"
    fi

    maybe_reorder_scripts
}

# ------------------------------------------------------------- mode select
select_mode() {
    if [ -n "$MODE" ]; then
        ok "Mode: $MODE"
        return 0
    fi
    if [ "$ASSUME_YES" = 1 ]; then
        MODE="listen"
        return 0
    fi
    while true; do
        printf '\n%sInjection mode:%s\n' "$C_BOLD" "$C_RESET" >&2
        printf '  1) normal - Gadget listens on 127.0.0.1:<port> with on_load=wait; the app pauses at\n' >&2
        printf '              startup until you attach with: frida -H 127.0.0.1:<port> -n Gadget -l x.js\n' >&2
        printf '  2) script - lists the .js files in this folder, lets you choose one or more, and embeds\n' >&2
        printf '              them; Gadget loads them automatically at startup\n' >&2
        read_answer "Select mode" "1"
        case "$REPLY" in
            2|script|s|S)
                MODE="script"
                ok "Script mode"
                return 0
                ;;
            1|normal|n|N|listen|"")
                MODE="listen"
                if [ "$INTERACTION" = "connect" ]; then
                    ok "Normal (connect-back) mode"
                    return 0
                fi
                while true; do
                    read_answer "Gadget listen port (or 'auto' for a random high port)" "${PORT:-27043}"
                    if [ "${REPLY,,}" = "auto" ]; then
                        PORT="auto"
                        break
                    fi
                    if [[ "$REPLY" =~ ^[0-9]+$ ]] && [ "$REPLY" -ge 1 ] && [ "$REPLY" -le 65535 ]; then
                        PORT="$REPLY"
                        break
                    fi
                    warn "Invalid port: $REPLY"
                done
                ok "Normal (listen + wait) mode: 127.0.0.1:${PORT}"
                return 0
                ;;
            *)
                warn "Invalid selection: $REPLY"
                ;;
        esac
    done
}

# ---------------------------------------------------------- advanced menu
resolve_port_final() {
    PORT_FINAL=""
    if [ "$INTERACTION" != "listen" ]; then
        return 0
    fi
    if [ -z "$PORT" ]; then
        PORT="27043"
    fi
    if [ "$PORT" = "auto" ]; then
        local p
        while true; do
            p=$(( (RANDOM % 31000) + 30000 ))
            if [ "$p" != "27042" ] && [ "$p" != "27043" ]; then
                break
            fi
        done
        PORT_FINAL="$p"
        ok "Auto-selected listen port: $PORT_FINAL"
    else
        PORT_FINAL="$PORT"
    fi
}

_join_comma() {
    local IFS=,
    printf '%s' "$*"
}

adv_state_stealth() {
    local st=""
    [ "$STEALTH_MODE" = 1 ] && st=", stealth"
    if [ "$INTERACTION" = "connect" ]; then
        printf 'lib=%s, connect %s:%s, on_load=%s%s' "$LIB_NAME" "${CONNECT_HOST:-<host>}" "$CONNECT_PORT" "$ON_LOAD" "$st"
    elif [ "$INTERACTION" = "script-directory" ]; then
        printf 'lib=%s, script-dir=%s%s%s' "$LIB_NAME" "${SCRIPT_DIR_REMOTE:-<path>}" "${ON_CHANGE:+, on_change=$ON_CHANGE}" "$st"
    else
        printf 'lib=%s, listen %s:%s, on_load=%s%s' "$LIB_NAME" "$BIND_ADDR" "${PORT_FINAL:-${PORT:-27043}}" "$ON_LOAD" "$st"
    fi
}

adv_state_targets() {
    if [ ${#TARGETS[@]} -eq 0 ]; then
        printf 'launcher <clinit> (default)'
        return 0
    fi
    case "${TARGETS[*]}" in
        "auto") printf 'auto (launcher if present, else application)' ;;
        "application provider"|"provider application") printf 'application + provider' ;;
        "elf") printf 'ELF DT_NEEDED via patchelf%s' "${ELF_TARGET:+ ($ELF_TARGET)}" ;;
        *) printf '%s' "${TARGETS[*]}" ;;
    esac
}

adv_state_abis() {
    local abis="all APK ABIs"
    if [ ${#ABIS_SEL[@]} -gt 0 ]; then abis=$(_join_comma "${ABIS_SEL[@]}"); fi
    printf 'ABIs=%s, compress=%s' "$abis" "$COMPRESS_MODE"
}

adv_state_flags() {
    local s=""
    [ "$DEBUGGABLE" = 1 ] && s+="debuggable "
    [ "$CLEARTEXT" = 1 ] && s+="cleartext "
    [ "$USERCERT" = 1 ] && s+="user-CA "
    if [ -z "$s" ]; then s="none"; else s="${s% }"; fi
    printf '%s' "$s"
}

adv_state_adb() {
    if [ "$DO_ADB" = 1 ]; then
        printf 'on%s' "${ADB_SERIAL:+ (serial $ADB_SERIAL)}"
    else
        printf 'off'
    fi
}

adv_group_stealth() {
    read_answer "Gadget library name (e.g. libfrida-gadget.so or libcore-helper.so)" "$LIB_NAME"
    if ! normalize_lib_name "$REPLY"; then
        warn "Invalid library name '$REPLY' - keeping $LIB_NAME"
    fi
    local cur_int=1
    [ "$INTERACTION" = connect ] && cur_int=2
    [ "$INTERACTION" = script-directory ] && cur_int=3
    read_answer "Interaction: 1) listen  2) connect (connect-back)  3) script-dir (live reload)" "$cur_int"
    if [ "$REPLY" = "3" ] || [ "${REPLY,,}" = "script-dir" ] || [ "${REPLY,,}" = "script-directory" ]; then
        INTERACTION="script-directory"
        read_answer "Remote script directory on device" "${SCRIPT_DIR_REMOTE:-/data/local/tmp/frida-scripts}"
        SCRIPT_DIR_REMOTE="$REPLY"
        read_answer "on_change: reload or ignore" "${ON_CHANGE:-reload}"
        case "${REPLY,,}" in
            reload|ignore) ON_CHANGE="${REPLY,,}" ;;
            *) warn "Invalid on_change '$REPLY' - keeping ${ON_CHANGE:-default}" ;;
        esac
    elif [ "$REPLY" = "2" ] || [ "${REPLY,,}" = connect ]; then
        INTERACTION="connect"
        read_answer "Host to connect back to (your IP / hostname)" "${CONNECT_HOST:-10.0.2.2}"
        CONNECT_HOST="$REPLY"
        while true; do
            read_answer "Connect-back port" "${CONNECT_PORT:-27042}"
            if [[ "$REPLY" =~ ^[0-9]+$ ]] && [ "$REPLY" -ge 1 ] && [ "$REPLY" -le 65535 ]; then
                CONNECT_PORT="$REPLY"
                break
            fi
            warn "Invalid port: $REPLY"
        done
    else
        INTERACTION="listen"
        read_answer "Listen address (127.0.0.1 = adb forward, 0.0.0.0 = all interfaces)" "$BIND_ADDR"
        BIND_ADDR="$REPLY"
        [ -n "$BIND_ADDR" ] || BIND_ADDR="127.0.0.1"
        while true; do
            read_answer "Listen port (1-65535, or 'auto' for a random high port)" "${PORT:-27043}"
            if [ "${REPLY,,}" = "auto" ]; then
                PORT="auto"
                break
            fi
            if [[ "$REPLY" =~ ^[0-9]+$ ]] && [ "$REPLY" -ge 1 ] && [ "$REPLY" -le 65535 ]; then
                PORT="$REPLY"
                break
            fi
            warn "Invalid port: $REPLY"
        done
    fi
    read_answer "on_load: wait (pause until a client attaches) or resume (run immediately)" "$ON_LOAD"
    case "${REPLY,,}" in
        wait|resume) ON_LOAD="${REPLY,,}" ;;
        *) warn "Invalid on_load '$REPLY' - keeping $ON_LOAD" ;;
    esac
    local sdef="N"
    [ "$STEALTH_MODE" = 1 ] && sdef="Y"
    if ask_yn "Enable --stealth harmless defaults for wrapper/provider/authority/NSC names?" "$sdef"; then
        STEALTH_MODE=1
    else
        STEALTH_MODE=0
    fi
    resolve_stealth_names
    ok "Stealth/gadget config: $(adv_state_stealth)"
}

adv_group_targets() {
    local def="6"
    case " ${TARGETS[*]} " in
        "  ") def="6" ;;
        " launcher ") def="1" ;;
        " application ") def="2" ;;
        " provider ") def="3" ;;
        " application provider "|" provider application ") def="4" ;;
        " elf ") def="5" ;;
        " auto ") def="6" ;;
        *) def="${TARGETS[*]}" ;;
    esac
    printf '\n%sInjection target%s\n' "$C_BOLD" "$C_RESET" >&2
    printf '  1) launcher <%s> (default)   2) wrapper Application class + manifest android:name\n' 'clinit' >&2
    printf '  3) ContentProvider           4) both (Application wrapper + ContentProvider)\n' >&2
    printf '  5) ELF DT_NEEDED (patchelf)  6) auto (launcher if present, else application)\n' >&2
    read_answer "Target(s) [1-6 or names; comma-separated, e.g. 1,3]" "$def"
    local -a old=("${TARGETS[@]}")
    parse_targets_value "$REPLY"
    local t bad=0 has_elf=0 has_auto=0
    for t in "${TARGETS[@]}"; do
        case "$t" in
            launcher|application|provider) ;;
            elf) has_elf=1 ;;
            auto) has_auto=1 ;;
            *) bad=1 ;;
        esac
    done
    if [ "$bad" = 1 ] || { [ "$has_elf" = 1 ] && [ ${#TARGETS[@]} -gt 1 ]; } || { [ "$has_auto" = 1 ] && [ ${#TARGETS[@]} -gt 1 ]; }; then
        warn "Invalid target selection - keeping previous"
        TARGETS=("${old[@]}")
        return 0
    fi
    if [ "$has_elf" = 1 ]; then
        read_answer "ELF library to patch with DT_NEEDED ('auto' = libflutter.so if present, else first .so)" "${ELF_TARGET:-auto}"
        if [ "${REPLY,,}" = "auto" ] || [ -z "$REPLY" ]; then
            ELF_TARGET=""
        else
            ELF_TARGET="$(basename "$REPLY")"
        fi
        read_answer "ELF backend (auto | patchelf | lief)" "$ELF_BACKEND"
        case "${REPLY,,}" in
            auto|patchelf|lief) ELF_BACKEND="${REPLY,,}" ;;
            *) warn "Invalid backend '$REPLY' - keeping $ELF_BACKEND" ;;
        esac
        local fdef="N"
        [ "$FAST_ELF" = 1 ] && fdef="Y"
        if ask_yn "Enable --fast-elf (skip apktool via direct ZIP + binary AXML patch)?" "$fdef"; then
            FAST_ELF=1
        else
            FAST_ELF=0
        fi
    fi
    ok "Injection target: $(adv_state_targets)"
}

adv_group_abis() {
    local i=1 a
    printf '\n%sABIs in %s (first APK):%s\n' "$C_BOLD" "$(basename "${APK_LIST[0]}")" "$C_RESET" >&2
    for a in "${APK_ABIS[@]}"; do
        printf '  %2d) %s\n' "$i" "$a" >&2
        i=$((i + 1))
    done
    local def="a"
    if [ ${#ABIS_SEL[@]} -gt 0 ]; then
        def=""
        for a in "${ABIS_SEL[@]}"; do
            local idx=""
            for i in "${!APK_ABIS[@]}"; do
                if [ "${APK_ABIS[$i]}" = "$a" ]; then idx=$((i + 1)); break; fi
            done
            def+="${idx:-$a} "
        done
        def="${def% }"
    fi
    read_answer "ABIs to inject [a = all, or numbers/names e.g. 1 or 1,2]" "$def"
    local -a toks=() new=()
    local norm="${REPLY//,/ }"
    read -r -a toks <<< "$norm" || true
    local bad=0 tok
    for tok in "${toks[@]}"; do
        case "${tok,,}" in
            a|all)
                ;;
            arm64-v8a|armeabi-v7a|x86_64|x86)
                new+=("$tok")
                ;;
            *[!0-9]*|'')
                bad=1
                ;;
            *)
                if [ $((10#$tok)) -ge 1 ] && [ $((10#$tok)) -le ${#APK_ABIS[@]} ]; then
                    new+=("${APK_ABIS[$((10#$tok - 1))]}")
                else
                    bad=1
                fi
                ;;
        esac
    done
    if [ "$bad" = 1 ]; then
        warn "Invalid ABI selection '$REPLY' - keeping previous"
    elif printf '%s\n' "${toks[@]}" | grep -Eqi '^(a|all)$'; then
        ABIS_SEL=()
    else
        ABIS_SEL=("${new[@]}")
    fi

    local cdef=1
    case "$COMPRESS_MODE" in gadget) cdef=2 ;; all) cdef=3 ;; esac
    read_answer "Compress native libs: 1) none (all stored, default)  2) gadget only  3) all .so" "$cdef"
    case "${REPLY,,}" in
        1|none|n) COMPRESS_MODE="none" ;;
        2|gadget|g) COMPRESS_MODE="gadget" ;;
        3|all|a) COMPRESS_MODE="all" ;;
        *) warn "Invalid choice '$REPLY' - keeping $COMPRESS_MODE" ;;
    esac
    read_answer "zipalign page alignment: auto (16 KB if supported) | 16 | 4" "$PAGE_ALIGN"
    case "${REPLY,,}" in
        auto|16|4) PAGE_ALIGN="${REPLY,,}" ;;
        *) warn "Invalid choice '$REPLY' - keeping $PAGE_ALIGN" ;;
    esac
    if [ "$PAGE_ALIGN" = "auto" ]; then
        if [ "$ZIPALIGN_HAS_P" = 1 ]; then PAGE_ALIGN_FINAL="16"; else PAGE_ALIGN_FINAL="4"; fi
    elif [ "$PAGE_ALIGN" = "16" ] && [ "$ZIPALIGN_HAS_P" = 1 ]; then
        PAGE_ALIGN_FINAL="16"
    else
        PAGE_ALIGN_FINAL="4"
    fi
    ok "ABIs/compression: $(adv_state_abis), page-align=${PAGE_ALIGN_FINAL} KB"
}

adv_group_flags() {
    local d="N"
    [ "$DEBUGGABLE" = 1 ] && d="Y"
    if ask_yn "Make the app debuggable (android:debuggable=\"true\")?" "$d"; then DEBUGGABLE=1; else DEBUGGABLE=0; fi
    d="N"; [ "$CLEARTEXT" = 1 ] && d="Y"
    if ask_yn "Allow cleartext traffic (android:usesCleartextTraffic=\"true\")?" "$d"; then CLEARTEXT=1; else CLEARTEXT=0; fi
    d="N"; [ "$USERCERT" = 1 ] && d="Y"
    if ask_yn "Trust user-installed CAs (networkSecurityConfig)?" "$d"; then USERCERT=1; else USERCERT=0; fi
    ok "Pentest manifest flags: $(adv_state_flags)"
}

adv_group_adb() {
    if [ -z "$ADB_BIN" ]; then
        warn "adb not found in PATH - device handoff is unavailable on this machine"
        DO_ADB=0
        return 0
    fi
    local devs
    devs=$("$ADB_BIN" devices 2>/dev/null | awk 'NR>1 && $2=="device" {print $1}' || true)
    if [ -z "$devs" ]; then
        warn "No adb device/emulator in 'device' state."
        "$ADB_BIN" devices 2>/dev/null >&2 || true
        if ask_yn "Enable adb handoff anyway (skipped if no device at build time)?" N; then
            DO_ADB=1
        else
            DO_ADB=0
        fi
        return 0
    fi
    printf '\nadb devices in state \"device\":\n' >&2
    local d dlist=() found
    mapfile -t dlist <<< "$devs"
    for d in "${dlist[@]}"; do printf '  - %s\n' "$d" >&2; done
    if [ -n "$ADB_SERIAL" ]; then
        found=0
        for d in "${dlist[@]}"; do [ "$d" = "$ADB_SERIAL" ] && found=1; done
        if [ "$found" != 1 ]; then
            warn "Serial '$ADB_SERIAL' is not connected."
            ADB_SERIAL=""
        fi
    fi
    if [ -z "$ADB_SERIAL" ] && [ ${#dlist[@]} -gt 1 ]; then
        read_answer "adb device serial to use" "${dlist[0]}"
        ADB_SERIAL="$REPLY"
    fi
    local def="N"
    [ "$DO_ADB" = 1 ] && def="Y"
    if ask_yn "Enable adb handoff (uninstall if signature differs, install, launch, forward)?" "$def"; then
        DO_ADB=1
    else
        DO_ADB=0
    fi
    ok "adb handoff: $(adv_state_adb)"
}

adv_group_library() {
    if [ "$MODE" != "script" ]; then
        if ask_yn "Built-in scripts are only embedded in script mode. Switch to script mode?" Y; then
            MODE="script"
        else
            return 0
        fi
    fi
    select_library_scripts
    ok "Scripts selected: ${#JS_FILES[@]}"
}

advanced_menu() {
    while true; do
        printf '\n%sAdvanced options (all optional - press Enter to continue with the current defaults):%s\n' "$C_BOLD" "$C_RESET" >&2
        printf '  1) Stealth & gadget config  [%s]\n' "$(adv_state_stealth)" >&2
        printf '  2) Injection target         [%s]\n' "$(adv_state_targets)" >&2
        printf '  3) ABIs & compression       [%s]\n' "$(adv_state_abis)" >&2
        printf '  4) Pentest manifest flags   [%s]\n' "$(adv_state_flags)" >&2
        printf '  5) adb device handoff       [%s]\n' "$(adv_state_adb)" >&2
        if [ "$MODE" = script ]; then
            printf '  6) Built-in script library  [%d script(s) selected]\n' "${#JS_FILES[@]}" >&2
        else
            printf '  6) Built-in script library  [script mode only - will offer to switch]\n' >&2
        fi
        printf '  c) Continue\n' >&2
        read_answer "Select an option to change" "c"
        case "${REPLY,,}" in
            1) adv_group_stealth ;;
            2) adv_group_targets ;;
            3) adv_group_abis ;;
            4) adv_group_flags ;;
            5) adv_group_adb ;;
            6) adv_group_library ;;
            c|continue|"") return 0 ;;
            *) warn "Invalid selection: $REPLY" ;;
        esac
    done
}

# -------------------------------------------------------------- plan summary
print_summary() {
    local mode_line abis_line target_line compress_line ks_line adb_line flags_line gadget_line scripts_line output_line
    if [ "$MODE" = "script" ]; then
        mode_line="script (auto-loads ${#JS_FILES[@]} script(s))"
    else
        mode_line="listen"
    fi
    if [ ${#ABIS_SEL[@]} -gt 0 ]; then abis_line=$(_join_comma "${ABIS_SEL[@]}"); else abis_line="all APK ABIs"; fi
    target_line=$(adv_state_targets)
    compress_line="$COMPRESS_MODE"
    if [ -n "$KS_PATH" ]; then
        ks_line="$KS_PATH${KS_ALIAS:+ (alias $KS_ALIAS)}"
    else
        ks_line="(choose after confirmation)"
    fi
    adb_line=$(adv_state_adb)
    flags_line=$(adv_state_flags)
    if [ "$GADGET_SOURCE" = "local" ]; then
        gadget_line="existing ${GADGET_FILES[0]} [${GADGET_ABIS[0]}]"
    else
        gadget_line="download Frida ${FRIDA_VERSION:-latest} for the selected ABIs (cache: $CACHE_DIR/gadgets)"
    fi
    if [ -n "$OUT_PATH" ]; then output_line="$OUT_PATH"; else output_line="$PWD/<name>-frida-${MODE}.<ext>"; fi
    if [ "$MODE" = "script" ]; then
        gadget_line+=" | embedded script auto-load${ON_CHANGE:+ (on_change=$ON_CHANGE)} | lib=$LIB_NAME (loadLibrary(\"$LIB_LOAD_NAME\"))"
    elif [ "$INTERACTION" = "connect" ]; then
        gadget_line+=" | connect ${CONNECT_HOST:-<host>}:${CONNECT_PORT}, on_load=$ON_LOAD | lib=$LIB_NAME (loadLibrary(\"$LIB_LOAD_NAME\"))"
    elif [ "$INTERACTION" = "script-directory" ]; then
        gadget_line+=" | script-directory ${SCRIPT_DIR_REMOTE}${ON_CHANGE:+ (on_change=$ON_CHANGE)} | lib=$LIB_NAME"
    else
        gadget_line+=" | listen ${BIND_ADDR}:${PORT_FINAL:-${PORT:-27043}}, on_load=$ON_LOAD | lib=$LIB_NAME (loadLibrary(\"$LIB_LOAD_NAME\"))"
    fi
    printf '\n%s==================== PLAN ====================%s\n' "$C_BOLD" "$C_RESET" >&2
    printf '  APK(s)     : %s\n' "${APK_LIST[*]}" >&2
    printf '  Output     : %s\n' "$output_line" >&2
    printf '  Mode       : %s\n' "$mode_line" >&2
    if [ "$MODE" = "script" ]; then
        local f
        for f in "${JS_FILES[@]}"; do printf '               - %s\n' "$f" >&2; done
    fi
    printf '  Gadget     : %s\n' "$gadget_line" >&2
    printf '  Targets    : %s%s%s\n' "$target_line" "${FAST_ELF:+ [fast-elf]}" "${ELF_BACKEND:+ (elf-backend=$ELF_BACKEND)}" >&2
    if [ "$STEALTH_MODE" = 1 ] || [ -n "$WRAPPER_CLASS" ] || [ -n "$PROVIDER_CLASS" ] || [ -n "$NSC_NAME" ]; then
        printf '  Naming     : wrapper=%s, provider=%s, nsc=%s\n' "$EFF_WRAPPER_CLASS" "$EFF_PROVIDER_CLASS" "$EFF_NSC_NAME" >&2
    fi
    printf '  ABIs       : %s\n' "$abis_line" >&2
    printf '  Compression: %s | page-align=%s KB\n' "$compress_line" "$PAGE_ALIGN_FINAL" >&2
    printf '  Manifest   : extractNativeLibs=true; flags=%s%s%s\n' "$flags_line" "$([ "$NO_RES" = 1 ] && printf ' [no-res]' || true)" "$([ "$SAME_DEX" = 1 ] && printf ' [same-dex]' || printf ' [smali_classesN]')" >&2
    printf '  Keystore   : %s\n' "$ks_line" >&2
    printf '  adb        : %s%s\n' "$adb_line" "$([ "$OFFLINE" = 1 ] && printf ' | offline=on' || true)" >&2
    printf '  Work dir   : %s (keep=%s)\n' "$WORK" "$KEEP_WORK" >&2
    printf '  Log        : %s\n' "${LOG_FILE:-(disabled)}" >&2
    printf '%s==============================================%s\n' "$C_BOLD" "$C_RESET" >&2
}

check_disk_space() {
    local total=0 f sz
    for f in "${APK_LIST[@]}"; do
        sz=$(stat -c '%s' "$f" 2>/dev/null || echo 0)
        total=$((total + sz))
    done
    local need_mb=$(( (total / 1048576) * 4 + 400 ))
    local avail_kb avail_mb
    avail_kb=$(df -Pk "$PWD" | awk 'NR==2 {print $4}')
    avail_mb=$(( avail_kb / 1024 ))
    if [ "$avail_mb" -lt "$need_mb" ]; then
        die "Not enough free disk space in $PWD: ${avail_mb} MB available, ~${need_mb} MB needed"
    fi
    info "Free disk space: ${avail_mb} MB (need ~${need_mb} MB)"
}

# ---------------------------------------------------------- keystore / sign
# Prints the PrivateKeyEntry aliases of a keystore, one per line.
# Returns 0 if the keystore could be opened with the given password, 1 otherwise.
_keytool_aliases() {
    local path="$1" pass="$2" out
    if ! out=$(FG_KS_PASS="$pass" LC_ALL=C keytool -list -v -keystore "$path" -storepass:env FG_KS_PASS 2>/dev/null); then
        return 1
    fi
    printf '%s\n' "$out" | awk '
        /^Alias name: / { alias = substr($0, 13) }
        /^Entry type: PrivateKeyEntry/ { if (alias != "") print alias }
    '
    return 0
}

# Signs a tiny throw-away zip with apksigner using the current KS_* variables.
# This is the same tool that signs the real APK, so it catches a wrong keystore
# password, a wrong key password (PKCS12 and JKS) and an unusable alias up front.
_preflight_signing() {
    FG_KS_PASS="$KS_PASS" FG_KEY_PASS="$KEY_PASS" "$APKSIGNER" sign \
        --ks "$KS_PATH" --ks-key-alias "$KS_ALIAS" \
        --ks-pass env:FG_KS_PASS --key-pass env:FG_KEY_PASS \
        --min-sdk-version 24 --v4-signing-enabled false \
        --out "$WORK/tiny-signed.apk" "$TINY_APK" > "$WORK/preflight.log" 2>&1
}

generate_new_keystore() {
    printf '\n%sNew keystore type:%s\n' "$C_BOLD" "$C_RESET" >&2
    printf '  1) debug   - alias androiddebugkey, store/key password "android"\n' >&2
    printf '  2) release - alias and password you choose\n' >&2
    read_answer "Select keystore type" "1"
    local type="debug" def_name="frida-debug.keystore"
    local dname="CN=Android Debug, O=Android, C=US"
    case "$REPLY" in
        2|release|r|R)
            type="release"
            def_name="frida-release.keystore"
            dname="CN=Frida APK Rebuild, OU=Security Testing, O=Assessment, C=US"
            ;;
    esac

    local fname
    while true; do
        read_answer "File name for the new keystore" "$def_name"
        fname="$REPLY"
        fname="${fname/#\~/$HOME}"
        case "$fname" in
            */*) ;;
            *) fname="$PWD/$fname" ;;
        esac
        case "$fname" in
            *.keystore|*.jks|*.p12) ;;
            *) fname="$fname.keystore" ;;
        esac
        if [ -e "$fname" ]; then
            warn "$fname already exists."
            if ! ask_yn "Overwrite it?" N; then
                continue
            fi
            rm -f "$fname"
        fi
        break
    done
    KS_PATH="$fname"

    if [ "$type" = "debug" ]; then
        KS_ALIAS="androiddebugkey"
        KS_PASS="android"
        KEY_PASS="android"
        if ! FG_KS_PASS="$KS_PASS" FG_KEY_PASS="$KEY_PASS" keytool -genkeypair -keystore "$KS_PATH" \
                -storepass:env FG_KS_PASS -keypass:env FG_KEY_PASS \
                -alias "$KS_ALIAS" -keyalg RSA -keysize 2048 -validity 10000 -dname "$dname" >/dev/null 2>&1; then
            die "keytool failed to create $KS_PATH"
        fi
        ok "Created debug keystore: $KS_PATH"
        return 0
    fi

    read_answer "Key alias" "release"
    KS_ALIAS="$REPLY"
    [ -n "$KS_ALIAS" ] || KS_ALIAS="release"
    local p2
    while true; do
        read_secret "Choose a password for the new release keystore (min 6 characters): " KS_PASS
        if [ ${#KS_PASS} -ge 6 ]; then
            break
        fi
        warn "Password too short (keytool needs at least 6 characters)"
    done
    read_secret "Repeat password: " p2
    [ "$p2" = "$KS_PASS" ] || die "Passwords do not match"
    KEY_PASS="$KS_PASS"
    if ! FG_KS_PASS="$KS_PASS" FG_KEY_PASS="$KEY_PASS" keytool -genkeypair -keystore "$KS_PATH" \
            -storepass:env FG_KS_PASS -keypass:env FG_KEY_PASS \
            -alias "$KS_ALIAS" -keyalg RSA -keysize 2048 -validity 10000 -dname "$dname" >/dev/null 2>&1; then
        die "keytool failed to create $KS_PATH"
    fi
    ok "Created release keystore: $KS_PATH"
    return 0
}

# Resolves the signing keystore (CLI flags, interactive menu, or generated),
# validates the store password, picks an alias and preflights the key password
# with a tiny apksigner run BEFORE the long APK build starts.
choose_keystore() {
    if [ -n "$KS_PASS_SPEC" ]; then
        KS_PASS=$(resolve_pass_spec "$KS_PASS_SPEC")
    fi
    if [ -n "$KEY_PASS_SPEC" ]; then
        KEY_PASS=$(resolve_pass_spec "$KEY_PASS_SPEC")
    fi

    if [ -z "$KS_PATH" ]; then
        if [ "$ASSUME_YES" = 1 ]; then
            KS_PATH="$PWD/frida-debug.keystore"
            KS_ALIAS="androiddebugkey"
            KS_PASS="android"
            KEY_PASS="android"
            if [ ! -f "$KS_PATH" ]; then
                if ! FG_KS_PASS="$KS_PASS" FG_KEY_PASS="$KEY_PASS" keytool -genkeypair -keystore "$KS_PATH" \
                        -storepass:env FG_KS_PASS -keypass:env FG_KEY_PASS -alias "$KS_ALIAS" \
                        -keyalg RSA -keysize 2048 -validity 10000 \
                        -dname "CN=Android Debug, O=Android, C=US" >/dev/null 2>&1; then
                    die "keytool failed to create $KS_PATH"
                fi
                ok "Created debug keystore (auto): $KS_PATH"
            else
                ok "Using debug keystore (auto): $KS_PATH"
            fi
        else
            shopt -s nullglob nocaseglob
            local files=( *.keystore *.jks *.p12 )
            shopt -u nullglob nocaseglob
            local menu=() f
            for f in "${files[@]}"; do
                if [ -f "$f" ]; then
                    menu+=("$f")
                fi
            done
            while true; do
                local sel="" def="g"
                if [ ${#menu[@]} -gt 0 ]; then
                    printf '\n%sKeystores in %s:%s\n' "$C_BOLD" "$PWD" "$C_RESET" >&2
                    local i=1
                    for f in "${menu[@]}"; do
                        printf '  %2d) %s\n' "$i" "$f" >&2
                        i=$((i + 1))
                    done
                    def="1"
                else
                    info "No .keystore / .jks / .p12 files found in $PWD"
                fi
                printf '   0) enter a keystore path manually\n' >&2
                printf '   g) generate a new keystore\n' >&2
                local prompt="Select the signing keystore [0/g]"
                if [ ${#menu[@]} -gt 0 ]; then
                    prompt="Select the signing keystore [1-${#menu[@]}/0/g]"
                fi
                read_answer "$prompt" "$def"
                sel="$REPLY"
                case "$sel" in
                    g|G|n|N|new|NEW|generate)
                        generate_new_keystore
                        break
                        ;;
                    0)
                        local ks
                        while true; do
                            read -r -e -p "Path to the keystore: " ks || die "No input"
                            ks="${ks/#\~/$HOME}"
                            if [ -f "$ks" ]; then
                                break
                            fi
                            warn "Keystore not found: $ks"
                        done
                        KS_PATH="$(cd "$(dirname "$ks")" && pwd)/$(basename "$ks")"
                        break
                        ;;
                    *)
                        if [[ "$sel" =~ ^[0-9]+$ ]] && [ "$sel" -ge 1 ] && [ "$sel" -le ${#menu[@]} ]; then
                            KS_PATH="$PWD/${menu[$((sel - 1))]}"
                            break
                        fi
                        warn "Invalid selection: $sel"
                        ;;
                esac
            done
        fi
    fi

    [ -f "$KS_PATH" ] || die "Keystore not found: $KS_PATH"

    local opened=0
    while true; do
        if [ -z "$KS_PASS" ]; then
            if [ "$ASSUME_YES" = 1 ] && [ ! -t 0 ]; then
                die "Keystore password required: pass --ks-pass (env:VAR supported)"
            fi
            read_secret "Keystore password: " KS_PASS
        fi
        if _keytool_aliases "$KS_PATH" "$KS_PASS" > "$WORK/ks_aliases.txt"; then
            opened=1
            break
        fi
        warn "Cannot open $KS_PATH with that password."
        if [ "$ASSUME_YES" = 1 ]; then
            die "Wrong keystore password for $KS_PATH"
        fi
        KS_PASS=""
        if ! ask_yn "Try again?" Y; then
            die "Aborted"
        fi
    done
    [ "$opened" = 1 ] || die "Could not open keystore $KS_PATH"
    info "Selected keystore: $KS_PATH"

    local -a aliases=()
    mapfile -t aliases < "$WORK/ks_aliases.txt"
    if [ ${#aliases[@]} -eq 0 ]; then
        die "Keystore $KS_PATH has no private-key entry"
    fi

    if [ -n "$KS_ALIAS" ]; then
        local found=0 a
        for a in "${aliases[@]}"; do
            if [ "$a" = "$KS_ALIAS" ]; then found=1; fi
        done
        if [ "$found" != 1 ]; then
            warn "Alias '$KS_ALIAS' not found in $KS_PATH (available: ${aliases[*]})"
            if [ "$ASSUME_YES" = 1 ]; then
                die "Invalid key alias: $KS_ALIAS"
            fi
            KS_ALIAS=""
        fi
    fi
    if [ -z "$KS_ALIAS" ]; then
        if [ ${#aliases[@]} -eq 1 ]; then
            KS_ALIAS="${aliases[0]}"
            ok "Using key alias: $KS_ALIAS"
        elif [ "$ASSUME_YES" = 1 ]; then
            die "Multiple key aliases in $KS_PATH - pass --alias (${aliases[*]})"
        else
            printf '\n%sKeys in %s:%s\n' "$C_BOLD" "$KS_PATH" "$C_RESET" >&2
            local j=1
            for a in "${aliases[@]}"; do
                printf '  %2d) %s\n' "$j" "$a" >&2
                j=$((j + 1))
            done
            while true; do
                read_answer "Select the key alias [1-${#aliases[@]}]" "1"
                if [[ "$REPLY" =~ ^[0-9]+$ ]] && [ "$REPLY" -ge 1 ] && [ "$REPLY" -le ${#aliases[@]} ]; then
                    KS_ALIAS="${aliases[$((REPLY - 1))]}"
                    ok "Using key alias: $KS_ALIAS"
                    break
                fi
                warn "Invalid selection: $REPLY"
            done
        fi
    fi

    while true; do
        if [ -z "$KEY_PASS" ]; then
            if [ "$ASSUME_YES" = 1 ]; then
                KEY_PASS="$KS_PASS"
            else
                read_secret "Key password (leave blank if same as keystore password): " KEY_PASS
                [ -n "$KEY_PASS" ] || KEY_PASS="$KS_PASS"
            fi
        fi
        if _preflight_signing; then
            ok "Signing preflight OK: store + key password verified for alias '$KS_ALIAS'"
            return 0
        fi
        warn "Signing preflight FAILED: wrong key password or unusable key/cert for alias '$KS_ALIAS'."
        if [ "$ASSUME_YES" = 1 ]; then
            head -n 5 "$WORK/preflight.log" >&2 || true
            die "Signing preflight failed"
        fi
        head -n 3 "$WORK/preflight.log" >&2 || true
        KEY_PASS=""
        if ! ask_yn "Try another key password?" Y; then
            die "Aborted"
        fi
    done
}

# ---------------------------------------------------------- python helpers
write_patch_helper() {
    cat > "$WORK/patch_dec.py" <<'PY'
#!/usr/bin/env python3
"""Manifest + smali patcher for frida_apk_injector.sh (v2.1).

Features:
  - Parses AndroidManifest.xml with xml.etree.ElementTree (preserves namespaces,
    handles multiline tags, comments, and custom attribute ordering)
  - Supports configurable/stealth wrapper, provider, authority, and NSC names
  - Cleans up both configured and legacy FridaApplication/FridaProvider entries
  - Places generated classes in a new smali_classesN/ dir by default to avoid
    65K DEX method-limit overflow (opt out with --same-dex)
  - Strips `final` modifier from wrapped Application subclasses when present
  - Merges existing res/xml/*.xml network_security_config instead of overwriting
    domain-specific rules
"""
import argparse
import glob
import os
import re
import sys
import xml.etree.ElementTree as ET

ANDROID_NS = 'http://schemas.android.com/apk/res/android'
ANDROID_KEY = '{%s}' % ANDROID_NS
LEGACY_WRAPPERS = {'FridaApplication'}
LEGACY_PROVIDERS = {'FridaProvider'}


def fail(msg):
    sys.stderr.write('patch_dec: ' + msg + '\n')
    sys.exit(1)


def parse_xml_preserving_ns(path):
    ns_map = {}
    for _event, elem in ET.iterparse(path, events=('start-ns',)):
        prefix, uri = elem
        if uri not in ns_map:
            ns_map[uri] = prefix
    # Ensure android namespace is registered with prefix 'android' if absent
    if ANDROID_NS not in ns_map:
        ns_map[ANDROID_NS] = 'android'
    for uri, prefix in ns_map.items():
        ET.register_namespace(prefix, uri)
    tree = ET.parse(path)
    return tree


def a_get(elem, name):
    return elem.attrib.get(ANDROID_KEY + name)


def a_set(elem, name, value):
    elem.attrib[ANDROID_KEY + name] = value


def resolve(pkg, name):
    if not name:
        return name
    if name.startswith('.'):
        return pkg + name
    if '.' not in name:
        return pkg + '.' + name
    return name


def cls_rel(full):
    return full.replace('.', '/') + '.smali'


def smali_roots(dec):
    return [d for d in sorted(glob.glob(os.path.join(dec, 'smali*'))) if os.path.isdir(d)]


def remove_smali_class(dec, full):
    removed = False
    rel = cls_rel(full)
    for d in smali_roots(dec):
        p = os.path.join(d, rel)
        if os.path.isfile(p):
            os.remove(p)
            removed = True
    return removed


def find_smali_root(dec, rel=None):
    roots = smali_roots(dec)
    if rel:
        for d in roots:
            if os.path.isfile(os.path.join(d, rel)):
                return d, True
    if roots:
        return roots[0], False
    d = os.path.join(dec, 'smali')
    os.makedirs(d, exist_ok=True)
    return d, False


def target_gen_smali_root(dec, same_dex=False):
    if same_dex:
        root, _ = find_smali_root(dec)
        return root
    max_idx = 0
    for d in smali_roots(dec):
        base = os.path.basename(d)
        if base == 'smali':
            max_idx = max(max_idx, 1)
        else:
            m = re.match(r'^smali_classes(\d+)$', base)
            if m:
                max_idx = max(max_idx, int(m.group(1)))
    next_idx = 2 if max_idx == 1 else (max_idx + 1 if max_idx > 1 else 1)
    name = 'smali' if next_idx == 1 else ('smali_classes%d' % next_idx)
    out = os.path.join(dec, name)
    os.makedirs(out, exist_ok=True)
    return out


def strip_final_from_class(dec, full, actions):
    rel = cls_rel(full)
    root, found = find_smali_root(dec, rel)
    if not found:
        return
    path = os.path.join(root, rel)
    text = open(path, encoding='utf-8', errors='replace').read()
    lines = text.splitlines(True)
    for idx, line in enumerate(lines):
        if line.lstrip().startswith('.class '):
            if re.search(r'\bfinal\b', line):
                new_line = re.sub(r'\s+\bfinal\b', '', line, count=1)
                lines[idx] = new_line
                with open(path, 'w', encoding='utf-8') as fh:
                    fh.writelines(lines)
                actions.append('stripped final modifier from %s' % full)
            return


def merge_or_write_nsc(dec, app_el, nsc_name, actions):
    res_xml = os.path.join(dec, 'res', 'xml')
    os.makedirs(res_xml, exist_ok=True)
    existing_ref = a_get(app_el, 'networkSecurityConfig')
    existing_file = None
    if existing_ref and existing_ref.startswith('@xml/'):
        res_name = existing_ref[len('@xml/'):]
        cand = os.path.join(res_xml, res_name + '.xml')
        if os.path.isfile(cand):
            existing_file = cand
    if existing_file:
        try:
            nsc_tree = ET.parse(existing_file)
            nsc_root = nsc_tree.getroot()
            base_cfg = nsc_root.find('base-config')
            if base_cfg is None:
                base_cfg = ET.Element('base-config', {'cleartextTrafficPermitted': 'true'})
                nsc_root.insert(0, base_cfg)
            else:
                base_cfg.attrib['cleartextTrafficPermitted'] = 'true'
            ta = base_cfg.find('trust-anchors')
            if ta is None:
                ta = ET.SubElement(base_cfg, 'trust-anchors')
            srcs = {c.attrib.get('src') for c in ta.findall('certificates')}
            if 'system' not in srcs:
                ET.SubElement(ta, 'certificates', {'src': 'system'})
            if 'user' not in srcs:
                ET.SubElement(ta, 'certificates', {'src': 'user'})
            try:
                ET.indent(nsc_tree, space='    ')
            except Exception:
                pass
            nsc_tree.write(existing_file, encoding='utf-8', xml_declaration=True)
            actions.append('merged user CAs into existing %s (preserved domain configs)' % existing_ref)
            return
        except Exception as e:
            actions.append('could not parse existing %s (%s); writing fresh @xml/%s' % (existing_ref, e, nsc_name))

    a_set(app_el, 'networkSecurityConfig', '@xml/' + nsc_name)
    out_path = os.path.join(res_xml, nsc_name + '.xml')
    with open(out_path, 'w', encoding='utf-8') as fh:
        fh.write(
            '<?xml version="1.0" encoding="utf-8"?>\n'
            '<network-security-config>\n'
            '    <base-config cleartextTrafficPermitted="true">\n'
            '        <trust-anchors>\n'
            '            <certificates src="system" />\n'
            '            <certificates src="user" />\n'
            '        </trust-anchors>\n'
            '    </base-config>\n'
            '</network-security-config>\n'
        )
    if existing_ref and existing_ref != '@xml/' + nsc_name:
        actions.append('replaced existing networkSecurityConfig (%s) with @xml/%s' % (existing_ref, nsc_name))
    else:
        actions.append('wrote res/xml/%s.xml (user CAs trusted)' % nsc_name)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('dec')
    ap.add_argument('--lib', required=True, help='loadLibrary name, e.g. frida-gadget')
    ap.add_argument('--targets', default='')
    ap.add_argument('--flags', default='')
    ap.add_argument('--wrapper-class', default='FridaApplication')
    ap.add_argument('--provider-class', default='FridaProvider')
    ap.add_argument('--authority', default='', help='explicit authority or __SUFFIX__:name')
    ap.add_argument('--nsc-name', default='frida_network_security_config')
    ap.add_argument('--same-dex', action='store_true')
    args = ap.parse_args()

    dec = args.dec
    xml_path = os.path.join(dec, 'AndroidManifest.xml')
    if not os.path.isfile(xml_path):
        fail('AndroidManifest.xml not found')

    try:
        tree = parse_xml_preserving_ns(xml_path)
    except Exception as e:
        fail('failed to parse AndroidManifest.xml: %s' % e)
    root = tree.getroot()
    pkg = root.attrib.get('package')
    if not pkg:
        fail('package attribute not found in AndroidManifest.xml')

    app_el = root.find('application')
    if app_el is None:
        fail('no <application> element in AndroidManifest.xml')

    flags = set(x.strip() for x in args.flags.split(',') if x.strip())
    actions = []
    wrapper_names = LEGACY_WRAPPERS | {args.wrapper_class}
    provider_names = LEGACY_PROVIDERS | {args.provider_class}

    # ---- 1. cleanup a previous injection (idempotent re-injection) --------
    app_name = a_get(app_el, 'name')
    if app_name and resolve(pkg, app_name).rsplit('.', 1)[-1] in wrapper_names:
        full = resolve(pkg, app_name)
        super_cls = 'android.app.Application'
        rel = cls_rel(full)
        for d in smali_roots(dec):
            p = os.path.join(d, rel)
            if os.path.isfile(p):
                t = open(p, encoding='utf-8', errors='replace').read()
                sm = re.search(r'(?m)^\.super\s+L([^;]+);\s*$', t)
                if sm:
                    super_cls = sm.group(1).replace('/', '.')
                os.remove(p)
                break
        a_set(app_el, 'name', super_cls)
        actions.append('removed previous %s wrapper (original app: %s)' % (full.rsplit('.', 1)[-1], super_cls))
        app_name = super_cls

    for prov_el in list(app_el.findall('provider')):
        pn = a_get(prov_el, 'name')
        if pn and resolve(pkg, pn).rsplit('.', 1)[-1] in provider_names:
            app_el.remove(prov_el)
            actions.append('removed previous %s provider' % resolve(pkg, pn).rsplit('.', 1)[-1])
    for pn_simple in sorted(provider_names):
        if remove_smali_class(dec, pkg + '.' + pn_simple):
            actions.append('removed previous %s smali' % pn_simple)

    # ---- 2. locate the launcher activity ----------------------------------
    launcher = None
    for child in app_el:
        if child.tag not in ('activity', 'activity-alias'):
            continue
        found_main = False
        found_launcher = False
        for ifilter in child.findall('intent-filter'):
            has_m = any(a_get(a, 'name') == 'android.intent.action.MAIN' for a in ifilter.findall('action'))
            has_l = any(a_get(c, 'name') == 'android.intent.category.LAUNCHER' for c in ifilter.findall('category'))
            if has_m and has_l:
                found_main = True
                found_launcher = True
                break
        if found_main and found_launcher:
            nm = a_get(child, 'targetActivity') or a_get(child, 'name')
            if nm:
                launcher = resolve(pkg, nm)
                break

    # ---- 3. manifest flags ------------------------------------------------
    a_set(app_el, 'extractNativeLibs', 'true')
    if 'debuggable' in flags:
        a_set(app_el, 'debuggable', 'true')
    if 'cleartext' in flags:
        a_set(app_el, 'usesCleartextTraffic', 'true')
    if 'userca' in flags:
        merge_or_write_nsc(dec, app_el, args.nsc_name, actions)

    # ---- 4. resolve targets -----------------------------------------------
    targets = [t.strip() for t in args.targets.split(',') if t.strip()]
    if not targets:
        targets = ['launcher']
    if 'none' in targets:
        active = []
    elif 'auto' in targets:
        active = ['launcher'] if launcher else ['application']
    else:
        active = []
        for t in targets:
            if t in ('launcher', 'application', 'provider') and t not in active:
                active.append(t)

    orig_app = resolve(pkg, app_name) if app_name else 'android.app.Application'
    gen_root = None
    if 'application' in active or 'provider' in active:
        gen_root = target_gen_smali_root(dec, same_dex=args.same_dex)

    # ---- 5. wrapper Application -------------------------------------------
    wrapper_full = pkg + '.' + args.wrapper_class
    if 'application' in active:
        if orig_app != 'android.app.Application':
            strip_final_from_class(dec, orig_app, actions)
        super_desc = orig_app.replace('.', '/')
        cls_desc = wrapper_full.replace('.', '/')
        smali = (
            '.class public L%s;\n'
            '.super L%s;\n'
            '\n'
            '.method public constructor <init>()V\n'
            '    .locals 0\n'
            '\n'
            '    invoke-direct {p0}, L%s;-><init>()V\n'
            '\n'
            '    return-void\n'
            '.end method\n'
            '\n'
            '.method protected attachBaseContext(Landroid/content/Context;)V\n'
            '    .locals 1\n'
            '\n'
            '    :try_start_fg\n'
            '    const-string v0, "%s"\n'
            '\n'
            '    invoke-static {v0}, Ljava/lang/System;->loadLibrary(Ljava/lang/String;)V\n'
            '    :try_end_fg\n'
            '    .catch Ljava/lang/Throwable; {:try_start_fg .. :try_end_fg} :catch_fg\n'
            '\n'
            '    goto :goto_fg\n'
            '\n'
            '    :catch_fg\n'
            '    move-exception v0\n'
            '\n'
            '    :goto_fg\n'
            '    invoke-super {p0, p1}, L%s;->attachBaseContext(Landroid/content/Context;)V\n'
            '\n'
            '    return-void\n'
            '.end method\n'
        ) % (cls_desc, super_desc, super_desc, args.lib, super_desc)
        out = os.path.join(gen_root, cls_rel(wrapper_full))
        os.makedirs(os.path.dirname(out), exist_ok=True)
        with open(out, 'w', encoding='utf-8') as fh:
            fh.write(smali)
        a_set(app_el, 'name', wrapper_full)
        actions.append('generated %s in %s (extends %s, loads "%s" in attachBaseContext)' % (
            wrapper_full, os.path.basename(gen_root), orig_app, args.lib))

    # ---- 6. ContentProvider -----------------------------------------------
    prov_full = pkg + '.' + args.provider_class
    if 'provider' in active:
        cls_desc = prov_full.replace('.', '/')
        smali = (
            '.class public L%s;\n'
            '.super Landroid/content/ContentProvider;\n'
            '\n'
            '.method public constructor <init>()V\n'
            '    .locals 1\n'
            '\n'
            '    invoke-direct {p0}, Landroid/content/ContentProvider;-><init>()V\n'
            '\n'
            '    :try_start_fg\n'
            '    const-string v0, "%s"\n'
            '\n'
            '    invoke-static {v0}, Ljava/lang/System;->loadLibrary(Ljava/lang/String;)V\n'
            '    :try_end_fg\n'
            '    .catch Ljava/lang/Throwable; {:try_start_fg .. :try_end_fg} :catch_fg\n'
            '\n'
            '    goto :goto_fg\n'
            '\n'
            '    :catch_fg\n'
            '    move-exception v0\n'
            '\n'
            '    :goto_fg\n'
            '    return-void\n'
            '.end method\n'
            '\n'
            '.method public onCreate()Z\n'
            '    .locals 1\n'
            '\n'
            '    const/4 v0, 0x1\n'
            '\n'
            '    return v0\n'
            '.end method\n'
            '\n'
            '.method public query(Landroid/net/Uri;[Ljava/lang/String;Ljava/lang/String;[Ljava/lang/String;Ljava/lang/String;)Landroid/database/Cursor;\n'
            '    .locals 1\n'
            '\n'
            '    const/4 v0, 0x0\n'
            '\n'
            '    return-object v0\n'
            '.end method\n'
            '\n'
            '.method public getType(Landroid/net/Uri;)Ljava/lang/String;\n'
            '    .locals 1\n'
            '\n'
            '    const/4 v0, 0x0\n'
            '\n'
            '    return-object v0\n'
            '.end method\n'
            '\n'
            '.method public insert(Landroid/net/Uri;Landroid/content/ContentValues;)Landroid/net/Uri;\n'
            '    .locals 1\n'
            '\n'
            '    const/4 v0, 0x0\n'
            '\n'
            '    return-object v0\n'
            '.end method\n'
            '\n'
            '.method public delete(Landroid/net/Uri;Ljava/lang/String;[Ljava/lang/String;)I\n'
            '    .locals 1\n'
            '\n'
            '    const/4 v0, 0x0\n'
            '\n'
            '    return v0\n'
            '.end method\n'
            '\n'
            '.method public update(Landroid/net/Uri;Landroid/content/ContentValues;Ljava/lang/String;[Ljava/lang/String;)I\n'
            '    .locals 1\n'
            '\n'
            '    const/4 v0, 0x0\n'
            '\n'
            '    return v0\n'
            '.end method\n'
        ) % (cls_desc, args.lib)
        out = os.path.join(gen_root, cls_rel(prov_full))
        os.makedirs(os.path.dirname(out), exist_ok=True)
        with open(out, 'w', encoding='utf-8') as fh:
            fh.write(smali)
        if args.authority.startswith('__SUFFIX__:'):
            authority = pkg + '.' + args.authority.split(':', 1)[1]
        elif args.authority:
            authority = args.authority
        else:
            authority = pkg + '.fridainject'
        prov_el = ET.Element('provider', {
            ANDROID_KEY + 'name': prov_full,
            ANDROID_KEY + 'authorities': authority,
            ANDROID_KEY + 'exported': 'false',
        })
        app_el.insert(0, prov_el)
        actions.append('generated %s in %s (authorities=%s, loads "%s" in constructor)' % (
            prov_full, os.path.basename(gen_root), authority, args.lib))

    # ---- 7. launcher <clinit> ---------------------------------------------
    if 'launcher' in active:
        if not launcher:
            fail('no MAIN/LAUNCHER activity found in AndroidManifest.xml (use --target application/provider/auto)')
        rel = cls_rel(launcher)
        sroot, found_ok = find_smali_root(dec, rel)
        if not found_ok:
            fail('smali for launcher activity %s not found (looked for %s in smali*)' % (launcher, rel))
        path = os.path.join(sroot, rel)
        text = open(path, encoding='utf-8').read()
        clinit_re = re.compile(r'(?m)^\.method\s+static\s+constructor\s+<clinit>\(\)V\s*$')
        already = re.search(
            r'const-string[^\n]*"%s"[\s\S]{0,240}?loadLibrary' % re.escape(args.lib), text)
        if already:
            actions.append('launcher %s <clinit> already loads "%s" (skipped)' % (launcher, args.lib))
        else:
            m = clinit_re.search(text)
            suffix = 'fg'
            n = 0
            if m:
                end_m = re.search(r'(?m)^\.end method\s*$', text[m.end():])
                if not end_m:
                    fail('malformed smali: <clinit> has no .end method')
                start = m.start()
                end = m.end() + end_m.end()
                block = text[start:end]
                while (':try_start_' + suffix) in block:
                    n += 1
                    suffix = 'fg%d' % n

                snippet = (
                    '    :try_start_%s\n'
                    '    const-string v0, "%s"\n\n'
                    '    invoke-static {v0}, Ljava/lang/System;->loadLibrary(Ljava/lang/String;)V\n'
                    '    :try_end_%s\n'
                    '    .catch Ljava/lang/Throwable; {:try_start_%s .. :try_end_%s} :catch_%s\n\n'
                    '    goto :goto_%s\n\n'
                    '    :catch_%s\n'
                    '    move-exception v1\n\n'
                    '    :goto_%s\n'
                ) % (suffix, args.lib, suffix, suffix, suffix, suffix, suffix, suffix, suffix)

                reg_m = re.search(r'(?m)^(\s*\.(?:locals|registers))\s+(\d+)\s*$', block)
                if reg_m and int(reg_m.group(2)) < 2:
                    block = block[:reg_m.start()] + reg_m.group(1) + ' 2' + block[reg_m.end():]

                lines = block.split('\n')
                insert_at = None
                for idx in range(1, len(lines)):
                    st = lines[idx].strip()
                    if not st or st.startswith('.') or st.startswith('#') or st.startswith(':'):
                        continue
                    insert_at = idx
                    break
                if insert_at is None:
                    ret = block.rfind('return-void')
                    if ret == -1:
                        fail('existing <clinit> has no instruction to insert before')
                    ls = block.rfind('\n', 0, ret) + 1
                    block = block[:ls] + snippet + block[ls:]
                else:
                    head = '\n'.join(lines[:insert_at])
                    tail = '\n'.join(lines[insert_at:])
                    block = head + '\n' + snippet + tail
                text = text[:start] + block + text[end:]
                action = 'patched existing <clinit>'
            else:
                if not text.endswith('\n'):
                    text += '\n'
                text += (
                    '\n.method static constructor <clinit>()V\n'
                    '    .locals 2\n\n'
                    '    :try_start_fg\n'
                    '    const-string v0, "%s"\n\n'
                    '    invoke-static {v0}, Ljava/lang/System;->loadLibrary(Ljava/lang/String;)V\n'
                    '    :try_end_fg\n'
                    '    .catch Ljava/lang/Throwable; {:try_start_fg .. :try_end_fg} :catch_fg\n\n'
                    '    goto :goto_fg\n\n'
                    '    :catch_fg\n'
                    '    move-exception v1\n\n'
                    '    :goto_fg\n'
                    '    return-void\n'
                    '.end method\n'
                ) % args.lib
                action = 'added new <clinit>'
            with open(path, 'w', encoding='utf-8') as fh:
                fh.write(text)
            actions.append('%s %s <clinit> loads "%s"' % (action, launcher, args.lib))

    try:
        ET.indent(tree, space='    ')
    except Exception:
        pass
    tree.write(xml_path, encoding='utf-8', xml_declaration=True)

    print('pkg=%s' % pkg)
    print('launcher=%s' % (launcher or ''))
    print('orig_app=%s' % orig_app)
    print('targets=%s' % ','.join(active))
    print('actions=%s' % '; '.join(actions))


if __name__ == '__main__':
    main()
PY
}

write_compress_helper() {
    cat > "$WORK/set_compression.py" <<'PY'
#!/usr/bin/env python3
"""Rewrites apktool.yml doNotCompress for --compress none|gadget|all."""
import os
import sys

dec, mode, lib_base = sys.argv[1], sys.argv[2], sys.argv[3]
if mode == 'none':
    print('compression: none (doNotCompress untouched)')
    sys.exit(0)

yml_path = os.path.join(dec, 'apktool.yml')
lines = open(yml_path, encoding='utf-8').read().splitlines()

start = None
for i, l in enumerate(lines):
    if l.rstrip() == 'doNotCompress:':
        start = i
        break
if start is None:
    lines.append('doNotCompress:')
    start = len(lines) - 1
    end = start + 1
else:
    end = start + 1
    while end < len(lines) and lines[end].lstrip().startswith('- '):
        end += 1

entries = []
for l in lines[start + 1:end]:
    e = l.strip()
    if e.startswith('- '):
        e = e[2:].strip()
        if len(e) >= 2 and e[0] == e[-1] and e[0] in ('"', "'"):
            e = e[1:-1]
        entries.append(e)

so_files = []
libdir = os.path.join(dec, 'lib')
if os.path.isdir(libdir):
    for abi in sorted(os.listdir(libdir)):
        ad = os.path.join(libdir, abi)
        if not os.path.isdir(ad):
            continue
        for fn in sorted(os.listdir(ad)):
            if fn.endswith('.so'):
                so_files.append('lib/%s/%s' % (abi, fn))

if mode == 'gadget':
    new = []
    for e in entries:
        if e == 'so':
            continue
        if e.startswith('lib/') and e.endswith('/' + lib_base + '.so'):
            continue  # the gadget itself will be compressed
        new.append(e)
    have = set(new)
    for p in so_files:
        if os.path.basename(p) == lib_base + '.so':
            continue  # leave the gadget out -> deflated
        if p not in have:
            new.append(p)
            have.add(p)
    entries = new
elif mode == 'all':
    entries = [e for e in entries if e != 'so' and not (e.endswith('.so') and e.startswith('lib/'))]
else:
    sys.exit('set_compression: unknown mode: %s' % mode)

seen = set()
final = []
for e in entries:
    if e in seen:
        continue
    seen.add(e)
    final.append(e)

out = lines[:start + 1] + ['- ' + e for e in final] + lines[end:]
open(yml_path, 'w', encoding='utf-8').write('\n'.join(out) + '\n')
print('compression: %s -> %d doNotCompress entries' % (mode, len(final)))
PY
}

# ------------------------------------------------- strings / payload helpers
load_txt_into() {
    # prints VAR=value lines of a key=value file (values kept verbatim)
    local key="$1" file="$2"
    sed -n "s/^${key}=//p" "$file" | head -n 1
}

build_payload_files() {
    local apk_work="$1"
    PAYLOAD_FILES=()
    local f b64
    for f in "${JS_FILES[@]}"; do
        if [ "$f" = "$BUILTIN_SIG_JS" ]; then
            local out="$apk_work/builtin_sig_bypass.js"
            b64="${OLD_CERT_B64:-}"
            python3 - "$f" "$out" "$b64" <<'PY'
import sys
src, dst, b64 = sys.argv[1], sys.argv[2], sys.argv[3]
t = open(src, encoding='utf-8').read()
t = t.replace('__ORIG_CERT_B64__', b64)
open(dst, 'w', encoding='utf-8').write(t)
PY
            PAYLOAD_FILES+=("$out")
        else
            PAYLOAD_FILES+=("$f")
        fi
    done
}

# Builds the payload that replaces <lib>.script.so. A single script is copied
# verbatim. Several scripts are combined into one file, each wrapped in an IIFE
# so their top-level declarations cannot collide, in the selected load order.
build_script_payload() {
    local apk_work="$1"
    if [ ${#PAYLOAD_FILES[@]} -eq 1 ]; then
        CUR_COMBINED_JS="${PAYLOAD_FILES[0]}"
        ok "Embedding 1 script verbatim: $(basename "$CUR_COMBINED_JS")"
        return 0
    fi
    CUR_COMBINED_JS="$apk_work/combined.js"
    python3 - "$CUR_COMBINED_JS" "${PAYLOAD_FILES[@]}" <<'PY'
import os
import sys

out_path = sys.argv[1]
files = sys.argv[2:]
parts = []
for idx, path in enumerate(files, 1):
    with open(path, 'rb') as fh:
        data = fh.read()
    if data.startswith(b'\xef\xbb\xbf'):
        data = data[3:]
    text = data.decode('utf-8', errors='replace')
    if not text.endswith('\n'):
        text += '\n'
    parts.append(
        '/* ===== [%d/%d] %s ===== */\n;(function () {\n%s}).call(this);\n'
        % (idx, len(files), os.path.basename(path), text)
    )
with open(out_path, 'w', encoding='utf-8') as fh:
    fh.write('\n'.join(parts))
PY
    if [ ! -s "$CUR_COMBINED_JS" ]; then
        return 1
    fi
    ok "Combined ${#PAYLOAD_FILES[@]} scripts into one payload (each wrapped in an IIFE, load order kept)"
    return 0
}

check_js_syntax() {
    local f="$1"
    if ! command -v node >/dev/null 2>&1; then
        warn "node not found - skipping JavaScript syntax check"
        return 0
    fi
    if ! node --check "$f" > "$APK_WORK/nodecheck.log" 2>&1; then
        head -n 20 "$APK_WORK/nodecheck.log" >&2 || true
        die "JavaScript syntax check failed (node --check) - fix the script(s) and retry"
    fi
    ok "JavaScript syntax check passed (node --check)"
}

# ------------------------------------------------------------- bundle input
zipalign_file() {
    local in_apk="$1" out_apk="$2"
    if [ "$PAGE_ALIGN_FINAL" = "16" ]; then
        "$ZIPALIGN" -P 16 -f 4 "$in_apk" "$out_apk"
    else
        "$ZIPALIGN" -p -f 4 "$in_apk" "$out_apk"
    fi
}

zipalign_check_file() {
    local in_apk="$1"
    if [ "$PAGE_ALIGN_FINAL" = "16" ]; then
        "$ZIPALIGN" -c -P 16 4 "$in_apk"
    else
        "$ZIPALIGN" -c -p 4 "$in_apk"
    fi
}

prepare_bundle() {
    local input="$1"
    local ext="${input##*.}"
    ext="${ext,,}"
    BUNDLE_MODE=0
    BUNDLE_KIND=""
    SRC_APK="$input"
    BUNDLE_DIR=""
    BUNDLE_BASE_REL=""
    BUNDLE_SPLITS_REL=()
    BUNDLE_ABI_OWNER=()
    MODIFIED_SPLITS=()
    SPLIT_STAGED_FILES=()

    local actual_input="$input"
    if [ "$ext" = "aab" ]; then
        if ! resolve_bundletool; then
            die ".aab input requires bundletool (pass --bundletool PATH, add bundletool to PATH, or place bundletool*.jar in $PWD or $CACHE_DIR)"
        fi
        local aab_apks="$APK_WORK/aab_bundle.apks"
        info "Converting .aab to split APK bundle via bundletool ..."
        local -a bt_cmd=()
        if [[ "$BUNDLETOOL_PATH" == *.jar ]]; then
            bt_cmd=(java -jar "$BUNDLETOOL_PATH")
        else
            bt_cmd=("$BUNDLETOOL_PATH")
        fi
        local -a bt_args=(build-apks --bundle="$input" --output="$aab_apks" --overwrite)
        if ! "${bt_cmd[@]}" "${bt_args[@]}" > "$APK_WORK/bundletool.log" 2>&1; then
            tail -n 30 "$APK_WORK/bundletool.log" >&2
            die "bundletool build-apks failed"
        fi
        actual_input="$aab_apks"
        ext="apks"
        ok "Converted .aab to .apks bundle"
    fi

    case "$ext" in
        xapk|apks|apkm|zip)
            BUNDLE_MODE=1
            BUNDLE_KIND="$ext"
            BUNDLE_DIR="$APK_WORK/bundle"
            mkdir -p "$BUNDLE_DIR"
            if ! unzip -q -o "$actual_input" -d "$BUNDLE_DIR"; then
                die "Could not extract bundle $actual_input"
            fi
            local ins_json="$APK_WORK/bundle_inspect.json"
            if ! python3 "$SPLIT_PY" inspect "$BUNDLE_DIR" > "$ins_json"; then
                die "No .apk files found inside $actual_input"
            fi
            BUNDLE_BASE_REL=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["base"])' "$ins_json")
            SRC_APK="$BUNDLE_DIR/$BUNDLE_BASE_REL"
            mapfile -t BUNDLE_SPLITS_REL < <(python3 -c 'import json,sys; print("\n".join(json.load(open(sys.argv[1]))["splits"]))' "$ins_json")
            local _abi _owner
            while IFS=$'\t' read -r _abi _owner; do
                [ -n "$_abi" ] && BUNDLE_ABI_OWNER[$_abi]="$_owner"
            done < <(python3 - "$ins_json" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
for a, o in d.get('abi_owners', {}).items():
    print('%s\t%s' % (a, o))
PY
)
            local _owners_str=""
            for _abi in "${!BUNDLE_ABI_OWNER[@]}"; do
                _owners_str+="${_abi}->${BUNDLE_ABI_OWNER[$_abi]} "
            done
            ok "Split bundle ($ext): base=$BUNDLE_BASE_REL, ${#BUNDLE_SPLITS_REL[@]} split(s)${_owners_str:+ | libs: ${_owners_str% }}"
            ;;
    esac
}

# ----------------------------------------------------- per-APK processing
compute_inject_abis() {
    local a b found
    INJECT_ABIS=()
    if [ ${#ABIS_SEL[@]} -eq 0 ]; then
        INJECT_ABIS=("${APK_ABIS[@]}")
        return 0
    fi
    for a in "${ABIS_SEL[@]}"; do
        found=0
        for b in "${APK_ABIS[@]}"; do
            [ "$a" = "$b" ] && found=1
        done
        if [ "$found" = 1 ]; then
            INJECT_ABIS+=("$a")
        else
            warn "Selected ABI $a is not in $(basename "$SRC_APK") (${APK_ABIS[*]}) - skipped"
        fi
    done
    if [ ${#INJECT_ABIS[@]} -eq 0 ]; then
        die "None of the selected ABIs (${ABIS_SEL[*]}) exist in $(basename "$SRC_APK") (${APK_ABIS[*]})"
    fi
}

resolve_gadgets_for_abis() {
    GADGET_FOR_ABI=()
    local a gab gfile matched=() skipped=()
    if [ "$GADGET_SOURCE" = "local" ]; then
        gab="${GADGET_ABIS[0]}"
        gfile="${GADGET_FILES[0]}"
        for a in "${INJECT_ABIS[@]}"; do
            if [ "$a" = "$gab" ]; then
                matched+=("$a")
                GADGET_FOR_ABI[$a]="$gfile"
            else
                skipped+=("$a")
            fi
        done
        if [ ${#matched[@]} -eq 0 ]; then
            warn "Gadget ABI ($gab) does not match the injection ABIs (${INJECT_ABIS[*]})."
            if [ "$ASSUME_YES" = 1 ] || ask_yn "Inject the gadget into lib/$gab/ anyway?" Y; then
                INJECT_ABIS=("$gab")
                GADGET_FOR_ABI[$gab]="$gfile"
            else
                die "Aborted: gadget ABI mismatch"
            fi
        elif [ ${#skipped[@]} -gt 0 ]; then
            info "Local gadget is $gab only - no gadget for ABI(s): ${skipped[*]}"
            INJECT_ABIS=("${matched[@]}")
        fi
    else
        for a in "${INJECT_ABIS[@]}"; do
            ensure_gadget_file "$a"
            GADGET_FOR_ABI[$a]="${GADGET_BY_ABI[$a]}"
        done
    fi
}

collect_old_signer() {
    local out
    out=$(python3 "$APSIG_PY" "$SRC_APK" 2>/dev/null | head -n 1 || true)
    OLD_SIGNER_SHA=$(printf '%s' "$out" | sed -n 's/.*sha256=\([0-9a-f]\{64\}\).*/\1/p')
    OLD_CERT_B64=$(printf '%s' "$out" | sed -n 's/.*cert_b64=\([A-Za-z0-9+/=]*\).*/\1/p')
    if [ -z "$OLD_SIGNER_SHA" ] && command -v keytool >/dev/null 2>&1; then
        local kt
        kt=$(keytool -printcert -jarfile "$SRC_APK" 2>/dev/null | sed -n 's/^[[:space:]]*SHA256: //p' | head -n 1 | tr -d ':' | tr 'A-F' 'a-f' || true)
        OLD_SIGNER_SHA="$kt"
    fi
}

compute_output_path() {
    local input="$1"
    local base ext
    base="$(basename "$input")"
    ext="${base##*.}"
    base="${base%.*}"
    if [ "${ext,,}" = "aab" ]; then
        ext="apks"
    fi
    local is_dir=0
    if [ ${#APK_LIST[@]} -gt 1 ]; then is_dir=1; fi
    if [ -n "$OUT_PATH" ]; then
        # an explicit file name (*.apk/.xapk/.apks/.apkm) is used verbatim,
        # anything else is treated as an output directory for a single APK
        case "$OUT_PATH" in
            *.apk|*.xapk|*.apks|*.apkm) [ -d "$OUT_PATH" ] && is_dir=1 ;;
            *) is_dir=1 ;;
        esac
        if [ "$is_dir" = 1 ]; then
            mkdir -p "$OUT_PATH"
            FINAL_APK="${OUT_PATH%/}/${base}-frida-${MODE}.${ext}"
        else
            mkdir -p "$(dirname "$OUT_PATH")"
            FINAL_APK="$OUT_PATH"
        fi
    else
        FINAL_APK="$PWD/${base}-frida-${MODE}.${ext}"
    fi
}

build_gadget_config() {
    local cfg=""
    if [ "$MODE" = "script" ]; then
        if [ -n "$ON_CHANGE" ]; then
            cfg=$(python3 -c 'import json,sys; print(json.dumps({"interaction":{"type":"script","path":sys.argv[1],"on_change":sys.argv[2]}}, indent=2))' "$LIB_BASE.script.so" "$ON_CHANGE")
        else
            cfg=$(python3 -c 'import json,sys; print(json.dumps({"interaction":{"type":"script","path":sys.argv[1]}}, indent=2))' "$LIB_BASE.script.so")
        fi
    elif [ "$INTERACTION" = "script-directory" ]; then
        if [ -n "$ON_CHANGE" ]; then
            cfg=$(python3 -c 'import json,sys; print(json.dumps({"interaction":{"type":"script-directory","path":sys.argv[1],"on_change":sys.argv[2]}}, indent=2))' "$SCRIPT_DIR_REMOTE" "$ON_CHANGE")
        else
            cfg=$(python3 -c 'import json,sys; print(json.dumps({"interaction":{"type":"script-directory","path":sys.argv[1]}}, indent=2))' "$SCRIPT_DIR_REMOTE")
        fi
    elif [ "$INTERACTION" = "connect" ]; then
        cfg=$(python3 -c 'import json,sys; print(json.dumps({"interaction":{"type":"connect","address":sys.argv[1],"port":int(sys.argv[2]),"on_load":sys.argv[3]}}, indent=2))' "$CONNECT_HOST" "$CONNECT_PORT" "$ON_LOAD")
    else
        cfg=$(python3 -c 'import json,sys; print(json.dumps({"interaction":{"type":"listen","address":sys.argv[1],"port":int(sys.argv[2]),"on_load":sys.argv[3]}}, indent=2))' "$BIND_ADDR" "${PORT_FINAL:-${PORT:-27043}}" "$ON_LOAD")
    fi
    if ! printf '%s' "$cfg" | python3 -c 'import json,sys; json.load(sys.stdin)' 2>/dev/null; then
        die "Internal error: generated gadget config is not valid JSON"
    fi
    GADGET_CONFIG_JSON="$cfg"
    ok "Gadget config: $(printf '%s' "$cfg" | tr -d '\n' | sed 's/  */ /g')"
}

# Helper: returns owning container ("base" or split rel path) for an ABI.
_abi_owner() {
    local abi="$1"
    if [ "$BUNDLE_MODE" = 1 ] && [ -n "${BUNDLE_ABI_OWNER[$abi]:-}" ]; then
        printf '%s' "${BUNDLE_ABI_OWNER[$abi]}"
    else
        printf 'base'
    fi
}

# Helper: stage a file to add/replace inside a split APK.
SPLIT_STAGE_SEQ=0
_stage_split_file() {
    local rel="$1" arc_path="$2" local_file="$3"
    local key
    key=$(printf '%s' "$rel" | tr '/ ' '__')
    local sdir="$APK_WORK/split_stage/$key"
    mkdir -p "$sdir"
    SPLIT_STAGE_SEQ=$((SPLIT_STAGE_SEQ + 1))
    local dst="$sdir/${SPLIT_STAGE_SEQ}_$(basename "$arc_path")"
    cp -f "$local_file" "$dst"
    local list_file="$sdir/_ops.txt"
    printf 'ADD\t%s\t%s\n' "$arc_path" "$dst" >> "$list_file"
    MODIFIED_SPLITS[$rel]=1
    SPLIT_STAGED_FILES[$rel]="$sdir"
}

_stage_split_remove() {
    local rel="$1" arc_path="$2"
    local key
    key=$(printf '%s' "$rel" | tr '/ ' '__')
    local sdir="$APK_WORK/split_stage/$key"
    mkdir -p "$sdir"
    printf 'REM\t%s\n' "$arc_path" >> "$sdir/_ops.txt"
    MODIFIED_SPLITS[$rel]=1
    SPLIT_STAGED_FILES[$rel]="$sdir"
}

try_fast_elf_patch() {
    local apk_work="$1"
    local axml_in="$apk_work/manifest_orig.xml"
    local axml_out="$apk_work/manifest_patched.xml"
    if ! unzip -p "$SRC_APK" "AndroidManifest.xml" > "$axml_in" 2>/dev/null; then
        return 1
    fi
    local info_json rc=0
    info_json=$(python3 "$AXML_PY" "$axml_in" --out "$axml_out" --set-extract-native-libs 2>"$apk_work/axml.err") || rc=$?
    if [ "$rc" != 0 ]; then
        warn "Fast-ELF binary AXML patch unsupported for this APK (falling back to apktool): $(cat "$apk_work/axml.err" 2>/dev/null || true)"
        return 1
    fi
    APP_PACKAGE=$(python3 -c 'import json,sys; print(json.load(sys.stdin).get("pkg",""))' <<< "$info_json")
    LAUNCHER_ACTIVITY=$(python3 -c 'import json,sys; print(json.load(sys.stdin).get("launcher",""))' <<< "$info_json")
    ORIG_APP_NAME=$(python3 -c 'import json,sys; print(json.load(sys.stdin).get("orig_app",""))' <<< "$info_json")
    local act
    act=$(python3 -c 'import json,sys; print(json.load(sys.stdin).get("action",""))' <<< "$info_json")
    HAVE_JAVA_TARGET=0
    ACTIVE_TARGETS=""
    ok "Fast-ELF binary AXML patched (extractNativeLibs=true, action=$act, skipped apktool!)"
    return 0
}

decode_and_patch() {
    local apk_work="$1" patch_targets="$2"
    [ -n "$APKTOOL_JAR" ] || resolve_apktool
    info "Decompiling with apktool ..."
    local -a dec_args=(d "$SRC_APK" -o "$apk_work/dec" -f)
    if [ "$NO_RES" = 1 ]; then
        dec_args+=(-r)
    fi
    if [ "$TARGET_IS_ELF" = 1 ] && [ "$NO_RES" = 0 ]; then
        dec_args+=(-s)
    fi
    if ! "${APKTOOL[@]}" "${dec_args[@]}" > "$apk_work/apktool_decode.log" 2>&1; then
        tail -n 30 "$apk_work/apktool_decode.log" >&2
        die "apktool decode failed"
    fi
    [ -f "$apk_work/dec/AndroidManifest.xml" ] || die "apktool output is missing AndroidManifest.xml"

    # Under -r (--no-res), apktool leaves AndroidManifest.xml binary.
    if [ "$NO_RES" = 1 ] && [ "$(head -c 2 "$apk_work/dec/AndroidManifest.xml" | od -An -tx1 | tr -d ' \n')" = "0300" ]; then
        if [ "$DEBUGGABLE" = 1 ] || [ "$CLEARTEXT" = 1 ] || [ "$USERCERT" = 1 ]; then
            die "--no-res leaves AndroidManifest.xml binary; remove --no-res when using --debuggable/--cleartext/--user-ca"
        fi
        if [ "$patch_targets" != "none" ] && [ "$patch_targets" != "launcher" ]; then
            die "--no-res leaves AndroidManifest.xml binary; remove --no-res for --target $patch_targets (only launcher/elf supported with --no-res)"
        fi
        local info_json rc=0
        info_json=$(python3 "$AXML_PY" "$apk_work/dec/AndroidManifest.xml" --out "$apk_work/dec/AndroidManifest.xml" --set-extract-native-libs 2>"$apk_work/axml.err") || rc=$?
        if [ "$rc" != 0 ]; then
            die "Binary AXML patch failed under --no-res: $(cat "$apk_work/axml.err" 2>/dev/null || true)"
        fi
        APP_PACKAGE=$(python3 -c 'import json,sys; print(json.load(sys.stdin).get("pkg",""))' <<< "$info_json")
        LAUNCHER_ACTIVITY=$(python3 -c 'import json,sys; print(json.load(sys.stdin).get("launcher",""))' <<< "$info_json")
        ORIG_APP_NAME=$(python3 -c 'import json,sys; print(json.load(sys.stdin).get("orig_app",""))' <<< "$info_json")
        if [ "$patch_targets" = "launcher" ]; then
            [ -n "$LAUNCHER_ACTIVITY" ] || die "--no-res: could not locate MAIN/LAUNCHER activity in binary manifest"
            # Patch only the launcher smali directly without rewriting binary XML
            local rel found_path=""
            rel="${LAUNCHER_ACTIVITY//.//}.smali"
            for d in "$apk_work/dec"/smali*; do
                [ -f "$d/$rel" ] && found_path="$d/$rel" && break
            done
            [ -n "$found_path" ] || die "--no-res: launcher smali not found ($rel)"
            python3 - "$found_path" "$LIB_LOAD_NAME" <<'PY'
import re, sys
path, lib = sys.argv[1], sys.argv[2]
text = open(path, encoding='utf-8').read()
if re.search(r'const-string[^\n]*"%s"[\s\S]{0,240}?loadLibrary' % re.escape(lib), text):
    sys.exit(0)
if not text.endswith('\n'):
    text += '\n'
m = re.search(r'(?m)^\.method\s+static\s+constructor\s+<clinit>\(\)V\s*$', text)
if m:
    end_m = re.search(r'(?m)^\.end method\s*$', text[m.end():])
    if not end_m:
        sys.exit('malformed <clinit>')
    s, e = m.start(), m.end() + end_m.end()
    blk = text[s:e]
    reg_m = re.search(r'(?m)^(\s*\.(?:locals|registers))\s+(\d+)\s*$', blk)
    if reg_m and int(reg_m.group(2)) < 2:
        blk = blk[:reg_m.start()] + reg_m.group(1) + ' 2' + blk[reg_m.end():]
    snip = (
        '    :try_start_fg\n'
        '    const-string v0, "%s"\n\n'
        '    invoke-static {v0}, Ljava/lang/System;->loadLibrary(Ljava/lang/String;)V\n'
        '    :try_end_fg\n'
        '    .catch Ljava/lang/Throwable; {:try_start_fg .. :try_end_fg} :catch_fg\n\n'
        '    goto :goto_fg\n\n'
        '    :catch_fg\n'
        '    move-exception v1\n\n'
        '    :goto_fg\n'
    ) % lib
    lines = blk.split('\n')
    ins = next((i for i in range(1, len(lines)) if lines[i].strip() and not lines[i].strip().startswith(('.', '#', ':'))), None)
    if ins is None:
        sys.exit('cannot locate insertion point in <clinit>')
    blk = '\n'.join(lines[:ins]) + '\n' + snip + '\n'.join(lines[ins:])
    text = text[:s] + blk + text[e:]
else:
    text += (
        '\n.method static constructor <clinit>()V\n'
        '    .locals 2\n\n'
        '    :try_start_fg\n'
        '    const-string v0, "%s"\n\n'
        '    invoke-static {v0}, Ljava/lang/System;->loadLibrary(Ljava/lang/String;)V\n'
        '    :try_end_fg\n'
        '    .catch Ljava/lang/Throwable; {:try_start_fg .. :try_end_fg} :catch_fg\n\n'
        '    goto :goto_fg\n\n'
        '    :catch_fg\n'
        '    move-exception v1\n\n'
        '    :goto_fg\n'
        '    return-void\n'
        '.end method\n'
    ) % lib
open(path, 'w', encoding='utf-8').write(text)
PY
            HAVE_JAVA_TARGET=1
            ACTIVE_TARGETS="launcher"
            ok "Patched binary manifest (extractNativeLibs=true) + launcher smali under --no-res"
        else
            HAVE_JAVA_TARGET=0
            ACTIVE_TARGETS=""
            ok "Patched binary manifest (extractNativeLibs=true) under --no-res"
        fi
        return 0
    fi

    local flags_csv=""
    [ "$DEBUGGABLE" = 1 ] && flags_csv+="debuggable,"
    [ "$CLEARTEXT" = 1 ] && flags_csv+="cleartext,"
    [ "$USERCERT" = 1 ] && flags_csv+="userca,"
    flags_csv="${flags_csv%,}"

    local -a patch_cmd=(
        python3 "$WORK/patch_dec.py" "$apk_work/dec"
        --lib "$LIB_LOAD_NAME"
        --targets "$patch_targets"
        --flags "$flags_csv"
        --wrapper-class "$EFF_WRAPPER_CLASS"
        --provider-class "$EFF_PROVIDER_CLASS"
        --authority "$EFF_PROVIDER_AUTHORITY"
        --nsc-name "$EFF_NSC_NAME"
    )
    [ "$SAME_DEX" = 1 ] && patch_cmd+=(--same-dex)

    if ! "${patch_cmd[@]}" > "$apk_work/patch.txt" 2> "$apk_work/patch.err"; then
        cat "$apk_work/patch.err" >&2
        die "Failed to patch AndroidManifest.xml / smali"
    fi
    APP_PACKAGE=$(sed -n 's/^pkg=//p' "$apk_work/patch.txt" | head -n 1)
    LAUNCHER_ACTIVITY=$(sed -n 's/^launcher=//p' "$apk_work/patch.txt" | head -n 1)
    ORIG_APP_NAME=$(sed -n 's/^orig_app=//p' "$apk_work/patch.txt" | head -n 1)
    ACTIVE_TARGETS=$(sed -n 's/^targets=//p' "$apk_work/patch.txt" | head -n 1)
    local actions
    actions=$(sed -n 's/^actions=//p' "$apk_work/patch.txt" | head -n 1)
    if [ -n "$ACTIVE_TARGETS" ]; then HAVE_JAVA_TARGET=1; else HAVE_JAVA_TARGET=0; fi
    ok "Manifest/smali patched: ${actions:-no changes}"
}

inject_libs() {
    local dec="$1" fast_mode="${2:-0}" abi src d owner cfg_file rel entry
    # Clean known previous gadget artifacts in base (when decoded)
    if [ "$fast_mode" = 0 ] && [ -d "$dec/lib" ]; then
        for d in "$dec"/lib/*; do
            [ -d "$d" ] || continue
            rm -f "$d/libfrida-gadget.so" "$d/libfrida-gadget.config.so" "$d/libfrida-gadget.script.so" \
                  "$d/$LIB_NAME" "$d/$LIB_BASE.config.so" "$d/$LIB_BASE.script.so"
        done
    elif [ "$fast_mode" = 1 ]; then
        while IFS= read -r entry; do
            [ -n "$entry" ] && _stage_split_remove "__BASE__" "$entry"
        done < <(unzip -Z1 "$SRC_APK" 2>/dev/null | grep -E "^lib/[^/]+/(libfrida-gadget|${LIB_BASE//-/\\-})(\\.config|\\.script)?\\.so$" || true)
    fi

    # Clean known previous gadget artifacts in split APKs (if any)
    if [ "$BUNDLE_MODE" = 1 ]; then
        for rel in "${BUNDLE_SPLITS_REL[@]}"; do
            while IFS= read -r entry; do
                [ -n "$entry" ] && _stage_split_remove "$rel" "$entry"
            done < <(unzip -Z1 "$BUNDLE_DIR/$rel" 2>/dev/null | grep -E "^lib/[^/]+/(libfrida-gadget|${LIB_BASE//-/\\-})(\\.config|\\.script)?\\.so$" || true)
        done
    fi

    cfg_file="$APK_WORK/gadget.config.so"
    printf '%s\n' "$GADGET_CONFIG_JSON" > "$cfg_file"

    for abi in "${INJECT_ABIS[@]}"; do
        src="${GADGET_FOR_ABI[$abi]:-}"
        if [ -z "$src" ] || [ ! -f "$src" ]; then
            die "No gadget file resolved for ABI $abi"
        fi
        owner=$(_abi_owner "$abi")
        local extra=""
        [ "$MODE" = "script" ] && extra=" + $LIB_BASE.script.so"
        if [ "$owner" != "base" ]; then
            _stage_split_file "$owner" "lib/$abi/$LIB_NAME" "$src"
            _stage_split_file "$owner" "lib/$abi/$LIB_BASE.config.so" "$cfg_file"
            if [ "$MODE" = "script" ]; then
                _stage_split_file "$owner" "lib/$abi/$LIB_BASE.script.so" "$CUR_COMBINED_JS"
            fi
            ok "Staged lib/$abi/$LIB_NAME + $LIB_BASE.config.so$extra into split $owner"
        elif [ "$fast_mode" = 1 ]; then
            _stage_split_file "__BASE__" "lib/$abi/$LIB_NAME" "$src"
            _stage_split_file "__BASE__" "lib/$abi/$LIB_BASE.config.so" "$cfg_file"
            if [ "$MODE" = "script" ]; then
                _stage_split_file "__BASE__" "lib/$abi/$LIB_BASE.script.so" "$CUR_COMBINED_JS"
            fi
            ok "Staged lib/$abi/$LIB_NAME + $LIB_BASE.config.so$extra into base APK (fast-elf)"
        else
            mkdir -p "$dec/lib/$abi"
            cp -f "$src" "$dec/lib/$abi/$LIB_NAME"
            cp -f "$cfg_file" "$dec/lib/$abi/$LIB_BASE.config.so"
            if [ "$MODE" = "script" ]; then
                cp -f "$CUR_COMBINED_JS" "$dec/lib/$abi/$LIB_BASE.script.so"
            fi
            ok "Injected lib/$abi/$LIB_NAME + $LIB_BASE.config.so$extra"
        fi
    done
}

apply_elf_patch() {
    local apk_work="$1" fast_mode="${2:-0}"
    local target="$ELF_TARGET" a owner f bn arc_path res warn_str min_al=0
    [ "$PAGE_ALIGN_FINAL" = "16" ] && min_al=16384

    # Auto-discover target native library across BOTH base APK and ABI splits
    if [ -z "$target" ]; then
        for a in "${INJECT_ABIS[@]}"; do
            owner=$(_abi_owner "$a")
            local container="$SRC_APK"
            [ "$owner" != "base" ] && container="$BUNDLE_DIR/$owner"
            if unzip -Z1 "$container" 2>/dev/null | grep -qxF "lib/$a/libflutter.so"; then
                target="libflutter.so"
                break
            fi
        done
    fi
    if [ -z "$target" ]; then
        for a in "${INJECT_ABIS[@]}"; do
            owner=$(_abi_owner "$a")
            local container="$SRC_APK"
            [ "$owner" != "base" ] && container="$BUNDLE_DIR/$owner"
            while IFS= read -r arc_path; do
                [ -n "$arc_path" ] || continue
                bn="$(basename "$arc_path")"
                case "$bn" in
                    "$LIB_NAME"|"$LIB_BASE.config.so"|"$LIB_BASE.script.so"|libfrida-gadget.so|libfrida-gadget.config.so|libfrida-gadget.script.so) continue ;;
                esac
                target="$bn"
                break
            done < <(unzip -Z1 "$container" 2>/dev/null | grep -E "^lib/${a}/[^/]+\.so$" | sort || true)
            [ -n "$target" ] && break
        done
    fi
    [ -n "$target" ] || die "No native library found to patch with DT_NEEDED (pass --elf-target LIB)"

    local patched=0
    for a in "${INJECT_ABIS[@]}"; do
        owner=$(_abi_owner "$a")
        local rem_arg=""
        [ "$LIB_NAME" != "libfrida-gadget.so" ] && rem_arg="libfrida-gadget.so"
        if [ "$owner" != "base" ]; then
            local container="$BUNDLE_DIR/$owner"
            if ! unzip -Z1 "$container" 2>/dev/null | grep -qxF "lib/$a/$target"; then
                warn "ELF target $target is not present in split $owner for ABI $a - skipped"
                continue
            fi
            mkdir -p "$apk_work/elf_work/$a"
            f="$apk_work/elf_work/$a/$target"
            unzip -p "$container" "lib/$a/$target" > "$f"
            chmod u+w "$f"
            res=$(python3 "$ELF_PY" patch "$f" --add "$LIB_NAME" --remove "$rem_arg" --backend "$ELF_BACKEND" --min-align "$min_al") \
                || die "ELF DT_NEEDED patch failed on $owner:lib/$a/$target"
            _stage_split_file "$owner" "lib/$a/$target" "$f"
            warn_str=$(printf '%s' "$res" | sed -n 's/.*warn=//p')
            ok "ELF patched ($owner): lib/$a/$target DT_NEEDED += $LIB_NAME ($res)"
            [ -n "$warn_str" ] && warn "ELF PT_LOAD alignment warning for lib/$a/$target: $warn_str"
            patched=1
        elif [ "$fast_mode" = 1 ]; then
            if ! unzip -Z1 "$SRC_APK" 2>/dev/null | grep -qxF "lib/$a/$target"; then
                warn "ELF target $target is not present in base APK for ABI $a - skipped"
                continue
            fi
            mkdir -p "$apk_work/elf_work/$a"
            f="$apk_work/elf_work/$a/$target"
            unzip -p "$SRC_APK" "lib/$a/$target" > "$f"
            chmod u+w "$f"
            res=$(python3 "$ELF_PY" patch "$f" --add "$LIB_NAME" --remove "$rem_arg" --backend "$ELF_BACKEND" --min-align "$min_al") \
                || die "ELF DT_NEEDED patch failed on base:lib/$a/$target"
            _stage_split_file "__BASE__" "lib/$a/$target" "$f"
            warn_str=$(printf '%s' "$res" | sed -n 's/.*warn=//p')
            ok "ELF patched (base fast-elf): lib/$a/$target DT_NEEDED += $LIB_NAME ($res)"
            [ -n "$warn_str" ] && warn "ELF PT_LOAD alignment warning for lib/$a/$target: $warn_str"
            patched=1
        else
            f="$apk_work/dec/lib/$a/$target"
            if [ ! -f "$f" ]; then
                warn "ELF target $target is not present for ABI $a - skipped"
                continue
            fi
            chmod u+w "$f"
            res=$(python3 "$ELF_PY" patch "$f" --add "$LIB_NAME" --remove "$rem_arg" --backend "$ELF_BACKEND" --min-align "$min_al") \
                || die "ELF DT_NEEDED patch failed on lib/$a/$target"
            warn_str=$(printf '%s' "$res" | sed -n 's/.*warn=//p')
            ok "ELF patched: lib/$a/$target DT_NEEDED += $LIB_NAME ($res)"
            [ -n "$warn_str" ] && warn "ELF PT_LOAD alignment warning for lib/$a/$target: $warn_str"
            patched=1
        fi
    done
    [ "$patched" = 1 ] || die "Could not patch any ABI (target $target missing)"
    ELF_INJECTED="$target"
}

apply_staged_zip_ops() {
    local rel="$1" in_apk="$2" out_apk="$3"
    local key sdir ops_file
    key=$(printf '%s' "$rel" | tr '/ ' '__')
    sdir="$APK_WORK/split_stage/$key"
    ops_file="$sdir/_ops.txt"
    [ -f "$ops_file" ] || { cp -f "$in_apk" "$out_apk"; return 0; }
    local -a args=(python3 "$SPLIT_PY" patch-zip "$in_apk" "$out_apk" --mode "$COMPRESS_MODE" --lib-base "$LIB_BASE")
    local kind arc src
    while IFS=$'\t' read -r kind arc src; do
        [ -n "$kind" ] || continue
        if [ "$kind" = "REM" ]; then
            args+=(--remove "$arc")
        elif [ "$kind" = "ADD" ]; then
            args+=(--add "${arc}=${src}")
        fi
    done < "$ops_file"
    "${args[@]}" || die "Failed to rewrite zip $rel"
}

apply_compression() {
    local dec="$1" out
    out=$(python3 "$WORK/set_compression.py" "$dec" "$COMPRESS_MODE" "$LIB_BASE") || die "Failed to update apktool.yml doNotCompress"
    ok "$out"
}

verify_build() {
    local apk_work="$1"
    local unsigned="$apk_work/unsigned.apk"
    if ! unzip -tqq "$unsigned" > "$apk_work/unzip_test.log" 2>&1; then
        tail -n 10 "$apk_work/unzip_test.log" >&2
        die "Post-build check failed: rebuilt APK is not a valid zip"
    fi
    local listing a abi0 owner target_zip first_gadget_zip="" first_gadget_abi=""
    listing=$(unzip -Z1 "$unsigned")
    abi0="${INJECT_ABIS[0]}"

    for a in "${INJECT_ABIS[@]}"; do
        owner=$(_abi_owner "$a")
        if [ "$owner" != "base" ]; then
            target_zip="$apk_work/split_rebuilt/$(printf '%s' "$owner" | tr '/ ' '__').apk"
            [ -f "$target_zip" ] || die "Post-build check failed: rebuilt split missing for $owner"
        else
            target_zip="$unsigned"
        fi
        local zlist
        zlist=$(unzip -Z1 "$target_zip")
        if ! printf '%s\n' "$zlist" | grep -qxF "lib/$a/$LIB_NAME"; then
            die "Post-build check failed: lib/$a/$LIB_NAME missing from $owner"
        fi
        if ! printf '%s\n' "$zlist" | grep -qxF "lib/$a/$LIB_BASE.config.so"; then
            die "Post-build check failed: lib/$a/$LIB_BASE.config.so missing from $owner"
        fi
        if [ "$MODE" = "script" ]; then
            if ! printf '%s\n' "$zlist" | grep -qxF "lib/$a/$LIB_BASE.script.so"; then
                die "Post-build check failed: lib/$a/$LIB_BASE.script.so missing from $owner"
            fi
        fi
        if [ -z "$first_gadget_zip" ]; then
            first_gadget_zip="$target_zip"
            first_gadget_abi="$a"
        fi
    done

    local cfg
    cfg=$(unzip -p "$first_gadget_zip" "lib/$first_gadget_abi/$LIB_BASE.config.so")
    if ! printf '%s' "$cfg" | python3 -c 'import json,sys; d=json.load(sys.stdin); t=d["interaction"]["type"]; assert t in ("listen","connect","script","script-directory"), t; print("config JSON OK: interaction=" + t)' > "$apk_work/cfgcheck.log" 2>&1; then
        cat "$apk_work/cfgcheck.log" >&2
        die "Post-build check failed: gadget config JSON is invalid"
    fi
    ok "$(cat "$apk_work/cfgcheck.log")"

    if [ "$HAVE_JAVA_TARGET" = 1 ]; then
        local found=0 d
        while IFS= read -r d; do
            [ -n "$d" ] || continue
            unzip -p "$unsigned" "$d" > "$apk_work/dexcheck.bin"
            if grep -aqF -- "$LIB_LOAD_NAME" "$apk_work/dexcheck.bin"; then
                found=1
                break
            fi
        done < <(printf '%s\n' "$listing" | grep -E '^classes[0-9]*\.dex$' || true)
        rm -f "$apk_work/dexcheck.bin"
        if [ "$found" != 1 ]; then
            die "Post-build check failed: loadLibrary name '$LIB_LOAD_NAME' not found in classes*.dex"
        fi
        ok "Post-build check: loadLibrary(\"$LIB_LOAD_NAME\") is present in the rebuilt dex"
    fi

    if [ "$TARGET_IS_ELF" = 1 ] && [ -n "$ELF_INJECTED" ]; then
        local e_owner e_zip
        e_owner=$(_abi_owner "$first_gadget_abi")
        e_zip="$unsigned"
        [ "$e_owner" != "base" ] && e_zip="$apk_work/split_rebuilt/$(printf '%s' "$e_owner" | tr '/ ' '__').apk"
        unzip -p "$e_zip" "lib/$first_gadget_abi/$ELF_INJECTED" > "$apk_work/elfcheck.so"
        if ! python3 "$ELF_PY" needed "$apk_work/elfcheck.so" | grep -qxF "$LIB_NAME"; then
            die "Post-build check failed: $ELF_INJECTED has no DT_NEEDED entry $LIB_NAME"
        fi
        local align_line
        align_line=$(python3 "$ELF_PY" check-align "$apk_work/elfcheck.so" --min 16384 2>&1 || true)
        ok "Post-build check: DT_NEEDED $LIB_NAME present in $ELF_INJECTED ($align_line)"
    fi

    python3 - "$first_gadget_zip" "lib/$first_gadget_abi/$LIB_NAME" <<'PY' > "$apk_work/comp.log"
import sys, zipfile
z = zipfile.ZipFile(sys.argv[1])
info = z.getinfo(sys.argv[2])
method = 'stored' if info.compress_type == zipfile.ZIP_STORED else 'deflated'
print('%s: %s (%d -> %d bytes)' % (sys.argv[2], method, info.file_size, info.compress_size))
PY
    ok "Gadget compression: $(cat "$apk_work/comp.log")"
    ok "Post-build checks passed (zip integrity, gadget entries, config JSON$([ "$HAVE_JAVA_TARGET" = 1 ] && printf ', dex string'))"
}

sign_base_apk() {
    local apk_work="$1"
    local aligned="$apk_work/aligned.apk" signed="$apk_work/signed.apk"
    info "Signing ..."
    if ! FG_KS_PASS="$KS_PASS" FG_KEY_PASS="$KEY_PASS" "$APKSIGNER" sign \
            --ks "$KS_PATH" --ks-key-alias "$KS_ALIAS" \
            --ks-pass env:FG_KS_PASS --key-pass env:FG_KEY_PASS \
            --v4-signing-enabled false \
            --out "$signed" "$aligned" > "$apk_work/sign.log" 2>&1; then
        cat "$apk_work/sign.log" >&2
        die "apksigner sign failed"
    fi
    if ! "$APKSIGNER" verify --verbose --print-certs "$signed" > "$apk_work/verify.log" 2>&1; then
        cat "$apk_work/verify.log" >&2
        die "apksigner verify failed"
    fi
    if ! zipalign_check_file "$signed" > "$apk_work/zipalign_check.log" 2>&1; then
        cat "$apk_work/zipalign_check.log" >&2
        die "zipalign (${PAGE_ALIGN_FINAL} KB) check failed on the signed APK"
    fi
    local out
    out=$(python3 "$APSIG_PY" "$signed" 2>/dev/null | head -n 1 || true)
    NEW_SIGNER_SHA=$(printf '%s' "$out" | sed -n 's/.*sha256=\([0-9a-f]\{64\}\).*/\1/p')
    ok "Signed and verified (page-align=${PAGE_ALIGN_FINAL} KB, v4 signing disabled, no .idsig)"
}

pack_bundle() {
    local apk_work="$1" signed_base="$2"
    local out_dir="$apk_work/bundle_out"
    rm -rf "$out_dir"
    mkdir -p "$out_dir"
    cp -a "$BUNDLE_DIR/." "$out_dir/"
    cp -f "$signed_base" "$out_dir/$BUNDLE_BASE_REL"
    local rel split src_split aligned_split tmp key
    for rel in "${BUNDLE_SPLITS_REL[@]}"; do
        split="$out_dir/$rel"
        key=$(printf '%s' "$rel" | tr '/ ' '__')
        src_split="$split"
        if [ "${MODIFIED_SPLITS[$rel]:-0}" = "1" ]; then
            local rebuilt="$apk_work/split_rebuilt/${key}.apk"
            if [ -f "$rebuilt" ]; then
                src_split="$rebuilt"
            fi
            aligned_split="$apk_work/split_aligned_${key}.apk"
            zipalign_file "$src_split" "$aligned_split" || die "zipalign failed for modified split $rel"
            src_split="$aligned_split"
        fi
        tmp="$apk_work/split_${key}.signed"
        info "Signing split${MODIFIED_SPLITS[$rel]:+ (modified)}: $rel"
        if ! FG_KS_PASS="$KS_PASS" FG_KEY_PASS="$KEY_PASS" "$APKSIGNER" sign \
                --ks "$KS_PATH" --ks-key-alias "$KS_ALIAS" \
                --ks-pass env:FG_KS_PASS --key-pass env:FG_KEY_PASS \
                --v4-signing-enabled false --out "$tmp" "$src_split" > "$apk_work/sign_split.log" 2>&1; then
            cat "$apk_work/sign_split.log" >&2
            die "apksigner sign failed for split $rel"
        fi
        if [ "${MODIFIED_SPLITS[$rel]:-0}" = "1" ]; then
            zipalign_check_file "$tmp" > "$apk_work/zipalign_split.log" 2>&1 || die "zipalign check failed on signed split $rel"
        fi
        mv -f "$tmp" "$split"
    done
    python3 - "$out_dir" "$apk_work/bundle.zip" <<'PY'
import os, sys, zipfile
root, out = sys.argv[1], sys.argv[2]
with zipfile.ZipFile(out, 'w', zipfile.ZIP_DEFLATED, allowZip64=True) as z:
    for dp, dn, fns in os.walk(root):
        dn.sort()
        fns.sort()
        for fn in fns:
            p = os.path.join(dp, fn)
            z.write(p, os.path.relpath(p, root))
PY
    rm -f "$FINAL_APK"
    mv -f "$apk_work/bundle.zip" "$FINAL_APK"
    BUNDLE_OUT_DIR="$out_dir"
    ok "Repacked split bundle: $FINAL_APK"
}

print_result() {
    local input="$1" apk_work="$2"
    local size sha signer schemes
    size=$(stat -c '%s' "$FINAL_APK" 2>/dev/null || stat -f '%z' "$FINAL_APK")
    sha=$(sha256sum "$FINAL_APK" | awk '{print $1}')
    signer=$(sed -n 's/^Signer #1 certificate DN: //p' "$apk_work/verify.log" | head -n 1)
    schemes=$(grep -E '^Verified using v[123](\.[0-9])? scheme.*: true' "$apk_work/verify.log" | sed 's/^Verified using //; s/ scheme.*//' | tr '\n' ' ' | sed 's/ *$//' || true)

    printf '\n%s==================== RESULT ====================%s\n' "$C_BOLD" "$C_RESET" >&2
    printf '  Output   : %s\n' "$FINAL_APK" >&2
    printf '  Size     : %s bytes\n' "$size" >&2
    printf '  SHA-256  : %s\n' "$sha" >&2
    if [ "$MODE" = "script" ]; then
        if [ ${#JS_FILES[@]} -eq 1 ]; then
            printf '  Mode     : script (auto-loads 1 embedded script)\n' >&2
        else
            printf '  Mode     : script (auto-loads %d embedded scripts, combined in one payload)\n' "${#JS_FILES[@]}" >&2
        fi
        local fjs
        for fjs in "${JS_FILES[@]}"; do
            printf '             - %s\n' "$fjs" >&2
        done
    elif [ "$INTERACTION" = "connect" ]; then
        printf '  Mode     : normal - connect back to %s:%s, on_load=%s\n' "$CONNECT_HOST" "$CONNECT_PORT" "$ON_LOAD" >&2
    elif [ "$INTERACTION" = "script-directory" ]; then
        printf '  Mode     : script-directory (%s%s)\n' "$SCRIPT_DIR_REMOTE" "${ON_CHANGE:+, on_change=$ON_CHANGE}" >&2
    else
        printf '  Mode     : normal - listen on %s:%s, on_load=%s\n' "$BIND_ADDR" "$PORT_FINAL" "$ON_LOAD" >&2
    fi
    if [ "$TARGET_IS_ELF" = 1 ]; then
        printf '  Gadget   : %s (DT_NEEDED into %s, no loadLibrary call)\n' "$LIB_NAME" "${ELF_INJECTED:-<lib>}" >&2
    else
        printf '  Gadget   : %s (loadLibrary("%s"))\n' "$LIB_NAME" "$LIB_LOAD_NAME" >&2
    fi
    if [ "$TARGET_IS_ELF" = 1 ]; then
        printf '  Targets  : ELF DT_NEEDED (patched %s; no loadLibrary string in dex)\n' "${ELF_INJECTED:-?}" >&2
    else
        printf '  Targets  : %s\n' "${ACTIVE_TARGETS:-launcher}" >&2
    fi
    printf '  ABIs     : %s\n' "${INJECT_ABIS[*]}" >&2
    printf '  Compress : %s | page-align=%s KB\n' "$COMPRESS_MODE" "$PAGE_ALIGN_FINAL" >&2
    printf '  Signer   : %s\n' "${signer:-$KS_ALIAS}" >&2
    if [ -n "$OLD_SIGNER_SHA" ] && [ -n "$NEW_SIGNER_SHA" ]; then
        if [ "$OLD_SIGNER_SHA" = "$NEW_SIGNER_SHA" ]; then
            printf '  Signer SHA-256 : %s (unchanged)\n' "$NEW_SIGNER_SHA" >&2
        else
            printf '  Signer SHA-256 : %s\n               -> %s (changed; adb uninstall needed)\n' "$OLD_SIGNER_SHA" "$NEW_SIGNER_SHA" >&2
        fi
    elif [ -n "$NEW_SIGNER_SHA" ]; then
        printf '  Signer SHA-256 : %s\n' "$NEW_SIGNER_SHA" >&2
    fi
    printf '  Schemes  : %s\n' "${schemes:-v3}" >&2
    if [ "$BUNDLE_MODE" = 1 ]; then
        printf '  Bundle   : %s (base %s + %d split(s))\n' "$BUNDLE_KIND" "$BUNDLE_BASE_REL" "${#BUNDLE_SPLITS_REL[@]}" >&2
    fi
    printf '%s================================================%s\n' "$C_BOLD" "$C_RESET" >&2

    printf '\nInstall:\n' >&2
    printf '  adb uninstall %s   # only needed if the original signature differs\n' "${APP_PACKAGE:-<package>}" >&2
    if [ "$BUNDLE_MODE" = 1 ]; then
        if [ -n "${BUNDLE_OUT_DIR:-}" ] && [ -d "$BUNDLE_OUT_DIR" ]; then
            printf '  adb install-multiple' >&2
            printf ' "%s"' "$BUNDLE_OUT_DIR/$BUNDLE_BASE_REL" >&2
            local rel_b
            for rel_b in "${BUNDLE_SPLITS_REL[@]}"; do
                printf ' "%s"' "$BUNDLE_OUT_DIR/$rel_b" >&2
            done
            printf '\n' >&2
        else
            printf '  adb install-multiple <base.apk + split apks from the repacked bundle>\n' >&2
        fi
    else
        printf '  adb install "%s"\n' "$FINAL_APK" >&2
    fi
    if [ "$MODE" = "listen" ] && [ "$INTERACTION" = "listen" ]; then
        printf '\nThen attach (the app waits on its splash until you do):\n' >&2
        printf '  adb forward tcp:%s tcp:%s\n' "$PORT_FINAL" "$PORT_FINAL" >&2
        printf '  frida -H 127.0.0.1:%s -n Gadget -l your_script.js\n' "$PORT_FINAL" >&2
    elif [ "$MODE" = "listen" ] && [ "$INTERACTION" = "connect" ]; then
        printf '\nConnect-back mode: the app connects to %s:%s. On this computer run:\n' "$CONNECT_HOST" "$CONNECT_PORT" >&2
        printf '  frida-portal --cluster-endpoint=0.0.0.0:27052 --control-endpoint=0.0.0.0:%s\n' "$CONNECT_PORT" >&2
        printf '  frida -H %s:%s -n Gadget -l your_script.js\n' "$CONNECT_HOST" "$CONNECT_PORT" >&2
    elif [ "$MODE" = "listen" ] && [ "$INTERACTION" = "script-directory" ]; then
        printf '\nScript-directory mode: push scripts to %s on the device (live reload: %s):\n' "$SCRIPT_DIR_REMOTE" "${ON_CHANGE:-default}" >&2
        printf '  adb shell mkdir -p "%s"\n' "$SCRIPT_DIR_REMOTE" >&2
        printf '  adb push your_script.js "%s/"\n' "$SCRIPT_DIR_REMOTE" >&2
        printf '  adb logcat | grep -i frida\n' >&2
    else
        printf '\nScript mode: the embedded JS runs automatically at launch (watch it with: adb logcat | grep -i frida).\n' >&2
    fi
    if [ "$TARGET_IS_ELF" = 1 ]; then
        printf '\nELF DT_NEEDED mode: no loadLibrary() string was added to the dex; the gadget loads with %s.\n' "${ELF_INJECTED:-<lib>}" >&2
    fi
}

device_handoff() {
    local final="$1" pkg="$2"
    [ "$DO_ADB" = 1 ] || return 0
    if [ -z "$ADB_BIN" ]; then
        warn "adb not found - skipping device handoff"
        return 0
    fi
    local adb=("$ADB_BIN")
    local devs dlist=() clean=() d
    devs=$("$ADB_BIN" devices 2>/dev/null | awk 'NR>1 && $2=="device" {print $1}' || true)
    mapfile -t dlist <<< "$devs"
    for d in "${dlist[@]}"; do [ -n "$d" ] && clean+=("$d"); done
    dlist=("${clean[@]}")
    if [ ${#dlist[@]} -eq 0 ]; then
        warn "No adb device in 'device' state - skipping handoff"
        return 0
    fi
    if [ -n "$ADB_SERIAL" ]; then
        local found=0
        for d in "${dlist[@]}"; do [ "$d" = "$ADB_SERIAL" ] && found=1; done
        if [ "$found" != 1 ]; then
            warn "Serial $ADB_SERIAL is not connected (${dlist[*]}) - skipping handoff"
            return 0
        fi
        adb+=(-s "$ADB_SERIAL")
    elif [ ${#dlist[@]} -gt 1 ]; then
        warn "Multiple devices connected (${dlist[*]}) and no --serial - skipping handoff"
        return 0
    fi

    if [ -n "$pkg" ] && [ -n "$OLD_SIGNER_SHA" ] && [ -n "$NEW_SIGNER_SHA" ] && [ "$OLD_SIGNER_SHA" != "$NEW_SIGNER_SHA" ]; then
        warn "Signature differs from the original APK - the installed app must be uninstalled first."
        if [ "$ASSUME_YES" = 1 ] || ask_yn "Run adb uninstall $pkg?" Y; then
            "${adb[@]}" uninstall "$pkg" >/dev/null 2>&1 || true
        else
            return 0
        fi
    fi

    local inst_out="" inst_rc=0 do_install=0 do_uninstall_msg=""
    if [ "$BUNDLE_MODE" = 1 ] && [ -n "${BUNDLE_OUT_DIR:-}" ] && [ -d "$BUNDLE_OUT_DIR" ]; then
        if [ "$ASSUME_YES" = 1 ] || ask_yn "Install base + ${#BUNDLE_SPLITS_REL[@]} split(s) with adb install-multiple?" Y; then
            do_install=1
            local -a inst_apks=()
            local rel
            inst_apks+=("$BUNDLE_OUT_DIR/$BUNDLE_BASE_REL")
            for rel in "${BUNDLE_SPLITS_REL[@]}"; do
                inst_apks+=("$BUNDLE_OUT_DIR/$rel")
            done
            info "Installing ${#inst_apks[@]} APK(s) with adb install-multiple ..."
            inst_out=$("${adb[@]}" install-multiple -r "${inst_apks[@]}" 2>&1) || inst_rc=$?
        fi
    else
        if [ "$ASSUME_YES" = 1 ] || ask_yn "Install $final with adb?" Y; then
            do_install=1
            info "Installing $final ..."
            inst_out=$("${adb[@]}" install -r "$final" 2>&1) || inst_rc=$?
        fi
    fi
    if [ "$do_install" = 0 ]; then
        return 0
    fi
    if [ "$inst_rc" != 0 ]; then
        warn "adb install failed:"
        printf '%s\n' "$inst_out" >&2
        return 0
    fi
    ok "Installed: $(printf '%s' "$inst_out" | tail -n 1)"

    if [ -n "$pkg" ]; then
        if [ -n "$LAUNCHER_ACTIVITY" ]; then
            "${adb[@]}" shell am start -n "$pkg/$LAUNCHER_ACTIVITY" >/dev/null 2>&1 || true
        else
            "${adb[@]}" shell monkey -p "$pkg" -c android.intent.category.LAUNCHER 1 >/dev/null 2>&1 || true
        fi
        ok "Launched $pkg"
    fi

    local serial_arg=""
    [ -n "$ADB_SERIAL" ] && serial_arg=" -s $ADB_SERIAL"
    if [ "$MODE" = "script" ]; then
        printf '\nScript mode: the embedded script runs at launch. Watch it with:\n  adb%s logcat | grep -i frida\n' "$serial_arg" >&2
    elif [ "$INTERACTION" = "script-directory" ]; then
        printf '\nScript-directory mode: push scripts to %s:\n  adb%s shell mkdir -p "%s"\n  adb%s push your_script.js "%s/"\n  adb%s logcat | grep -i frida\n' \
            "$SCRIPT_DIR_REMOTE" "$serial_arg" "$SCRIPT_DIR_REMOTE" "$serial_arg" "$SCRIPT_DIR_REMOTE" "$serial_arg" >&2
    elif [ "$INTERACTION" = "connect" ]; then
        printf '\nConnect-back mode: the app connects to %s:%s. On this computer run:\n' "$CONNECT_HOST" "$CONNECT_PORT" >&2
        printf '  frida-portal --cluster-endpoint=0.0.0.0:27052 --control-endpoint=0.0.0.0:%s\n' "$CONNECT_PORT" >&2
        printf '  frida -H %s:%s -n Gadget -l your_script.js\n' "$CONNECT_HOST" "$CONNECT_PORT" >&2
    else
        if "${adb[@]}" forward "tcp:$PORT_FINAL" "tcp:$PORT_FINAL" >/dev/null 2>&1; then
            ok "adb forward tcp:$PORT_FINAL tcp:$PORT_FINAL"
        else
            warn "adb forward failed"
        fi
        printf '\nAttach (the app waits at startup until you do):\n  frida -H 127.0.0.1:%s -n Gadget -l your_script.js\n' "$PORT_FINAL" >&2
        if [ "$ASSUME_YES" = 0 ] && command -v frida >/dev/null 2>&1; then
            if ask_yn "Run 'frida -H 127.0.0.1:$PORT_FINAL -n Gadget' now?" N; then
                frida -H "127.0.0.1:$PORT_FINAL" -n Gadget || true
            fi
        fi
    fi
}

pull_from_device() {
    local pkg="$1"
    [ -n "$ADB_BIN" ] || die "--from-device requires adb in PATH"
    local adb=("$ADB_BIN")
    local devs dlist=() clean=() d
    devs=$("$ADB_BIN" devices 2>/dev/null | awk 'NR>1 && $2=="device" {print $1}' || true)
    mapfile -t dlist <<< "$devs"
    for d in "${dlist[@]}"; do [ -n "$d" ] && clean+=("$d"); done
    dlist=("${clean[@]}")
    [ ${#dlist[@]} -gt 0 ] || die "--from-device: no adb device in 'device' state"
    if [ -n "$ADB_SERIAL" ]; then
        adb+=(-s "$ADB_SERIAL")
    elif [ ${#dlist[@]} -gt 1 ]; then
        die "--from-device: multiple devices connected (${dlist[*]}); pass --serial SERIAL"
    fi
    info "Querying APK paths for $pkg via adb ..."
    local -a paths=()
    local line
    while IFS= read -r line; do
        line="${line%$'\r'}"
        case "$line" in
            package:*) paths+=("${line#package:}") ;;
        esac
    done < <("${adb[@]}" shell pm path "$pkg" 2>/dev/null || true)
    [ ${#paths[@]} -gt 0 ] || die "--from-device: package '$pkg' not found on device"
    local pull_dir="$WORK/pulled_$pkg"
    mkdir -p "$pull_dir"
    local p bn idx=0
    local -a local_apks=()
    for p in "${paths[@]}"; do
        idx=$((idx + 1))
        bn="$(basename "$p")"
        info "Pulling $p ..."
        "${adb[@]}" pull "$p" "$pull_dir/$bn" >/dev/null || die "adb pull failed for $p"
        local_apks+=("$pull_dir/$bn")
    done
    if [ ${#local_apks[@]} -eq 1 ]; then
        APK_LIST+=("${local_apks[0]}")
        ok "Pulled single APK: ${local_apks[0]}"
    else
        local out_apks="$pull_dir/${pkg}.apks"
        python3 - "$out_apks" "${local_apks[@]}" <<'PY'
import os, sys, zipfile
out = sys.argv[1]
with zipfile.ZipFile(out, 'w', zipfile.ZIP_STORED, allowZip64=True) as z:
    for p in sys.argv[2:]:
        z.write(p, os.path.basename(p))
PY
        APK_LIST+=("$out_apks")
        ok "Pulled ${#local_apks[@]} APKs and packed into $out_apks"
    fi
}

process_apk() {
    local input="$1" idx="$2"
    APK_PATH="$input"
    APK_WORK="$WORK/apk_$idx"
    mkdir -p "$APK_WORK"
    FINAL_APK=""
    OLD_SIGNER_SHA=""
    OLD_CERT_B64=""
    NEW_SIGNER_SHA=""
    CUR_COMBINED_JS=""
    GADGET_CONFIG_JSON=""
    HAVE_JAVA_TARGET=0
    ACTIVE_TARGETS=""
    ELF_INJECTED=""
    APP_PACKAGE=""
    LAUNCHER_ACTIVITY=""
    ORIG_APP_NAME=""
    TARGET_IS_ELF=0
    BUNDLE_MODE=0
    BUNDLE_KIND=""
    BUNDLE_DIR=""
    BUNDLE_BASE_REL=""
    BUNDLE_SPLITS_REL=()
    BUNDLE_ABI_OWNER=()
    MODIFIED_SPLITS=()
    SPLIT_STAGED_FILES=()
    BUNDLE_OUT_DIR=""
    GADGET_FOR_ABI=()

    printf '\n%s================ Processing %s ================%s\n' "$C_BOLD" "$(basename "$input")" "$C_RESET" >&2
    prepare_bundle "$input"

    mapfile -t APK_ABIS < <(detect_abis_for "$SRC_APK")
    if [ "$BUNDLE_MODE" = 1 ]; then
        local -a _bundle_abis=()
        for _a in arm64-v8a armeabi-v7a x86_64 x86; do
            [ -n "${BUNDLE_ABI_OWNER[$_a]:-}" ] && _bundle_abis+=("$_a")
        done
        if [ ${#_bundle_abis[@]} -gt 0 ]; then
            APK_ABIS=("${_bundle_abis[@]}")
        fi
    fi
    if [ ${#APK_ABIS[@]} -eq 0 ]; then
        warn "APK/bundle has no lib/<abi>/ native libraries - defaulting target ABI to arm64-v8a"
        APK_ABIS=(arm64-v8a)
    fi
    info "APK ABIs: ${APK_ABIS[*]}"
    compute_inject_abis
    info "Injecting into ABI(s): ${INJECT_ABIS[*]}"
    resolve_gadgets_for_abis

    collect_old_signer
    if [ -n "$OLD_SIGNER_SHA" ]; then
        info "Original signer cert SHA-256: $OLD_SIGNER_SHA"
    fi

    local lb_re entries
    lb_re="${LIB_BASE//-/\\-}"
    entries=$(unzip -Z1 "$SRC_APK" 2>/dev/null || true)
    if printf '%s\n' "$entries" | grep -Eq "^lib/[^/]+/(libfrida-gadget|${lb_re})(\\.config|\\.script)?\\.so$"; then
        warn "Input already contains a Frida gadget - the existing injection will be replaced (clean re-inject)"
    fi

    local patch_targets="launcher"
    if [ ${#TARGETS[@]} -gt 0 ]; then
        case " ${TARGETS[*]} " in
            *" elf "*) TARGET_IS_ELF=1; patch_targets="none" ;;
            *" auto "*) patch_targets="auto" ;;
            *) patch_targets=$(IFS=,; echo "${TARGETS[*]}") ;;
        esac
    fi

    build_gadget_config

    if [ "$MODE" = "script" ]; then
        build_payload_files "$APK_WORK"
        build_script_payload "$APK_WORK" || die "Failed to prepare the embedded script payload"
        check_js_syntax "$CUR_COMBINED_JS"
    fi

    local used_fast_elf=0
    if [ "$TARGET_IS_ELF" = 1 ] && [ "$FAST_ELF" = 1 ]; then
        if [ "$DEBUGGABLE" = 1 ] || [ "$CLEARTEXT" = 1 ] || [ "$USERCERT" = 1 ]; then
            warn "--fast-elf cannot apply --debuggable/--cleartext/--user-ca - using apktool"
        elif try_fast_elf_patch "$APK_WORK"; then
            used_fast_elf=1
            _stage_split_file "__BASE__" "AndroidManifest.xml" "$APK_WORK/manifest_patched.xml"
        fi
    fi

    if [ "$used_fast_elf" = 0 ]; then
        decode_and_patch "$APK_WORK" "$patch_targets"
    fi
    inject_libs "$APK_WORK/dec" "$used_fast_elf"
    if [ "$TARGET_IS_ELF" = 1 ]; then
        apply_elf_patch "$APK_WORK" "$used_fast_elf"
    fi

    if [ "$used_fast_elf" = 1 ]; then
        info "Rebuilding base APK directly (fast-elf, no apktool) ..."
        apply_staged_zip_ops "__BASE__" "$SRC_APK" "$APK_WORK/unsigned.apk"
        ok "Rebuilt: $(basename "$APK_WORK/unsigned.apk")"
    else
        apply_compression "$APK_WORK/dec"
        info "Rebuilding with apktool ..."
        local -a bld_args=(b "$APK_WORK/dec" -o "$APK_WORK/unsigned.apk")
        [ "$USE_AAPT2" = 1 ] && bld_args+=(--use-aapt2)
        if ! "${APKTOOL[@]}" "${bld_args[@]}" > "$APK_WORK/apktool_build.log" 2>&1; then
            tail -n 40 "$APK_WORK/apktool_build.log" >&2
            die "apktool build failed"
        fi
        [ -f "$APK_WORK/unsigned.apk" ] || die "apktool did not produce an APK"
        ok "Recompiled: $(basename "$APK_WORK/unsigned.apk")"
    fi

    # Rewrite any modified split APKs (native libs / ELF patches / stale gadget cleanup)
    if [ "$BUNDLE_MODE" = 1 ]; then
        mkdir -p "$APK_WORK/split_rebuilt"
        local rel key
        for rel in "${BUNDLE_SPLITS_REL[@]}"; do
            if [ "${MODIFIED_SPLITS[$rel]:-0}" = "1" ]; then
                key=$(printf '%s' "$rel" | tr '/ ' '__')
                info "Rebuilding modified split: $rel"
                apply_staged_zip_ops "$rel" "$BUNDLE_DIR/$rel" "$APK_WORK/split_rebuilt/${key}.apk"
            fi
        done
    fi

    verify_build "$APK_WORK"

    info "Zipaligning (${PAGE_ALIGN_FINAL} KB page alignment) ..."
    zipalign_file "$APK_WORK/unsigned.apk" "$APK_WORK/aligned.apk" || die "zipalign failed"
    ok "Zipaligned"

    compute_output_path "$input"
    sign_base_apk "$APK_WORK"

    if [ "$BUNDLE_MODE" = 1 ]; then
        pack_bundle "$APK_WORK" "$APK_WORK/signed.apk"
    else
        rm -f "$FINAL_APK"
        cp -f "$APK_WORK/signed.apk" "$FINAL_APK"
    fi

    print_result "$input" "$APK_WORK"
    OUTPUTS+=("$FINAL_APK")

    device_handoff "$FINAL_APK" "$APP_PACKAGE"

    if [ "$KEEP_WORK" != 1 ]; then
        rm -rf "$APK_WORK"
    fi
}

# --------------------------------------------------------------------- main
main_work() {
    printf '%sFrida APK Injector v%s%s\n' "$C_BOLD" "$VERSION" "$C_RESET" >&2
    check_tools
    validate_static_options
    if [ "$FAST_ELF" = 1 ] && [ "$DEBUGGABLE" = 0 ] && [ "$CLEARTEXT" = 0 ] && [ "$USERCERT" = 0 ]; then
        case " ${TARGETS[*]} " in
            *" elf "*) info "fast-elf requested: skipping apktool download unless fallback is needed" ;;
            *) resolve_apktool ;;
        esac
    else
        resolve_apktool
    fi

    if [ -n "$FROM_DEVICE_PKG" ]; then
        pull_from_device "$FROM_DEVICE_PKG"
    fi

    if [ ${#APK_INPUTS[@]} -gt 0 ]; then
        local f abs
        for f in "${APK_INPUTS[@]}"; do
            f="${f/#\~/$HOME}"
            [ -f "$f" ] || die "APK not found: $f"
            abs="$(cd "$(dirname "$f")" && pwd)/$(basename "$f")"
            APK_LIST+=("$abs")
        done
    fi

    if [ ${#APK_LIST[@]} -gt 0 ]; then
        ok "Input(s): ${APK_LIST[*]}"
    else
        if [ "$ASSUME_YES" = 1 ]; then
            die "No APK given - use --apk FILE or --from-device PKG (or run without --yes to choose interactively)"
        fi
        select_apk
        APK_LIST=("$APK_PATH")
    fi
    check_disk_space
    if [ ${#APK_LIST[@]} -gt 1 ]; then
        info "Batch mode: ${#APK_LIST[@]} APKs"
    fi

    # Ensure apktool is resolved if not already (e.g., fast-elf fallback later).
    # Note: for --fast-elf pure ELF runs without fallback, we defer resolve_apktool until needed.
    if [ -z "$APKTOOL_JAR" ] && ! { [ "$FAST_ELF" = 1 ] && [[ " ${TARGETS[*]} " == *" elf "* ]]; }; then
        resolve_apktool
    fi

    mapfile -t APK_ABIS < <(detect_abis_for "${APK_LIST[0]}")
    if [ ${#APK_ABIS[@]} -eq 0 ]; then
        warn "APK has no lib/<abi>/ native libraries - defaulting target ABI to arm64-v8a"
        APK_ABIS=(arm64-v8a)
    fi
    info "APK ABIs: ${APK_ABIS[*]}"

    resolve_gadget_source
    if [ "$GADGET_SOURCE" = "download" ]; then
        resolve_frida_version
    fi

    select_mode

    if [ "$MODE" = "script" ]; then
        if [ ${#BUILTIN_CLI[@]} -gt 0 ]; then
            local bt
            for bt in "${BUILTIN_CLI[@]}"; do
                add_builtin_script "$bt"
            done
        fi
        if [ ${#JS_CLI[@]} -gt 0 ]; then
            local sf abs
            for sf in "${JS_CLI[@]}"; do
                sf="${sf/#\~/$HOME}"
                [ -f "$sf" ] || die "Script not found: $sf"
                abs="$(cd "$(dirname "$sf")" && pwd)/$(basename "$sf")"
                _js_add "$abs" || true
            done
        fi
        if [ ${#JS_FILES[@]} -eq 0 ]; then
            if [ "$ASSUME_YES" = 1 ]; then
                die "Script mode with --yes needs --scripts a.js,b.js or --builtin ssl,sig,generic"
            fi
            select_scripts
        fi
        dedupe_js_files
    else
        if [ ${#JS_CLI[@]} -gt 0 ]; then
            warn "--scripts ignored in listen mode"
        fi
        if [ ${#BUILTIN_CLI[@]} -gt 0 ]; then
            warn "--builtin ignored in listen mode"
        fi
    fi

    if [ "$ASSUME_YES" = 0 ]; then
        advanced_menu
    fi

    # the advanced menu may have switched the mode to script and/or added scripts
    if [ "$MODE" = "script" ]; then
        if [ ${#JS_FILES[@]} -eq 0 ]; then
            if [ "$ASSUME_YES" = 1 ]; then
                die "Script mode needs at least one script (--scripts)"
            fi
            select_scripts
        fi
        dedupe_js_files
    fi

    if [ "$INTERACTION" = "connect" ] && [ -z "$CONNECT_HOST" ]; then
        die "Interaction 'connect' requires --connect-host HOST (or advanced menu option 1)"
    fi
    if [ "$GADGET_SOURCE" = "local" ] && [ -z "${GADGET_FILES[0]:-}" ]; then
        die "No gadget file resolved"
    fi
    if [ "$INTERACTION" = "connect" ] && [ "$MODE" = "script" ]; then
        warn "Script mode embeds the script in the gadget config; 'connect' interaction applies to listen mode only."
    fi
    if [ "$INTERACTION" = "script-directory" ] && [ "$MODE" = "script" ]; then
        warn "Script mode embeds the script in the gadget config; 'script-directory' applies to listen mode only."
    fi
    if [ "$DO_ADB" = "" ]; then DO_ADB=0; fi
    if [ "$DO_ADB" = 1 ] && [ -z "$ADB_BIN" ]; then
        warn "adb was requested but adb is not in PATH - device handoff will be skipped"
    fi

    resolve_port_final
    print_summary
    if [ -n "$PROFILE_SAVE" ]; then
        save_profile "$PROFILE_SAVE"
    fi
    if [ "$DRY_RUN" = 1 ]; then
        ok "Dry run: stopping before the build"
        return 0
    fi
    if [ "$ASSUME_YES" = 0 ]; then
        if ! ask_yn "Proceed with the build?" Y; then
            die "Aborted"
        fi
    fi

    choose_keystore

    local i=0 f
    for f in "${APK_LIST[@]}"; do
        i=$((i + 1))
        process_apk "$f" "$i"
    done

    printf '\n%sBuilt %d output(s):%s\n' "$C_BOLD" "${#OUTPUTS[@]}" "$C_RESET" >&2
    local out
    for out in "${OUTPUTS[@]}"; do
        printf '  %s\n' "$out" >&2
    done
    if [ -n "$LOG_FILE" ] && [ "$LOG_ENABLED" = 1 ]; then
        printf '  Log: %s\n' "$LOG_FILE" >&2
    fi
}

# ------------------------------------------------------------------ startup
preload_profile_from_args "$@"
parse_args "$@"

if [ -n "$DUMP_HELPERS_DIR" ]; then
    dump_helpers "$DUMP_HELPERS_DIR"
    exit 0
fi

if [ "$LOG_ENABLED" = 1 ]; then
    if [ -z "$LOG_FILE" ]; then
        LOG_FILE="$PWD/frida-injector-$(date +%Y%m%d-%H%M%S).log"
    fi
    set +e
    main_work "$@" 2>&1 | tee -a "$LOG_FILE"
    rc=${PIPESTATUS[0]}
    exit "$rc"
else
    main_work "$@"
fi