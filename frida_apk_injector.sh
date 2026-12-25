#!/usr/bin/env bash
# =============================================================================
#  frida_apk_injector.sh  -  interactive Frida Gadget injector for Android APKs
#
#  Workflow
#    1. Lists the .apk files in the current folder and asks which one to inject.
#    2. Asks for a Frida Gadget .so: pick an existing file in the current folder,
#       or download the latest Gadget from github.com/frida/frida/releases
#       (all ABIs the APK ships, or arm64-v8a if the APK has no native libs).
#    3. Looks for apktool*.jar in the current folder; if missing, downloads the
#       latest apktool from
#       https://bitbucket.org/iBotPeaches/apktool/downloads/ automatically
#       (a distro `apktool` in PATH is not used - it is often outdated).
#    4. Asks for the mode:
#         normal (1) -> Gadget is injected for "wait" mode: listen on
#                       127.0.0.1:<port> with on_load=wait. The app pauses at
#                       startup until you attach:
#                         adb forward tcp:27043 tcp:27043
#                         frida -H 127.0.0.1:27043 -n Gadget -l script.js
#         script (2) -> lists the .js files in the current folder and lets you select
#                       one or more (numbers separated by spaces/commas, 'a' = all,
#                       0 = manual path). The script(s) are embedded; Gadget loads
#                       them automatically at startup (no client needed). When more
#                       than one script is selected they are combined into a single
#                       payload, each wrapped in an IIFE so top-level names cannot
#                       collide, in the order you selected them.
#    5. Decompiles with apktool, adds lib/<abi>/libfrida-gadget.so + config
#       (+ libfrida-gadget.script.so in script mode), sets
#       android:extractNativeLibs="true" and inserts
#       System.loadLibrary("frida-gadget") (wrapped in try/catch) into the
#       static initializer (<clinit>) of the launcher activity, so Gadget runs
#       before the app's first integrity check.
#    6. Recompiles with apktool and zipaligns.
#    7. Lists the keystore files (*.keystore, *.jks, *.p12) in the current folder and
#       asks which one to sign with, or 0 for a manual path, or g to generate a new
#       keystore. For an existing keystore it asks the password (retries on failure),
#       lists its private-key aliases, and asks which alias to sign with; a new
#       keystore can be debug (frida-debug.keystore) or release
#       (frida-release.keystore, alias and password you choose).
#    8. Signs with apksigner, verifies, and writes <name>-frida-<mode>.apk.
#
#  Requirements: bash, java, python3, curl, unzip, xz, keytool, readelf (or file),
#  zipalign and apksigner (from PATH or $ANDROID_HOME/build-tools/*).
# =============================================================================
set -euo pipefail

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

# ------------------------------------------------------------- state globals
APK_PATH=""
APK_ABIS=()
APKTOOL_JAR=""
APKTOOL=()
APKTOOL_SOURCE=""

GADGET_FILES=()
GADGET_ABIS=()
GADGET_DOWNLOAD=0

MODE="listen"          # listen | script
PORT="27043"
JS_FILES=()            # scripts to embed in script mode (load order)
COMBINED_JS=""         # payload written to libfrida-gadget.script.so

KS_PATH=""; KS_ALIAS=""; KS_PASS=""; KEY_PASS=""

WORK=""
FINAL_APK=""
APKSIGNER=""
ZIPALIGN=""
APP_PACKAGE=""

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

# ------------------------------------------------------------ tool checks
check_tools() {
    local missing=()
    for t in java python3 curl unzip xz keytool; do
        command -v "$t" >/dev/null 2>&1 || missing+=("$t")
    done
    if [ ${#missing[@]} -gt 0 ]; then
        die "Missing required tool(s): ${missing[*]}"
    fi
    ZIPALIGN=$(find_build_tool zipalign) || die "zipalign not found (install Android build-tools or add it to PATH)"
    APKSIGNER=$(find_build_tool apksigner) || die "apksigner not found (install Android build-tools or add it to PATH)"
    if ! command -v readelf >/dev/null 2>&1 && ! command -v file >/dev/null 2>&1; then
        warn "Neither readelf nor file is available - ABI detection of existing gadget files will ask you."
    fi
    WORK=$(mktemp -d "$PWD/.frida-inject.XXXXXX") || die "Cannot create a work directory in $PWD"
}

# ------------------------------------------------------------ step 1: APK
select_apk() {
    shopt -s nullglob nocaseglob
    local files=( *.apk )
    shopt -u nullglob nocaseglob
    local list=() f
    for f in "${files[@]}"; do
        case "$f" in
            *-frida-listen.apk|*-frida-script.apk) continue ;;
        esac
        list+=("$f")
    done
    if [ ${#list[@]} -eq 0 ]; then
        die "No .apk files found in $PWD"
    fi
    printf '\n%sAPKs in %s:%s\n' "$C_BOLD" "$PWD" "$C_RESET" >&2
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

# detect ABIs from the APK's lib/ entries
detect_apk_abis() {
    local abi
    mapfile -t _abis < <(unzip -Z1 "$APK_PATH" 2>/dev/null | awk -F/ '$1=="lib" && NF>=3 {print $2}' | sort -u)
    for abi in "${_abis[@]}"; do
        case "$abi" in
            arm64-v8a|armeabi-v7a|x86_64|x86) APK_ABIS+=("$abi") ;;
        esac
    done
    if [ ${#APK_ABIS[@]} -eq 0 ]; then
        warn "APK has no lib/<abi>/ native libraries - defaulting target ABI to arm64-v8a"
        APK_ABIS=(arm64-v8a)
    fi
}

# ------------------------------------------------------------ step 2: apktool
resolve_apktool() {
    local j
    APKTOOL_JAR=$(find "$PWD" -maxdepth 1 -type f -iname 'apktool*.jar' 2>/dev/null | sort -V | tail -n 1 || true)
    if [ -n "$APKTOOL_JAR" ]; then
        APKTOOL=(java -jar "$APKTOOL_JAR")
        APKTOOL_SOURCE="local file: $APKTOOL_JAR"
        ok "Using apktool: $APKTOOL_JAR"
        return 0
    fi

    # No apktool*.jar in the current folder -> always fetch the latest from
    # https://bitbucket.org/iBotPeaches/apktool/downloads/ (a distro `apktool` in
    # PATH is intentionally NOT used: it is often outdated and cannot build
    # recent resources).
    info "No apktool*.jar in $PWD - downloading the latest apktool from bitbucket.org/iBotPeaches/apktool/downloads ..."
    local api="https://api.bitbucket.org/2.0/repositories/iBotPeaches/apktool/downloads?pagelen=100"
    if ! curl -fsSL --max-time 60 -H "User-Agent: frida-apk-injector" "$api" -o "$WORK/bb_apktool.json"; then
        die "Could not query the Bitbucket downloads API for apktool. Download apktool manually from https://bitbucket.org/iBotPeaches/apktool/downloads/ and put apktool_*.jar in $PWD"
    fi
    local url name
    url=$(python3 - "$WORK/bb_apktool.json" <<'PY'
import json, re, sys
data = json.load(open(sys.argv[1], encoding='utf-8'))
best = None
for item in data.get('values', []):
    name = item.get('name', '')
    m = re.match(r'^apktool_(\d+)\.(\d+)\.(\d+)\.jar$', name)
    if not m:
        continue
    key = tuple(int(x) for x in m.groups())
    href = item.get('links', {}).get('self', {}).get('href')
    if href and (best is None or key > best[0]):
        best = (key, name, href)
if best is None:
    sys.exit(1)
print(best[2])
PY
) || die "Could not determine the latest apktool download URL from the Bitbucket API response"
    name=$(basename "$url")
    info "Downloading $name ..."
    if ! curl -fsSL --retry 3 --max-time 600 -H "User-Agent: frida-apk-injector" "$url" -o "$PWD/$name"; then
        rm -f "$PWD/$name"
        die "apktool download failed. Download it manually from https://bitbucket.org/iBotPeaches/apktool/downloads/"
    fi
    if [ "$(head -c 2 "$PWD/$name" | od -An -tx1 | tr -d ' \n')" != "504b" ]; then
        rm -f "$PWD/$name"
        die "Downloaded apktool file is not a JAR/zip archive"
    fi
    APKTOOL_JAR="$PWD/$name"
    APKTOOL=(java -jar "$APKTOOL_JAR")
    APKTOOL_SOURCE="downloaded from Bitbucket: $APKTOOL_JAR"
    ok "Downloaded apktool: $APKTOOL_JAR"
}

# ------------------------------------------------------------ step 3: gadget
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
        if ask_yn "Download the latest Frida Gadget from GitHub (frida/frida releases)?" Y; then
            GADGET_DOWNLOAD=1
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
                ok "Using existing gadget: $chosen [$cabi]"
                return 0
            fi
            if [ "$choice" -eq "$dl_idx" ]; then
                GADGET_DOWNLOAD=1
                return 0
            fi
        fi
        warn "Invalid selection: $choice"
    done
}

download_gadgets() {
    local rjson="$WORK/gh_release.json"
    local ver=""
    if curl -fsSL --max-time 60 -H "User-Agent: frida-apk-injector" \
            -H "Accept: application/vnd.github+json" \
            "https://api.github.com/repos/frida/frida/releases/latest" -o "$rjson"; then
        ver=$(python3 - "$rjson" <<'PY' 2>/dev/null || true
import json, sys
print(json.load(open(sys.argv[1], encoding='utf-8')).get('tag_name', ''))
PY
)
    fi
    if [ -z "$ver" ]; then
        warn "Could not query the GitHub API for the latest Frida release."
        read_answer "Frida version to download" "17.32.3"
        ver="$REPLY"
    else
        info "Latest Frida release: $ver"
    fi
    [ -n "$ver" ] || die "No Frida version given"

    local abi atag fname url tmp
    local failed=0
    for abi in "${APK_ABIS[@]}"; do
        atag="${ABI_TO_FRIDA_TAG[$abi]:-}"
        if [ -z "$atag" ]; then
            warn "No Frida Gadget mapping for ABI $abi - skipping"
            continue
        fi
        fname="frida-gadget-${ver}-android-${atag}.so"
        if [ -f "$PWD/$fname" ]; then
            info "Reusing existing $fname"
            GADGET_FILES+=("$PWD/$fname")
            GADGET_ABIS+=("$abi")
            continue
        fi
        url="https://github.com/frida/frida/releases/download/${ver}/frida-gadget-${ver}-android-${atag}.so.xz"
        tmp="$WORK/frida-gadget-${ver}-android-${atag}.so.xz"
        info "Downloading $fname ..."
        if ! curl -fsSL --retry 3 --max-time 600 -H "User-Agent: frida-apk-injector" "$url" -o "$tmp"; then
            warn "Download failed for $abi ($url)"
            failed=$((failed + 1))
            continue
        fi
        if ! xz -dc "$tmp" > "$PWD/$fname"; then
            warn "xz decompression failed for $fname"
            rm -f "$PWD/$fname"
            failed=$((failed + 1))
            continue
        fi
        rm -f "$tmp"
        chmod +r "$PWD/$fname"
        GADGET_FILES+=("$PWD/$fname")
        GADGET_ABIS+=("$abi")
        ok "Downloaded gadget: $fname [$abi]"
    done
    if [ ${#GADGET_FILES[@]} -eq 0 ]; then
        die "No gadget could be downloaded (failed for $failed ABI(s))"
    fi
}

# --- script selection helpers (script mode) --------------------------------
_js_add() {
    local p="$1" x
    for x in "${JS_FILES[@]}"; do
        if [ "$x" = "$p" ]; then
            return 1
        fi
    done
    JS_FILES+=("$p")
    return 0
}

# Lists the .js files in the current folder and lets the user pick one or more
# (numbers separated by spaces/commas, 'a' = all, 0 = a manual path). Repeats
# until the user answers "no" to "Add another script?".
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
        info "No .js files found in $PWD - you will be asked for a path"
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
            if [ ${#JS_FILES[@]} -eq 0 ]; then
                read_answer "Select the script(s) to embed [numbers, e.g. 1 3 or 1,3; 'a' = all]" ""
            else
                read_answer "Select more script(s) [numbers; 'a' = all; 0 = manual path]" ""
            fi
            sel="$REPLY"
        else
            sel="0"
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
                a|A|all|ALL|0)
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

    printf '\n%sScripts to embed (%d, in load order):%s\n' "$C_BOLD" "${#JS_FILES[@]}" "$C_RESET" >&2
    local n=1
    for f in "${JS_FILES[@]}"; do
        printf '  %d) %s\n' "$n" "$f" >&2
        n=$((n + 1))
    done
}

# Builds the payload that replaces libfrida-gadget.script.so. A single script is
# copied verbatim. Several scripts are combined into one file, each wrapped in an
# IIFE so their top-level declarations (const/let/function) cannot collide, and
# separated by a comment naming the source file.
build_script_payload() {
    if [ "${#JS_FILES[@]}" -eq 1 ]; then
        COMBINED_JS="${JS_FILES[0]}"
        ok "Embedding 1 script verbatim: $(basename "$COMBINED_JS")"
        return 0
    fi
    COMBINED_JS="$WORK/combined.js"
    python3 - "$COMBINED_JS" "${JS_FILES[@]}" <<'PY'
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
    if [ ! -s "$COMBINED_JS" ]; then
        return 1
    fi
    ok "Combined ${#JS_FILES[@]} scripts into one payload (each wrapped in an IIFE, load order kept)"
    return 0
}

# ------------------------------------------------------------ step 4: mode
select_mode() {
    printf '\n%sInjection mode:%s\n' "$C_BOLD" "$C_RESET" >&2
    printf '  1) normal - Gadget listens on 127.0.0.1:<port> with on_load=wait; the app pauses at\n' >&2
    printf '              startup until you attach with: frida -H 127.0.0.1:<port> -n Gadget -l x.js\n' >&2
    printf '  2) script - lists the .js files in this folder, lets you choose one or more, and embeds\n' >&2
    printf '              them; Gadget loads them automatically at startup\n' >&2
    read_answer "Select mode" "1"
    case "$REPLY" in
        2|script|s|S)
            MODE="script"
            select_scripts
            ok "Script mode: ${#JS_FILES[@]} script(s) selected"
            ;;
        1|normal|n|N|listen|"")
            MODE="listen"
            while true; do
                read_answer "Gadget listen port" "27043"
                if [[ "$REPLY" =~ ^[0-9]+$ ]] && [ "$REPLY" -ge 1 ] && [ "$REPLY" -le 65535 ]; then
                    PORT="$REPLY"
                    break
                fi
                warn "Invalid port: $REPLY"
            done
            ok "Normal (listen + wait) mode: 127.0.0.1:$PORT"
            ;;
        *)
            warn "Invalid selection: $REPLY"
            select_mode
            ;;
    esac
}

# ------------------------------------------------------------ step 5: inject
inject_apk() {
    info "Decompiling with apktool ..."
    if ! "${APKTOOL[@]}" d "$APK_PATH" -o "$WORK/dec" -f > "$WORK/apktool_decode.log" 2>&1; then
        tail -n 30 "$WORK/apktool_decode.log" >&2
        die "apktool decode failed"
    fi
    [ -f "$WORK/dec/AndroidManifest.xml" ] || die "apktool output is missing AndroidManifest.xml"

    # --- manifest + smali patches -------------------------------------------
    cat > "$WORK/patch_manifest.py" <<'PY'
import re
import sys

path = sys.argv[1]
s = open(path, encoding='utf-8').read()
orig = s
if re.search(r'\bandroid:extractNativeLibs\s*=\s*"', s):
    s = re.sub(r'(\bandroid:extractNativeLibs\s*=\s*")[^"]*(")', r'\1true\2', s, count=1)
else:
    m = re.search(r'<application\b', s)
    if not m:
        sys.exit('no <application> element found in AndroidManifest.xml')
    s = s[:m.end()] + ' android:extractNativeLibs="true"' + s[m.end():]
if s != orig:
    open(path, 'w', encoding='utf-8').write(s)
PY

    cat > "$WORK/patch_smali.py" <<'PY'
import glob
import os
import re
import sys

dec = sys.argv[1]
xml_path = os.path.join(dec, 'AndroidManifest.xml')
xml = open(xml_path, encoding='utf-8').read()

pkg_m = re.search(r'<manifest\b[^>]*\bpackage="([^"]+)"', xml)
pkg = pkg_m.group(1) if pkg_m else ''

def resolve(name):
    if not name:
        return None
    if name.startswith('.'):
        return pkg + name
    if '.' not in name and pkg:
        return pkg + '.' + name
    return name

launcher = None
for m in re.finditer(r'<(activity|activity-alias)\b([^>]*)>(.*?)</\1>', xml, re.S):
    kind, attrs, body = m.groups()
    if 'android.intent.action.MAIN' not in body or 'android.intent.category.LAUNCHER' not in body:
        continue
    nm = re.search(r'\bandroid:(?:targetActivity|name)\s*=\s*"([^"]+)"', attrs)
    if not nm:
        continue
    launcher = resolve(nm.group(1))
    break
if not launcher:
    sys.exit('could not find a MAIN/LAUNCHER activity in AndroidManifest.xml')

rel = launcher.replace('.', '/') + '.smali'
candidates = []
for d in sorted(glob.glob(os.path.join(dec, 'smali*'))):
    p = os.path.join(d, rel)
    if os.path.isfile(p):
        candidates.append(p)
if not candidates:
    sys.exit('smali for launcher activity %s not found (looked for %s in smali*)' % (launcher, rel))
path = candidates[0]

text = open(path, encoding='utf-8').read()
CLINIT_RE = re.compile(r'(?m)^\.method\s+static\s+constructor\s+<clinit>\(\)V\s*$')
m = CLINIT_RE.search(text)

if m:
    end_m = re.search(r'(?m)^\.end method\s*$', text[m.end():])
    if not end_m:
        sys.exit('malformed smali: <clinit> has no .end method')
    start = m.start()
    end = m.end() + end_m.end()
    block = text[start:end]

    reg_m = re.search(r'(?m)^(\s*\.(?:locals|registers))\s+(\d+)\s*$', block)
    if reg_m and int(reg_m.group(2)) < 2:
        block = block[:reg_m.start()] + reg_m.group(1) + ' 2' + block[reg_m.end():]

    suffix = 'fg'
    n = 0
    while (':try_start_' + suffix) in block:
        n += 1
        suffix = 'fg%d' % n

    snippet = (
        '    :try_start_%s\n'
        '    const-string v0, "frida-gadget"\n\n'
        '    invoke-static {v0}, Ljava/lang/System;->loadLibrary(Ljava/lang/String;)V\n'
        '    :try_end_%s\n'
        '    .catch Ljava/lang/Throwable; {:try_start_%s .. :try_end_%s} :catch_%s\n\n'
        '    goto :goto_%s\n\n'
        '    :catch_%s\n'
        '    move-exception v1\n\n'
        '    :goto_%s\n'
    ) % (suffix, suffix, suffix, suffix, suffix, suffix, suffix, suffix)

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
            sys.exit('existing <clinit> has no instruction to insert before')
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
        '    const-string v0, "frida-gadget"\n\n'
        '    invoke-static {v0}, Ljava/lang/System;->loadLibrary(Ljava/lang/String;)V\n'
        '    :try_end_fg\n'
        '    .catch Ljava/lang/Throwable; {:try_start_fg .. :try_end_fg} :catch_fg\n\n'
        '    goto :goto_fg\n\n'
        '    :catch_fg\n'
        '    move-exception v1\n\n'
        '    :goto_fg\n'
        '    return-void\n'
        '.end method\n'
    )
    action = 'added new <clinit>'

open(path, 'w', encoding='utf-8').write(text)
print('launcher=%s' % launcher)
print('smali=%s' % os.path.relpath(path, dec))
print('action=%s' % action)
PY

    python3 "$WORK/patch_manifest.py" "$WORK/dec/AndroidManifest.xml" || die "Failed to patch AndroidManifest.xml"
    python3 "$WORK/patch_smali.py" "$WORK/dec" > "$WORK/smali_patch.txt" || die "Failed to patch the launcher activity smali"
    local smali_info
    smali_info=$(tr '\n' ' ' < "$WORK/smali_patch.txt")
    ok "Manifest patched (extractNativeLibs=true); smali: $smali_info"

    # --- add gadget + config (+ script) per ABI ----------------------------
    local config_json
    if [ "$MODE" = "script" ]; then
        config_json=$(printf '{\n  "interaction": {\n    "type": "script",\n    "path": "libfrida-gadget.script.so"\n  }\n}')
        build_script_payload || die "Failed to prepare the embedded script payload"
    else
        config_json=$(printf '{\n  "interaction": {\n    "type": "listen",\n    "address": "127.0.0.1",\n    "port": %s,\n    "on_load": "wait"\n  }\n}' "$PORT")
    fi

    local i abi src
    for i in "${!GADGET_FILES[@]}"; do
        abi="${GADGET_ABIS[$i]}"
        src="${GADGET_FILES[$i]}"
        mkdir -p "$WORK/dec/lib/$abi"
        cp -f "$src" "$WORK/dec/lib/$abi/libfrida-gadget.so"
        printf '%s\n' "$config_json" > "$WORK/dec/lib/$abi/libfrida-gadget.config.so"
        if [ "$MODE" = "script" ]; then
            cp -f "$COMBINED_JS" "$WORK/dec/lib/$abi/libfrida-gadget.script.so"
        fi
        ok "Injected gadget into lib/$abi (libfrida-gadget.so, libfrida-gadget.config.so$([ "$MODE" = script ] && echo ', libfrida-gadget.script.so'))"
    done

    # --- rebuild + align ---------------------------------------------------
    info "Rebuilding with apktool ..."
    if ! "${APKTOOL[@]}" b "$WORK/dec" -o "$WORK/unsigned.apk" > "$WORK/apktool_build.log" 2>&1; then
        tail -n 40 "$WORK/apktool_build.log" >&2
        die "apktool build failed"
    fi
    [ -f "$WORK/unsigned.apk" ] || die "apktool did not produce an APK"
    ok "Recompiled: $(basename "$WORK/unsigned.apk")"

    info "Zipaligning ..."
    "$ZIPALIGN" -p -f 4 "$WORK/unsigned.apk" "$WORK/aligned.apk" || die "zipalign failed"
    ok "Zipaligned"
}

# ------------------------------------------------------------ step 6: keystore

# Prints the PrivateKeyEntry aliases of a keystore, one per line.
# Returns 0 if the keystore could be opened with the given password, 1 otherwise.
_keytool_aliases() {
    local path="$1" pass="$2" out
    if ! out=$(LC_ALL=C keytool -list -v -keystore "$path" -storepass "$pass" 2>/dev/null); then
        return 1
    fi
    printf '%s\n' "$out" | awk '
        /^Alias name: / { alias = substr($0, 13) }
        /^Entry type: PrivateKeyEntry/ { if (alias != "") print alias }
    '
    return 0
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
        if ! keytool -genkeypair -keystore "$KS_PATH" -storepass "$KS_PASS" -keypass "$KEY_PASS" \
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
    if ! keytool -genkeypair -keystore "$KS_PATH" -storepass "$KS_PASS" -keypass "$KEY_PASS" \
            -alias "$KS_ALIAS" -keyalg RSA -keysize 2048 -validity 10000 -dname "$dname" >/dev/null 2>&1; then
        die "keytool failed to create $KS_PATH"
    fi
    ok "Created release keystore: $KS_PATH"
    return 0
}

# Lists the keystore files (*.keystore, *.jks, *.p12) in the current folder and asks
# which one to sign with: pick a listed file, 0 for a manual path, or g to generate
# a new keystore. For an existing keystore it asks the password (retry on failure),
# lists the PrivateKeyEntry aliases (auto-selected when there is only one) and asks
# for the key password (defaults to the keystore password).
choose_keystore() {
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
                return 0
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
                ;;
            *)
                if [[ "$sel" =~ ^[0-9]+$ ]] && [ "$sel" -ge 1 ] && [ "$sel" -le ${#menu[@]} ]; then
                    KS_PATH="$PWD/${menu[$((sel - 1))]}"
                else
                    warn "Invalid selection: $sel"
                    continue
                fi
                ;;
        esac

        info "Selected keystore: $KS_PATH"
        local opened=0
        while true; do
            read_secret "Keystore password: " KS_PASS
            if _keytool_aliases "$KS_PATH" "$KS_PASS" > "$WORK/ks_aliases.txt"; then
                opened=1
                break
            fi
            warn "Cannot open $KS_PATH with that password."
            if ! ask_yn "Try again?" Y; then
                break
            fi
        done
        if [ "$opened" != "1" ]; then
            continue
        fi

        local -a aliases=()
        mapfile -t aliases < "$WORK/ks_aliases.txt"
        if [ ${#aliases[@]} -eq 0 ]; then
            warn "Keystore $KS_PATH has no private-key entry - choose another keystore."
            continue
        fi

        if [ ${#aliases[@]} -eq 1 ]; then
            KS_ALIAS="${aliases[0]}"
            ok "Using key alias: $KS_ALIAS"
        else
            printf '\n%sKeys in %s:%s\n' "$C_BOLD" "$KS_PATH" "$C_RESET" >&2
            local j=1 a
            for a in "${aliases[@]}"; do
                printf '  %2d) %s\n' "$j" "$a" >&2
                j=$((j + 1))
            done
            while true; do
                read_answer "Select the key alias [1-${#aliases[@]}]" "1"
                if [[ "$REPLY" =~ ^[0-9]+$ ]] && [ "$REPLY" -ge 1 ] && [ "$REPLY" -le ${#aliases[@]} ]; then
                    KS_ALIAS="${aliases[$((REPLY - 1))]}"
                    break
                fi
                warn "Invalid selection: $REPLY"
            done
            ok "Using key alias: $KS_ALIAS"
        fi

        read_secret "Key password (leave blank if same as keystore password): " KEY_PASS
        [ -n "$KEY_PASS" ] || KEY_PASS="$KS_PASS"
        return 0
    done
}

# ------------------------------------------------------------ step 7: sign
sign_and_verify() {
    local base
    base="$(basename "$APK_PATH")"
    base="${base%.apk}"
    FINAL_APK="$PWD/${base}-frida-${MODE}.apk"
    rm -f "$FINAL_APK"

    info "Signing $FINAL_APK ..."
    if ! "$APKSIGNER" sign --ks "$KS_PATH" --ks-key-alias "$KS_ALIAS" \
            --ks-pass "pass:$KS_PASS" --key-pass "pass:$KEY_PASS" \
            --out "$FINAL_APK" "$WORK/aligned.apk" > "$WORK/sign.log" 2>&1; then
        cat "$WORK/sign.log" >&2
        die "apksigner sign failed"
    fi
    if ! "$APKSIGNER" verify --verbose --print-certs "$FINAL_APK" > "$WORK/verify.log" 2>&1; then
        cat "$WORK/verify.log" >&2
        die "apksigner verify failed"
    fi
    "$ZIPALIGN" -c -p 4 "$FINAL_APK" || die "zipalign check failed on the signed APK"

    # package name from the decompiled manifest (for the adb uninstall hint)
    APP_PACKAGE=$(python3 - "$WORK/dec/AndroidManifest.xml" <<'PY' 2>/dev/null || true
import re, sys
xml = open(sys.argv[1], encoding='utf-8').read()
m = re.search(r'<manifest\b[^>]*\bpackage="([^"]+)"', xml)
print(m.group(1) if m else '')
PY
)

    local size sha signer schemes
    size=$(stat -c '%s' "$FINAL_APK" 2>/dev/null || stat -f '%z' "$FINAL_APK")
    sha=$(sha256sum "$FINAL_APK" | awk '{print $1}')
    signer=$(sed -n 's/^Signer #1 certificate DN: //p' "$WORK/verify.log" | head -n 1)
    schemes=$(grep -E '^Verified using v[123] scheme.*: true' "$WORK/verify.log" | sed 's/^Verified using //; s/ scheme.*//' | tr '\n' ' ')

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
    else
        printf '  Mode     : normal - listen on 127.0.0.1:%s, on_load=wait\n' "$PORT" >&2
    fi
    printf '  ABIs     : %s\n' "${GADGET_ABIS[*]}" >&2
    printf '  Signer   : %s\n' "${signer:-$KS_ALIAS}" >&2
    printf '  Schemes  : %s\n' "${schemes:-v3}" >&2
    printf '%s================================================%s\n' "$C_BOLD" "$C_RESET" >&2

    printf '\nInstall:\n' >&2
    printf '  adb uninstall %s   # only needed if the original signature differs\n' "${APP_PACKAGE:-<package>}" >&2
    printf '  adb install "%s"\n' "$FINAL_APK" >&2
    if [ "$MODE" = "listen" ]; then
        printf '\nThen attach (the app waits on its splash until you do):\n' >&2
        printf '  adb forward tcp:%s tcp:%s\n' "$PORT" "$PORT" >&2
        printf '  frida -H 127.0.0.1:%s -n Gadget -l your_script.js\n' "$PORT" >&2
    else
        printf '\nScript mode: the embedded JS runs automatically at launch (watch it with: adb logcat | grep -i frida).\n' >&2
    fi
}

# --------------------------------------------------------------------- main
main() {
    printf '%sFrida APK Injector%s\n' "$C_BOLD" "$C_RESET" >&2
    check_tools
    select_apk
    detect_apk_abis
    info "APK ABIs: ${APK_ABIS[*]}"
    resolve_apktool
    select_gadget
    if [ "$GADGET_DOWNLOAD" = "1" ]; then
        download_gadgets
    fi
    select_mode

    # If the chosen gadget ABIs do not overlap the APK's ABIs, warn.
    local overlap=0 a b
    for a in "${GADGET_ABIS[@]}"; do
        for b in "${APK_ABIS[@]}"; do
            if [ "$a" = "$b" ]; then overlap=1; fi
        done
    done
    if [ "$overlap" = "0" ]; then
        warn "Gadget ABI(s) ${GADGET_ABIS[*]} do not match the APK's lib ABIs (${APK_ABIS[*]})."
        if ! ask_yn "Continue and inject the gadget ABI(s) anyway?" Y; then
            die "Aborted"
        fi
    fi

    inject_apk
    choose_keystore
    sign_and_verify
}

main "$@"
