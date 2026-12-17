#!/usr/bin/env bash
# Installer for ctfa (student edition) on Debian, Ubuntu, Kali and WSL.
# Installs only what is missing. The app's package is carried inside this file.
#
#   bash install-ctfa.sh              asks before installing
#   bash install-ctfa.sh --yes        does not ask
#   bash install-ctfa.sh --no-tools   the app and its Python libraries only
set -uo pipefail

YES=0
TOOLS=1
for a in "$@"; do
  case "$a" in
    --yes|-y) YES=1 ;;
    --no-tools) TOOLS=0 ;;
    *) echo "Unknown option: $a"; exit 2 ;;
  esac
done

VENV="$HOME/.ctfa"
BIN="$HOME/.local/bin"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
FAILED=()

note() { printf '\n== %s\n' "$*"; }
have() { command -v "$1" >/dev/null 2>&1; }

[ "$(uname -s)-$(uname -m)" = "Linux-x86_64" ] || { echo "This needs 64-bit Intel/AMD Linux (Kali, Ubuntu, Debian or WSL)."; exit 1; }
have apt-get || { echo "This installer needs apt (Debian, Ubuntu or Kali)."; exit 1; }
SUDO=""
if [ "$(id -u)" != 0 ]; then
  have sudo || { echo "Please install sudo, or run as root."; exit 1; }
  SUDO="sudo"
fi

# program=package
APT="file=file strings=binutils xxd=xxd exiftool=libimage-exiftool-perl binwalk=binwalk pngcheck=pngcheck
steghide=steghide unzip=unzip 7z=p7zip-full gdb=gdb valgrind=valgrind gcc=build-essential tshark=tshark
tcpflow=tcpflow mmls=sleuthkit rizin=rizin foremost=foremost sqlite3=sqlite3 pdftotext=poppler-utils
pdfid=pdfid pdf-parser=pdf-parser identify=imagemagick sox=sox zbarimg=zbar-tools tesseract=tesseract-ocr
bulk_extractor=bulk-extractor reglookup=reglookup openssl=openssl gpg=gnupg mediainfo=mediainfo ffmpeg=ffmpeg
stegsnow=stegsnow upx=upx-ucl apktool=apktool jadx=jadx javac=default-jdk-headless analyzeHeadless=ghidra
diec=detect-it-easy pyinstxtractor=pyinstxtractor gem=ruby-dev git=git bwrap=bubblewrap"

missing_apt=()
for pair in $APT; do
  have "${pair%%=*}" || missing_apt+=("${pair#*=}")
done

# Downloads are checked against a fixed fingerprint; a file that differs is not installed.
fetch() { # url sha256 destination
  python3 - "$@" <<'PY'
import hashlib, sys, urllib.request
url, want, path = sys.argv[1:4]
seen = hashlib.sha256()
with urllib.request.urlopen(url, timeout=300) as web, open(path, "wb") as out:
    while block := web.read(1 << 20):
        seen.update(block)
        out.write(block)
if seen.hexdigest() != want:
    sys.exit("download does not match the expected fingerprint")
PY
}

note "What will happen"
echo "The app goes into $VENV. Nothing that is already installed is installed again."
if [ "$TOOLS" = 1 ]; then
  echo "System packages missing here (${#missing_apt[@]}): ${missing_apt[*]:-none}"
  echo "Also, if missing: zsteg, capa, jbmc, RsaCtfTool, sstv and several Python tools."
  echo "A tool your system's packages do not have is downloaded from its makers."
  echo "A machine with none of these needs several GB and a long download."
fi
if [ "$YES" != 1 ]; then
  read -r -p "Continue? (yes/no) " answer
  case "$answer" in y|Y|yes|YES) ;; *) echo "Nothing was installed."; exit 0 ;; esac
fi

note "Basics"
$SUDO apt-get update -qq || echo "Could not refresh the package list; using what is there."
apt_one() { # one package at a time, so one that does not exist here does not stop the rest
  echo "  installing $1"
  $SUDO env DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends "$1" >"$TMP/apt.log" 2>&1 \
    || FAILED+=("$1 (not available from apt here)")
}
for p in python3 python3-venv ca-certificates; do
  dpkg -s "$p" >/dev/null 2>&1 || apt_one "$p"
done
python3 -c 'import sys; sys.exit(sys.version_info < (3, 10))' || { echo "Python 3.10 or newer is needed."; exit 1; }

if [ "$TOOLS" = 1 ]; then
  note "Tools from the system's packages"
  for p in "${missing_apt[@]:-}"; do
    [ -n "$p" ] && apt_one "$p"
  done
  if [ -x /usr/share/ghidra/support/analyzeHeadless ] && ! have analyzeHeadless; then
    $SUDO ln -sf /usr/share/ghidra/support/analyzeHeadless /usr/local/bin/analyzeHeadless
  fi
fi

# What the system's packages did not provide (Ubuntu lacks several that Kali has).
OPT=/opt/ctfa-tools
link() { $SUDO ln -sf "$1" "/usr/local/bin/$2"; }
script() { # name url sha256
  fetch "$2" "$3" "$TMP/$1.py" && $SUDO install -m 644 "$TMP/$1.py" "$OPT/$1.py" \
    && printf '#!/bin/sh\nexec python3 %s "$@"\n' "$OPT/$1.py" >"$TMP/$1" && $SUDO install -m 755 "$TMP/$1" "/usr/local/bin/$1"
}
get_rizin() {
  fetch https://github.com/rizinorg/rizin/releases/download/v0.9.1/rizin-v0.9.1-static-x86_64.tar.xz \
    9102249a9f0b6319c5334a2e5cf8d9cc3f2035e1d3def027c41f6a90f647e8cf "$TMP/rizin.tar.xz" \
    && $SUDO mkdir -p "$OPT/rizin" && $SUDO tar -xf "$TMP/rizin.tar.xz" -C "$OPT/rizin" || return 1
  for n in rizin rz-bin; do
    f="$(find "$OPT/rizin" -name "$n" -type f | head -1)"; [ -n "$f" ] && link "$f" "$n" || return 1
  done
}
get_jadx() {
  fetch https://github.com/skylot/jadx/releases/download/v1.5.7/jadx-1.5.7.zip \
    1755e4242ade71a077438723689f404079592ec7764a3a0572f98fef94ebcbf3 "$TMP/jadx.zip" \
    && $SUDO mkdir -p "$OPT/jadx" && $SUDO unzip -qo "$TMP/jadx.zip" -d "$OPT/jadx" \
    && $SUDO chmod 755 "$OPT/jadx/bin/jadx" && link "$OPT/jadx/bin/jadx" jadx
}
get_ghidra() {
  # This release needs Java 25. It gets it through its own start script, whatever "java" means here.
  jvm=/usr/lib/jvm/java-25-openjdk-amd64
  [ -x "$jvm/bin/javac" ] || apt_one openjdk-25-jdk-headless
  [ -x "$jvm/bin/javac" ] || { echo "Java 25 is not available from apt here"; return 1; }
  fetch https://github.com/NationalSecurityAgency/ghidra/releases/download/Ghidra_12.2_build/ghidra_12.2_PUBLIC_20261016.zip \
    2c2cd776db3c1f6a097ba418922378ac3649cadd5e844a6f5f088ae628a7be67 "$TMP/ghidra.zip" \
    && $SUDO unzip -qo "$TMP/ghidra.zip" -d "$OPT" && rm -f "$TMP/ghidra.zip" || return 1
  printf '#!/bin/sh\nJAVA_HOME=%s exec %s "$@"\n' "$jvm" "$OPT/ghidra_12.2_PUBLIC/support/analyzeHeadless" >"$TMP/analyzeHeadless"
  $SUDO rm -f /usr/local/bin/analyzeHeadless
  $SUDO install -m 755 "$TMP/analyzeHeadless" /usr/local/bin/analyzeHeadless
}
get_diec() {
  . /etc/os-release
  case "${VERSION_CODENAME:-}" in
    jammy) f=die_4.0.0_jammy_amd64.deb h=f125701cef35d747b9303daf8119e46ece85d1a0c66cf5ee5d302ad00e948729 ;;
    kali-rolling) f=die_4.0.0_kalilinux_amd64.deb h=6e410d333a653c72d28884fb4253096da746f4b1a94f1567af5f413ab6a22f7a ;;
    *) f=die_4.0.0_noble_amd64.deb h=4cd107f2269c5ddcd3327272a279c5c9d7e726ff194a2d4c5fe46f9f90427480 ;;
  esac
  fetch "https://github.com/horsicq/DIE-engine/releases/download/4.0.0/$f" "$h" "$TMP/$f" \
    && $SUDO env DEBIAN_FRONTEND=noninteractive apt-get install -y -qq "$TMP/$f"
}
get_bulk_extractor() { # no package for it here, so it is compiled from its source
  for p in build-essential libssl-dev libexpat1-dev zlib1g-dev libre2-dev flex pkg-config; do
    dpkg -s "$p" >/dev/null 2>&1 || apt_one "$p"
  done
  fetch https://github.com/simsong/bulk_extractor/releases/download/v2.2.0/bulk_extractor-2.2.0.tar.gz \
    b9e15d40d711aa43590e1bf1a25d30943e3bad8371281d7c80d3803a6f34c268 "$TMP/be.tar.gz" \
    && tar -xf "$TMP/be.tar.gz" -C "$TMP" \
    && (cd "$TMP/bulk_extractor-2.2.0" && ./configure && make -j2 && $SUDO make install)
}
get_pdfid() {
  script pdfid https://raw.githubusercontent.com/DidierStevens/DidierStevensSuite/6ed6567ae89e11ebea82d3673b6461b1378d986a/pdfid.py \
    e958a01f1c2596470f27d3c308061b85d7059ff476a58d74f1957a71b4f1248f
}
get_pdf_parser() {
  script pdf-parser https://raw.githubusercontent.com/DidierStevens/DidierStevensSuite/6ed6567ae89e11ebea82d3673b6461b1378d986a/pdf-parser.py \
    a9fa2faa25e88ab0293543d14aa168ff21fc9fd25a0a8ad657b0dad3171214ac
}
get_pyinstxtractor() {
  script pyinstxtractor https://raw.githubusercontent.com/extremecoders-re/pyinstxtractor/815d31cf26bc71e62f851b2e549452e7b7c9dd98/pyinstxtractor.py \
    94e0b6c9d5151bbeefc7e7452e96e24b396c2dbfcb0348e5f12c4c0865fefe58
}
if [ "$TOOLS" = 1 ]; then
  note "Tools from their makers"
  $SUDO mkdir -p "$OPT"
  # program=how to get it
  for pair in rizin=get_rizin jadx=get_jadx analyzeHeadless=get_ghidra diec=get_diec \
              bulk_extractor=get_bulk_extractor pdfid=get_pdfid pdf-parser=get_pdf_parser pyinstxtractor=get_pyinstxtractor; do
    name="${pair%%=*}"
    have "$name" && continue
    echo "  installing $name"
    "${pair#*=}" >"$TMP/$name.log" 2>&1 || { FAILED+=("$name"); echo "    failed:"; tail -5 "$TMP/$name.log"; }
  done
fi

note "The app"
# --system-site-packages: a Python library the system already has is not downloaded again.
python3 -m venv --system-site-packages "$VENV" || { echo "Could not create $VENV"; exit 1; }
PIP="$VENV/bin/pip"
sed -n '/^__WHEEL__$/,$p' "$0" | tail -n +2 | base64 -d >"$TMP/$WHEEL_NAME" || { echo "This file is damaged."; exit 1; }
"$PIP" install -q --upgrade --force-reinstall --no-deps "$TMP/$WHEEL_NAME" || { echo "The app did not install."; exit 1; }
"$PIP" install -q "$TMP/${WHEEL_NAME}[all]" || FAILED+=("some Python libraries of the app")

if [ "$TOOLS" = 1 ]; then
  note "Python tools"
  export PATH="$VENV/bin:$PATH"
  # program=package
  for pair in ROPgadget=ROPgadget xortool=xortool nth=name-that-hash vol=volatility3 olevba=oletools pwn=pwntools; do
    have "${pair%%=*}" || { echo "  installing ${pair#*=}"; "$PIP" install -q "${pair#*=}" >"$TMP/pip.log" 2>&1 || FAILED+=("${pair#*=}"); }
  done
  have sstv || { echo "  installing sstv"; "$PIP" install -q "git+https://github.com/colaclanth/sstv@3e556eee8ad4c4425799cb652bac26ee58f8e113" >"$TMP/pip.log" 2>&1 || FAILED+=("sstv"); }
  if ! have RsaCtfTool; then
    echo "  installing RsaCtfTool"
    { git init -q "$TMP/rsa" \
      && git -C "$TMP/rsa" fetch -q --depth 1 https://github.com/RsaCtfTool/RsaCtfTool 67a03c7f99242e6d428c1214ecf75be6e128e6d0 \
      && git -C "$TMP/rsa" checkout -q FETCH_HEAD \
      && "$PIP" install -q -r "$TMP/rsa/requirements.txt" && "$PIP" install -q "$TMP/rsa"; } >"$TMP/pip.log" 2>&1 \
      || FAILED+=("RsaCtfTool")
  fi
  if ! have zsteg; then
    echo "  installing zsteg"
    $SUDO gem install --no-document zsteg >"$TMP/gem.log" 2>&1 || FAILED+=("zsteg")
  fi
  if ! have capa; then
    echo "  installing capa"
    { fetch https://github.com/mandiant/capa/releases/download/v10.0.0/capa-v10.0.0-linux.zip \
        96cb5115f495024a478b0e9f9f77f9027058155589235fbd4c50e7382055fcca "$TMP/capa.zip" \
      && python3 -c 'import sys,zipfile; zipfile.ZipFile(sys.argv[1]).extract("capa", sys.argv[2])' "$TMP/capa.zip" "$TMP" \
      && $SUDO install -m 755 "$TMP/capa" /usr/local/bin/capa; } >"$TMP/capa.log" 2>&1 || FAILED+=("capa")
  fi
  if [ ! -x /opt/jbmc/jbmc ]; then
    echo "  installing jbmc"
    { fetch https://github.com/diffblue/cbmc/releases/download/cbmc-6.11.0/ubuntu-24.04-cbmc-6.11.0-Linux.deb \
        b3721aa541038384d7801ea3aeabbcddc3e8845ac8f1cbff637cf8dec7481ac8 "$TMP/cbmc.deb" \
      && dpkg -x "$TMP/cbmc.deb" "$TMP/cbmc" && $SUDO mkdir -p /opt/jbmc \
      && $SUDO cp "$TMP/cbmc/usr/bin/jbmc" "$TMP"/cbmc/usr/lib/*.jar /opt/jbmc/; } >"$TMP/jbmc.log" 2>&1 || FAILED+=("jbmc")
  fi
fi

note "Start command"
mkdir -p "$BIN"
cat >"$BIN/ctfa" <<EOF
#!/bin/sh
PATH="$VENV/bin:\$PATH" exec "$VENV/bin/ctfa-student" "\$@"
EOF
chmod 755 "$BIN/ctfa"

note "Done"
# An apt package that was missing may have been installed another way since.
left=()
for f in "${FAILED[@]:-}"; do
  case "$f" in
    "rizin (not"*) have rizin || left+=("$f") ;;
    "jadx (not"*) have jadx || left+=("$f") ;;
    "ghidra (not"*) have analyzeHeadless || left+=("$f") ;;
    "detect-it-easy (not"*) have diec || left+=("$f") ;;
    "bulk-extractor (not"*) have bulk_extractor || left+=("$f") ;;
    "pdfid (not"*) have pdfid || left+=("$f") ;;
    "pdf-parser (not"*) have pdf-parser || left+=("$f") ;;
    "pyinstxtractor (not"*) have pyinstxtractor || left+=("$f") ;;
    "") ;;
    *) left+=("$f") ;;
  esac
done
FAILED=("${left[@]:-}")
[ -z "${FAILED[0]:-}" ] && FAILED=()
if [ "${#FAILED[@]}" -gt 0 ]; then
  echo "Not installed (the app works without them and skips those tools):"
  printf '  - %s\n' "${FAILED[@]}"
fi
case ":$PATH_AT_START:" in
  *":$BIN:"*) echo "Start it with:  ctfa" ;;
  *) echo "Start it with:  $BIN/ctfa" ;;
esac
exit 0
