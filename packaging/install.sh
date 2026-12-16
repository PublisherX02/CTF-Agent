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
diec=detect-it-easy pyinstxtractor=pyinstxtractor gem=ruby-dev git=git"

missing_apt=()
for pair in $APT; do
  have "${pair%%=*}" || missing_apt+=("${pair#*=}")
done

note "What will happen"
echo "The app goes into $VENV. Nothing that is already installed is installed again."
if [ "$TOOLS" = 1 ]; then
  echo "System packages missing here (${#missing_apt[@]}): ${missing_apt[*]:-none}"
  echo "Also, if missing: zsteg, capa, jbmc, RsaCtfTool, sstv and several Python tools."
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

note "The app"
# --system-site-packages: a Python library the system already has is not downloaded again.
python3 -m venv --system-site-packages "$VENV" || { echo "Could not create $VENV"; exit 1; }
PIP="$VENV/bin/pip"
sed -n '/^__WHEEL__$/,$p' "$0" | tail -n +2 | base64 -d >"$TMP/$WHEEL_NAME" || { echo "This file is damaged."; exit 1; }
"$PIP" install -q --upgrade --force-reinstall --no-deps "$TMP/$WHEEL_NAME" || { echo "The app did not install."; exit 1; }
"$PIP" install -q "$TMP/$WHEEL_NAME[all]" || FAILED+=("some Python libraries of the app")

if [ "$TOOLS" = 1 ]; then
  note "Python tools"
  export PATH="$VENV/bin:$PATH"
  # program=package
  for pair in ROPgadget=ROPgadget xortool=xortool nth=name-that-hash vol=volatility3 olevba=oletools pwn=pwntools; do
    have "${pair%%=*}" || { echo "  installing ${pair#*=}"; "$PIP" install -q "${pair#*=}" >"$TMP/pip.log" 2>&1 || FAILED+=("${pair#*=}"); }
  done
  have sstv || { echo "  installing sstv"; "$PIP" install -q "git+https://github.com/colaclanth/sstv" >"$TMP/pip.log" 2>&1 || FAILED+=("sstv"); }
  if ! have RsaCtfTool; then
    echo "  installing RsaCtfTool"
    { git clone -q --depth 1 https://github.com/RsaCtfTool/RsaCtfTool "$TMP/rsa" \
      && "$PIP" install -q -r "$TMP/rsa/requirements.txt" && "$PIP" install -q "$TMP/rsa"; } >"$TMP/pip.log" 2>&1 \
      || FAILED+=("RsaCtfTool")
  fi
  if ! have zsteg; then
    echo "  installing zsteg"
    $SUDO gem install --no-document zsteg >"$TMP/gem.log" 2>&1 || FAILED+=("zsteg")
  fi
  # Downloads checked against a fixed fingerprint; a file that differs is not installed.
  fetch() { # url sha256 destination
    python3 - "$@" <<'PY'
import hashlib, sys, urllib.request
url, want, path = sys.argv[1:4]
data = urllib.request.urlopen(url, timeout=300).read()
if hashlib.sha256(data).hexdigest() != want:
    sys.exit("download does not match the expected fingerprint")
open(path, "wb").write(data)
PY
  }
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
if [ "${#FAILED[@]}" -gt 0 ]; then
  echo "Not installed (the app works without them and skips those tools):"
  printf '  - %s\n' "${FAILED[@]}"
fi
case ":$PATH_AT_START:" in
  *":$BIN:"*) echo "Start it with:  ctfa" ;;
  *) echo "Start it with:  $BIN/ctfa" ;;
esac
exit 0
