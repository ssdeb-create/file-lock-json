#!/usr/bin/env bash
set -euo pipefail

# Strict OS gate: File Lock Desktop Auto Backup supports Windows 11 and Linux only.
OS_NAME="$(uname -s 2>/dev/null || echo unknown)"
if [[ "$OS_NAME" != "Linux" ]]; then
  echo "ERROR: Unsupported operating system '$OS_NAME'." >&2
  echo "File Lock Desktop Auto Backup supports Windows 11 (build >= 22000) and Linux only." >&2
  exit 2
fi

INSTALL_DIR="${XDG_DATA_HOME:-$HOME/.local/share}/filelock-backup"
BIN_DIR="$HOME/.local/bin"
APP_DIR="${XDG_DATA_HOME:-$HOME/.local/share}/applications"
DESKTOP_FILE="$APP_DIR/filelock-backup.desktop"
WEB_URL="${FILELOCK_WEB_URL:-https://file-lock-json.vercel.app}"
API_URL="${FILELOCK_API_BASE_URL:-https://file-lock-json-sg.onrender.com}"
REGISTER_SCHEDULE=0
UNINSTALL=0

usage() {
  cat <<'EOF'
Usage: ./install-linux.sh [--register-schedule] [--web-url URL] [--api-url URL] [--uninstall]
Installs File Lock Auto Backup for the current Linux user (no root required).
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --register-schedule)
      REGISTER_SCHEDULE=1
      shift
      ;;
    --web-url)
      WEB_URL="${2:-}"
      shift 2
      ;;
    --api-url)
      API_URL="${2:-}"
      shift 2
      ;;
    --uninstall)
      UNINSTALL=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "ERROR: Unknown argument: $1" >&2
      usage >&2
      exit 1
      ;;
  esac
done

if [[ "$UNINSTALL" -eq 1 ]]; then
  if [[ -x "$BIN_DIR/filelock-backup" ]]; then
    "$BIN_DIR/filelock-backup" uninstall-schedule >/dev/null 2>&1 || true
  fi
  rm -f "$BIN_DIR/filelock-backup" "$DESKTOP_FILE"
  rm -rf "$INSTALL_DIR"
  echo "Uninstall complete. User config/logs in ${XDG_CONFIG_HOME:-$HOME/.config}/filelock-backup were kept."
  exit 0
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SRC_DIR="$SCRIPT_DIR"
if [[ ! -f "$SRC_DIR/filelock-backup" ]]; then
  if [[ -f "$SCRIPT_DIR/filelock-backup/filelock-backup" ]]; then
    SRC_DIR="$SCRIPT_DIR/filelock-backup"
  else
    echo "ERROR: filelock-backup binary not found next to install-linux.sh. Extract the full Linux tar.gz first." >&2
    exit 1
  fi
fi

mkdir -p "$INSTALL_DIR" "$BIN_DIR" "$APP_DIR"
rm -rf "$INSTALL_DIR"/*
cp -a "$SRC_DIR"/. "$INSTALL_DIR/"
chmod +x "$INSTALL_DIR/filelock-backup"
ln -sf "$INSTALL_DIR/filelock-backup" "$BIN_DIR/filelock-backup"
echo "[OK] Installed File Lock Auto Backup to $INSTALL_DIR"
echo "[OK] Linked CLI command: $BIN_DIR/filelock-backup"

cat > "$DESKTOP_FILE" <<EOF
[Desktop Entry]
Type=Application
Version=1.0
Name=File Lock & Auto Backup
Comment=File Lock workspace and periodic Google Drive Auto Backup
Exec="$BIN_DIR/filelock-backup" open-ui --web-url "$WEB_URL" --section backup
Icon=drive-harddisk
Terminal=false
Categories=Utility;Office;Security;
X-FileLock-WebURL=$WEB_URL
EOF
chmod 644 "$DESKTOP_FILE"
echo "[OK] Installed desktop launcher: $DESKTOP_FILE"

if [[ "$REGISTER_SCHEDULE" -eq 1 ]]; then
  if "$BIN_DIR/filelock-backup" install-schedule; then
    echo "[OK] Registered periodic backup schedule."
  else
    echo "WARN: Could not register periodic schedule automatically. Run 'filelock-backup install-schedule' after pairing." >&2
  fi
fi

echo ""
echo "File Lock Auto Backup installation complete!"
echo "Next steps:"
echo "  1. Ensure $BIN_DIR is on your PATH."
echo "  2. Open File Lock ($WEB_URL) and sign in."
echo "  3. Generate a pairing token (lfc_bak_...) in Auto Backup -> Pair PC."
echo "  4. Run: filelock-backup login --api-url \"$API_URL\" --web-url \"$WEB_URL\""
echo "  5. Enable schedule (systemd --user timer or cron fallback): filelock-backup install-schedule"
echo "  6. Test preview anytime: filelock-backup run --dry-run"
