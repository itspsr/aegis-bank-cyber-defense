#!/usr/bin/env bash
# AEGIS – Bank Cyber Defense Command Center: local runner for macOS / Linux.
# Serves this folder at http://localhost:8080 (admin: /admin.html).
set -u
cd "$(dirname "$0")" || exit 1

PORT=8080
URL="http://localhost:${PORT}"

echo "============================================"
echo " AEGIS - Bank Cyber Defense Command Center"
echo "============================================"
echo
echo " Normal login : ${URL}"
echo " Admin login  : ${URL}/admin.html"
echo
echo " Keep this terminal open while using AEGIS."
echo " Press Ctrl+C to stop the local server."
echo

# Find Python 3.
PY=""
if command -v python3 >/dev/null 2>&1; then
  PY="python3"
elif command -v python >/dev/null 2>&1; then
  PY="python"
fi

if [ -z "$PY" ]; then
  echo "[ERROR] Python 3 was not found on this computer."
  echo
  echo " AEGIS needs Python 3 only to serve these files locally."
  echo "  macOS : install from https://www.python.org/downloads/"
  echo "          or:  brew install python3"
  echo "  Linux : sudo apt install python3   (Debian/Ubuntu)"
  echo "          sudo dnf install python3   (Fedora)"
  echo "          sudo pacman -S python      (Arch)"
  echo
  echo " No install option - use the live site instead:"
  echo "   https://itspsr.github.io/aegis-bank-cyber-defense/"
  echo " (you can also install it as an app from the browser)"
  exit 1
fi

# Open the browser (best effort; the server runs either way).
echo "Starting local server on port ${PORT} using: ${PY}"
echo "Opening your browser..."
if command -v open >/dev/null 2>&1; then
  (sleep 1; open "$URL") >/dev/null 2>&1 &
elif command -v xdg-open >/dev/null 2>&1; then
  (sleep 1; xdg-open "$URL") >/dev/null 2>&1 &
else
  echo "Open this address in your browser: ${URL}"
fi

exec "$PY" -m http.server "$PORT"
