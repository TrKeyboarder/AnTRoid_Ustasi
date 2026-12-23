#!/bin/sh
# AnTRoid_Ustası launcher.
# Runs on the bundled venv (PyQt6 + segno) shipped at /usr/lib/antroid-ustasi/venv;
# the Rust bridge is installed alongside it and python ships read-only in
# /usr/share/antroid-ustasi/.
export ANTROID_USTASI_BRIDGE="${ANTROID_USTASI_BRIDGE:-/usr/lib/antroid-ustasi/antroid-ustasi-bridge}"
VENV_PY=/usr/lib/antroid-ustasi/venv/bin/python
if [ -x "$VENV_PY" ]; then
    exec "$VENV_PY" /usr/share/antroid-ustasi/main.py "$@"
fi
exec /usr/bin/python3 /usr/share/antroid-ustasi/main.py "$@"
