#!/bin/sh
# Vollständige DoH-Adresse des Testgeräts, optional der Ursprung des Admin-Ports.
exec python3 -B "$(dirname "$0")/smoke.py" "$@"
