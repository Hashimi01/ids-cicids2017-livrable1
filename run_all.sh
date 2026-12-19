#!/usr/bin/env bash
# Livrable 1 : audit, preparation, selection et entrainement, dictionnaire (strictement sequentiel).
set -euo pipefail
cd "$(dirname "$0")"; PY=.venv/Scripts/python.exe; [ -x "$PY" ] || PY=.venv/bin/python
mkdir -p results; rm -f results/train.json
for s in inspect_raw audit_raw prepare train dictionnaire; do
  echo "== $s"; "$PY" -I -u src/$s.py > results/$s.log 2>&1 || { echo "ECHEC $s"; tail -20 results/$s.log; exit 1; }
done
echo "== termine"
