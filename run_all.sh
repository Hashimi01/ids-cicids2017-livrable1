#!/usr/bin/env bash
# Livrable 1 : preparation des donnees puis entrainement, strictement sequentiels.
set -euo pipefail
cd "$(dirname "$0")"; PY=.venv/Scripts/python.exe; [ -x "$PY" ] || PY=.venv/bin/python
mkdir -p results; rm -f results/train.json
for s in prepare train; do
  echo "== $s"; "$PY" -I -u src/$s.py > results/$s.log 2>&1 || { echo "ECHEC $s"; tail -20 results/$s.log; exit 1; }
done
echo "== termine"
