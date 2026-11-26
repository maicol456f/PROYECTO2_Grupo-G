#!/bin/sh
# Ejecuta toda la verificación: autoprueba, pruebas unitarias, ataques y benchmark rápido.
set -e
cd "$(dirname "$0")/.."
echo "### 1/4 selftest";  (cd src && python3 -m dhaes selftest)
echo "### 2/4 pruebas unitarias"; python3 -m unittest discover -s tests
echo "### 3/4 ataques";   (cd src && python3 -m dhaes attack all)
echo "### 4/4 benchmark rápido"; (cd src && python3 -m dhaes bench --quick)
echo "TODO OK"
