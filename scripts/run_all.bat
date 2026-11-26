@echo off
cd /d "%~dp0.."
echo ### 1/4 selftest
pushd src & python -m dhaes selftest & popd
echo ### 2/4 pruebas unitarias
python -m unittest discover -s tests
echo ### 3/4 ataques
pushd src & python -m dhaes attack all & popd
echo ### 4/4 benchmark rapido
pushd src & python -m dhaes bench --quick & popd
