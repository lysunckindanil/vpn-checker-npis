@echo off
setlocal
pushd "%~dp0"
python.exe -I -S -B "%~dp0app.py" --ask-admin
if errorlevel 1 pause
popd
