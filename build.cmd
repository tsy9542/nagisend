@echo off
cd /d "%~dp0"
go test -buildvcs=false . || exit /b 1
go build -trimpath -buildvcs=false -ldflags="-s -w" -o NagiSend.exe .
