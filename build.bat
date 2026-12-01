@echo off
setlocal
where go >nul 2>nul
if errorlevel 1 (
  echo Go 1.22 or newer is required: https://go.dev/dl/
  exit /b 1
)
go test ./...
if errorlevel 1 exit /b 1
go build -trimpath -ldflags="-s -w -H=windowsgui" -o TGWSProxy.exe .
if errorlevel 1 exit /b 1
echo Built TGWSProxy.exe
