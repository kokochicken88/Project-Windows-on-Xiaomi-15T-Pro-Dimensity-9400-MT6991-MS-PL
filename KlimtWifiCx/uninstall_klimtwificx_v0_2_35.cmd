@echo off
rem SPDX-License-Identifier: MS-PL
rem Copyright (c) 2026 Ko_KO_CHICKEN
rem uninstall_klimtwificx_v0_2_35.cmd - remove the Root\KlimtWifiCx device (Run as administrator)
setlocal
set HERE=%~dp0
net session >nul 2>&1
if errorlevel 1 (
  echo ERROR: not elevated - long-press this file and choose "Run as administrator"
  pause
  exit /b 1
)
"%HERE%devcon.exe" remove "Root\KlimtWifiCx"
echo To also delete the driver package: pnputil /enum-drivers, find klimtwificx.inf, then pnputil /delete-driver oemNN.inf
echo The W-1 driver KlimtWifi stays disabled; to use it again: sc config KlimtWifi start= demand
pause
