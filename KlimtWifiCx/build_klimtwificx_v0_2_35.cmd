@echo off
rem SPDX-License-Identifier: MS-PL
rem Copyright (c) 2026 Ko_KO_CHICKEN
rem build_klimtwificx_v0_2_35.cmd - build + test-sign KlimtWifiCx v0.2.35 (auto-loads D:\ or E:\ EWDK if needed)
setlocal
cd /d "%~dp0"
where msbuild >nul 2>&1
if errorlevel 1 (
  if exist "D:\BuildEnv\SetupBuildEnv.cmd" (
    call "D:\BuildEnv\SetupBuildEnv.cmd"
  ) else if exist "E:\BuildEnv\SetupBuildEnv.cmd" (
    call "E:\BuildEnv\SetupBuildEnv.cmd"
  )
)
@echo off
where msbuild >nul 2>&1
if errorlevel 1 (
  echo ERROR: msbuild not found - mount the EWDK on D:\ or E:\ ^(or start LaunchBuildEnv.cmd^) and run again
  exit /b 1
)
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0build_klimtwificx_v0_2_35.ps1" %*
exit /b %errorlevel%
