@echo off
rem SPDX-License-Identifier: MS-PL
rem Copyright (c) 2026 Ko_KO_CHICKEN
rem install_klimtwificx_v0_2_35.cmd - run ON THE PHONE in Windows: long-press -> Run as administrator
rem 1) stops the W-1 test driver KlimtWifi (only one driver may own the MT6653)
rem 2) trusts the klimt test certificate (Root + TrustedPublisher) so the package installs without a prompt
rem 3) creates the Root\KlimtWifiCx device with devcon and installs KlimtWifiCx.inf
rem 4) waits 45 s (with a countdown) and writes klimtwificx_status.txt next to this file
rem v0.2.21: if the window title starts with "Select", Windows paused the script (QuickEdit) - press Esc to continue
setlocal
set HERE=%~dp0
set OUT=%HERE%klimtwificx_status.txt

net session >nul 2>&1
if errorlevel 1 (
  echo ERROR: not elevated - long-press this file and choose "Run as administrator"
  pause
  exit /b 1
)
rem v0.2.10+/v0.2.27..34: remove obsolete / stale-default registry values (clears stale SwWorkerPrio / SwPmCam / SwTxWakeThr / SwFastTail / SwAltProbe / SwRxBatchThr / v0.2.29-33 traps)
for %%v in (Tx0CtParse Tx0Dw6 StaHdrTrans SwTx0Q Sw5gPreBss SwFastTail SwPollUs SwRxBatchThr SwRtsPolicy SwTxAmsdu SwPwrDiag SwPubDefer SwAltProbe SwWorkerPrio SwPmCam SwTxWakeThr SwMbmc) do reg delete "HKLM\SYSTEM\CurrentControlSet\Services\KlimtWifiCx\Parameters" /v %%v /f >nul 2>&1
for %%f in (KlimtWifiCx.sys KlimtWifiCx.inf KlimtWifiCx.cat klimt_test.cer devcon.exe) do (
  if not exist "%HERE%%%f" (
    echo ERROR: %%f is missing next to this script
    pause
    exit /b 1
  )
)

echo == 1/4 stop the W-1 driver KlimtWifi (if installed)
sc query KlimtWifi >nul 2>&1
if not errorlevel 1 (
  sc stop KlimtWifi >nul 2>&1
  timeout /t 5 /nobreak >nul
  sc config KlimtWifi start= disabled >nul 2>&1
)

echo == 2/4 trust the test certificate
certutil -f -addstore Root "%HERE%klimt_test.cer" >nul
if errorlevel 1 (
  echo ERROR: certutil Root failed
  pause
  exit /b 1
)
certutil -f -addstore TrustedPublisher "%HERE%klimt_test.cer" >nul
if errorlevel 1 (
  echo ERROR: certutil TrustedPublisher failed
  pause
  exit /b 1
)

echo == 3/4 install
rem devcon find prints "No matching devices found." when the Root\KlimtWifiCx device does not exist yet
"%HERE%devcon.exe" find "Root\KlimtWifiCx" | findstr /i /c:"No matching devices" >nul
if errorlevel 1 (
  echo device exists - updating the driver
  "%HERE%devcon.exe" update "%HERE%KlimtWifiCx.inf" "Root\KlimtWifiCx"
) else (
  echo creating Root\KlimtWifiCx
  "%HERE%devcon.exe" install "%HERE%KlimtWifiCx.inf" "Root\KlimtWifiCx"
)
echo devcon exit code %errorlevel%

echo == 4/4 waiting 45 s for the first scan, then collecting the status (about 1 more minute)
echo    (if the window title starts with "Select", press Esc - a click in the window pauses the script)
for %%s in (45 40 35 30 25 20 15 10 5) do (
  echo    ... %%s s
  timeout /t 5 /nobreak >nul
)
call "%HERE%klimtwificx_status_v0_2_35.cmd" nopause
echo.
echo Saved: %OUT%
echo Now connect to Wi-Fi. If it does not work, run klimtwificx_status_v0_2_35.cmd as administrator and read klimtwificx_status.txt.
pause
