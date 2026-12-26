@echo off
rem SPDX-License-Identifier: MS-PL
rem Copyright (c) 2026 Ko_KO_CHICKEN
rem klimtwificx_status_v0_2_35.cmd - collect KlimtWifiCx v0.2.35 diagnostics into klimtwificx_status.txt (next to this file)
rem Run it AFTER trying to connect (Wi-Fi list -> your network -> Connect -> password).
rem Windows 11 24H2+: "netsh wlan show networks" needs Location turned on (Settings > Privacy & security > Location).
rem v0.2.5: run it right after a failed connect (within ~1 minute); the WdiNN values are the driver's WDI command trace.
rem v0.2.21: prints its progress (7 steps, about 1 minute); a window title starting with "Select" = paused, press Esc.
setlocal
set HERE=%~dp0
set OUT=%HERE%klimtwificx_status.txt
echo KlimtWifiCx v0.2.35 status %date% %time% > "%OUT%"
echo status 1/7 device + driver ...
echo ---- devcon status >> "%OUT%"
if exist "%HERE%devcon.exe" "%HERE%devcon.exe" status "Root\KlimtWifiCx" >> "%OUT%" 2>&1
echo ---- pnputil >> "%OUT%"
pnputil /enum-devices /deviceid "Root\KlimtWifiCx" /drivers >> "%OUT%" 2>&1
echo ---- service >> "%OUT%"
sc query KlimtWifiCx >> "%OUT%" 2>&1
sc query KlimtWifi >> "%OUT%" 2>&1
echo status 2/7 netsh wlan ...
echo ---- netsh wlan show interfaces >> "%OUT%"
netsh wlan show interfaces >> "%OUT%" 2>&1
echo ---- netsh wlan show drivers (what Windows thinks the driver supports) >> "%OUT%"
netsh wlan show drivers >> "%OUT%" 2>&1
echo ---- netsh wlan show networks mode=bssid >> "%OUT%"
netsh wlan show networks mode=bssid >> "%OUT%" 2>&1
echo ---- netsh wlan show profiles >> "%OUT%"
netsh wlan show profiles >> "%OUT%" 2>&1
echo status 3/7 ipconfig / route / arp ...
echo ---- ipconfig /all >> "%OUT%"
ipconfig /all >> "%OUT%" 2>&1
echo ---- route print -4 >> "%OUT%"
route print -4 >> "%OUT%" 2>&1
echo ---- arp -a >> "%OUT%"
arp -a >> "%OUT%" 2>&1
echo status 4/7 ping (up to 20 s) ...
echo ---- ping default gateway (from route table) >> "%OUT%"
for /f "tokens=3" %%g in ('route print -4 0.0.0.0 ^| findstr /r /c:"^ *0\.0\.0\.0 "') do (
  echo gateway %%g >> "%OUT%"
  ping -n 4 %%g >> "%OUT%" 2>&1
)
echo ---- ping 1.1.1.1 / www.msftconnecttest.com >> "%OUT%"
ping -n 3 1.1.1.1 >> "%OUT%" 2>&1
ping -n 2 www.msftconnecttest.com >> "%OUT%" 2>&1
echo status 5/7 WLAN events ...
echo ---- WLAN-AutoConfig events (last 25) >> "%OUT%"
wevtutil qe Microsoft-Windows-WLAN-AutoConfig/Operational /c:25 /rd:true /f:text >> "%OUT%" 2>&1
echo status 6/7 WLAN report (up to 30 s) ...
echo ---- WLAN report (copied as wlan-report-latest.html next to this file) >> "%OUT%"
netsh wlan show wlanreport >> "%OUT%" 2>&1
if exist "%ProgramData%\Microsoft\Windows\WlanReport\wlan-report-latest.html" copy /y "%ProgramData%\Microsoft\Windows\WlanReport\wlan-report-latest.html" "%HERE%wlan-report-latest.html" >nul
echo status 7/7 driver registry values ...
echo ---- registry Parameters >> "%OUT%"
reg query "HKLM\SYSTEM\CurrentControlSet\Services\KlimtWifiCx\Parameters" >> "%OUT%" 2>&1
echo status done.
if /i "%~1"=="nopause" exit /b 0
type "%OUT%"
echo.
echo Saved: %OUT%  and  %HERE%wlan-report-latest.html
echo Both contain network names, MAC and IP addresses. Remove them before you publish a report.
pause
