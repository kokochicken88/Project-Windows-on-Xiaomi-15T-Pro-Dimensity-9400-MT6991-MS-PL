@echo off
rem SPDX-License-Identifier: MS-PL
rem Copyright (c) 2026 Ko_KO_CHICKEN
rem klimtwificx_set_v0_2_35.cmd - KlimtWifiCx v0.2.35 test & speedup switches (run as administrator, then REBOOT the phone)
rem   default     = v0.2.34 CAM + anti-preemption + fast-UL-wake pipeline:
rem                 Dynamic worker priority 12 (SwWorkerPrio=12, above fg browser 10, strictly < realtime 16; eliminates 6-26 ms/s browser preemption),
rem                 MT6653 CAM power-save mode on connect (SwPmCam=1 -> UNI CID 0x02 Tag 0x15 ucPowerMode=0; eliminates 32.8 ms FW PS stalls),
rem                 Fast upload wakeup (SwTxWakeThr=16 -> wake KwRun at Tx0InFlight>=16 + 250 us active poll while TX0 in flight),
rem                 300 s / 360 s KwPublish burst deferral + 60 s KwQueryMib burst deferral (eliminates mid-test 66 ms publish stalls),
rem                 AP HE/ERP/HT-Protection & EID 0x77 UpdateLp telemetry in ThermalDiag,
rem                 plus v0.2.33/32/31/30/28/27 wins (DL-only FastTail=4, ContBursts<=2, unconditional late NetRxQueue notify, SwRxBatchThr=4,
rem                 mid-burst 16-pkt notify, 4x64-bit DMA copy, exact Tx0InFlight HWM, 20 ms orphan reaper, SwAltProbe=2, SwPubDefer=1, SwRtsPolicy=0)
rem v0.2.35 5 GHz presets (SwMbmc = DBDC/MBMC like the vendor driver; default 1 = on at driver start):
rem   prefer5g    = (recommended for the 5 GHz test) default + Windows prefers the 5 GHz BSSID (SwBandPref=1)
rem   mbmclazy    = DBDC on only right before the first 5 GHz connect (SwMbmc=2)
rem   mbmcoff     = never send DBDC/MBMC (SwMbmc=0) = v0.2.34 behaviour
rem   v234        = exact v0.2.34 switch profile (SwMbmc=0)
rem v0.2.34 diagnostic / tuning presets:
rem   nopmcam     = disable UNI CID 0x02 Tag 0x15 CAM PS command (SwPmCam=0)
rem   pmdisable   = send Tag 0x15 CAM + Tag 0x1B PM_DISABLE on connect (SwPmCam=2)
rem   txwake8     = more aggressive upload wake threshold 8 (SwTxWakeThr=8)
rem   txwake64    = v0.2.32/33 upload wake threshold 64 (SwTxWakeThr=64)
rem   v233        = exact v0.2.33 switch profile (SwWorkerPrio=0, SwPmCam=0, SwTxWakeThr=64)
rem v0.2.33 diagnostic / tuning presets:
rem   prio8       = OS default worker priority 8 (SwWorkerPrio=0)
rem   prio10      = gentle dynamic boost priority 10 (SwWorkerPrio=10)
rem   prio12      = balanced dynamic boost priority 12 (SwWorkerPrio=12, default)
rem   prio15      = max safe dynamic priority 15 (SwWorkerPrio=15, still < LOW_REALTIME_PRIORITY)
rem   tail8       = longer FastTail 8 yields (SwFastTail=8)
rem   v232        = v0.2.32-like tuning within safe dynamic band (SwWorkerPrio=15, SwFastTail=8, SwPmCam=0, SwTxWakeThr=64)
rem v0.2.32 diagnostic / rollback presets:
rem   rxbatch8    = v0.2.30/31 RX4 batch threshold 8 (SwRxBatchThr=8)
rem   probe1      = restore continuous 5 s 1 Mbps CCK probes during traffic (SwAltProbe=1)
rem   v231        = exact v0.2.31 switch profile (SwWorkerPrio=0, SwFastTail=8, SwRxBatchThr=8, SwAltProbe=1)
rem v0.2.31 diagnostic / rollback presets:
rem   nopubdefer  = disable KwPublish/KwQueryMib traffic deferral & unchanged-array skip (SwPubDefer=0)
rem   rtspolicy-3 = opt-in STA_REC_PHY_INFO ucRtsPolicy=3 like v0.2.29/30 (SwRtsPolicy=3)
rem   txamsdu-on  = opt-in CONNAC3 HW TX A-MSDU (SwTxAmsdu=1)
rem   pwrdiag-on  = opt-in one-shot UNI CID 0x2B Tag 7 TX power query (SwPwrDiag=1)
rem   v230        = exact v0.2.30 switch profile (SwPubDefer=0, SwRtsPolicy=3, SwTxAmsdu=1, SwPwrDiag=1)
rem v0.2.30 diagnostic / rollback presets:
rem   rxbatch4    = flush RX4 CIDX doorbell every 4 frames (>=44/48 free RX4 slots, SwRxBatchThr=4)
rem   rxbatch16   = v0.2.28/29 RX4 batch threshold 16 (SwRxBatchThr=16)
rem   v229        = exact v0.2.29 switch profile (SwFastTail=4, SwPollUs=750, SwRxBatchThr=16)
rem v0.2.29 diagnostic / rollback presets:
rem   txamsdu-off = disable CONNAC3 HW TX A-MSDU (SwTxAmsdu=0)
rem   rtspolicy-0 = rollback STA_REC_PHY_INFO ucRtsPolicy to 0 like v0.2.28 (SwRtsPolicy=0)
rem   pwrdiag-off = disable one-shot UNI CID 0x2B Tag 7 TX power query (SwPwrDiag=0)
rem   v228        = v0.2.28 switch profile (SwRtsPolicy=0, SwTxAmsdu=0, SwPwrDiag=0, SwFastTail=8, SwPollUs=500)
rem   v0227-poll  = keep v0.2.29 TX fixes (ucRtsPolicy=3 + HW TX A-MSDU) with v0.2.27 1 ms polling (SwTxWake=0, SwPollUs=1000, SwFastTail=8)
rem v0.2.28 diagnostic / rollback presets:
rem   noamsdu    = rollback RX BA to v0.2.27 (SwRxBaAmsdu=0)
rem   notxbatch  = per-packet TX0 doorbell + BAR0 DIDX read (SwTxBatch=0)
rem   norxbatch  = per-packet RX4 doorbell (SwRxBatch=0)
rem   nowake     = disable gWakeEvt event wakeup + restore 1 ms sleep (SwTxWake=0, SwPollUs=1000)
rem   poll1000   = keep event wakeup but use 1000 us active timeout (SwPollUs=1000)
rem   space8us   = rollback HT Cap min MPDU spacing to 8 us (SwAmpduSpace=6)
rem   v227       = exact v0.2.27 switch profile (SwRxBaAmsdu=0, SwTxBatch=0, SwRxBatch=0, SwTxWake=0, SwPollUs=1000, SwAmpduSpace=6)
rem v0.2.27 diagnostic / 5 GHz / rollback presets:
rem   tx8023off  = disable native 802.3 HW MAT auto-probe, stay on 802.11 QoS AC_BE Q1 (SwTx8023=0)
rem   miboff     = disable UNI CID 0x22 HW MIB query (SwMibDiag=0)
rem   tail0      = FastPoll with 0 idle tail yields (SwFastTail=0)
rem   tail64     = v0.2.26 FastPoll tail (SwFastTail=64)
rem   prebss1    = 5 GHz Pre-Auth BSS_INFO after Grant like v0.2.25/26 (Sw5gPreBss=1)
rem   no5gprebss = disable 5 GHz Pre-Auth BSS_INFO + gen4m ALTX0 Auth (Sw5gPreBss=0)
rem   prefer5g   = boost 5 GHz RSSI +25 dBm (capped -35 dBm) so Windows picks 5 GHz first on dual-band SSIDs (SwBandPref=1)
rem   only5g     = hide 2.4 GHz APs to force 5 GHz testing only (SwBandPref=2)
rem   only24g    = keep all v0.2.27 speedups on 2.4 GHz, hide 5 GHz BSSs (Sw5G=0)
rem   ac0bk      = rollback TX0 queue to Q_IDX=0 AC_BK (SwTx0Ac=0)
rem   retry7     = rollback TX0 retry limit to 7 tries / 512 ms (SwTx0Retry=0)
rem   noedca     = disable UNI CID 0x04 EDCA_SET (SwEdca=0)
rem   rxba32     = rollback RX BA window to 32 (SwRxBaWin=32)
rem   v226       = v0.2.26 switch profile (SwTx8023=0, SwMibDiag=0, SwFastTail=64, Sw5gPreBss=1)
rem   v225       = exact v0.2.25 switch profile (SwTx0Ac=0, SwTx0Retry=0, SwEdca=0, SwRxBaWin=32, SwTx8023=0, SwMibDiag=0, Sw5gPreBss=1)
rem   noreorder  = disable Host RX BA reordering (SwRxReorder=0)
rem   txs32      = restore packet-count TXS sampling (SwTx0TxsEvery=32, SwTx0TxsMs=0)
rem   v224       = v0.2.24 switch profile
rem   ht20       = cap channel width to 20 MHz (SwMaxBw=0)
rem   ht1x1      = cap MIMO to 1x1 SISO (SwMaxNss=1)
rem   htonly     = 802.11n HT only, no 802.11ac VHT (SwHt=1)
rem   noht       = legacy a/b/g (SwHt=0, SwBaOffload=0) while keeping Direct TX0 + FastPoll
rem   batx       = TX A-MPDU only, no RX A-MPDU (SwBaOffload=1)
rem   noba       = disable A-MPDU Block Ack offload (SwBaOffload=0)
rem   nodirect   = disable Direct TX0 fast-path (SwTx0Direct=0, uses gDq)
rem   nofastpoll = disable Adaptive FastPoll (SwFastPoll=0, 1 ms worker sleep)
rem   v223       = exact v0.2.23 behaviour rollback
rem   tx0        = force direct 802.3 hardware MAT cut-through from packet 1 (SwDataTx=0)
rem   tx8023     = force direct 802.3 hardware MAT + STA_REC_HDR_TRANS (SwDataTx=0, SwHdrTrans=1)
rem earlier presets (still supported):
rem   mcu, altx, autorate, scanconn, old13, old14, old17, noprobe, portsecure, portlate, nopromote,
rem   fixedtx0, altx0q, oldtxd, alltxs, notxs, allowdemote
setlocal
set K=HKLM\SYSTEM\CurrentControlSet\Services\KlimtWifiCx\Parameters
net session >nul 2>&1
if errorlevel 1 (echo Please run as administrator. & pause & exit /b 1)
set M=%~1
if "%M%"=="" set M=default
set D=3
set R=1
set HT_TR=0
set G=1
set C=0
set Q=1
set KD=1
set BF=2000
set PR=2
set CS=0
set TP=1
set TA=1
set TF=1
set AC=1
set TE=0
set TM=1000
set TD=0
set DIR=1
set FP=1
set FT=4
set HT=2
set BW=2
set NSS=2
set BA=3
set RO=1
set BTO=40
set PB5=2
set RET=30
set EDCA=1
set RXW=64
set BP=0
set MB=1
set T8023=1
set MIB=1
set AMSDU=1
set TXB=1
set RXB=1
set RXBT=4
set WAKE=1
set PUS=500
set SPC=3
set RTS=0
set TXAM=0
set PWR=0
set PDEF=1
set WPRIO=12
set PMCAM=1
set WTHR=16
if /i "%M%"=="nopmcam" set PMCAM=0
if /i "%M%"=="pmdisable" set PMCAM=2
if /i "%M%"=="txwake8" set WTHR=8
if /i "%M%"=="txwake64" set WTHR=64
if /i "%M%"=="v233" (set WPRIO=0 & set PMCAM=0 & set WTHR=64)
if /i "%M%"=="prio8" set WPRIO=0
if /i "%M%"=="prio10" set WPRIO=10
if /i "%M%"=="prio12" set WPRIO=12
if /i "%M%"=="prio15" set WPRIO=15
if /i "%M%"=="tail8" set FT=8
if /i "%M%"=="v232" (set WPRIO=15 & set FT=8 & set PMCAM=0 & set WTHR=64)
if /i "%M%"=="rxbatch8" set RXBT=8
if /i "%M%"=="probe1" set PR=1
if /i "%M%"=="v231" (set WPRIO=0 & set FT=8 & set RXBT=8 & set PR=1 & set PMCAM=0 & set WTHR=64)
if /i "%M%"=="nopubdefer" set PDEF=0
if /i "%M%"=="rtspolicy-3" set RTS=3
if /i "%M%"=="txamsdu-on" set TXAM=1
if /i "%M%"=="pwrdiag-on" set PWR=1
if /i "%M%"=="v230" (set PDEF=0 & set RTS=3 & set TXAM=1 & set PWR=1)
if /i "%M%"=="rxbatch4" set RXBT=4
if /i "%M%"=="rxbatch16" set RXBT=16
if /i "%M%"=="v229" (set PDEF=0 & set RTS=3 & set TXAM=1 & set PWR=1 & set FT=4 & set PUS=750 & set RXBT=16)
if /i "%M%"=="txamsdu-off" set TXAM=0
if /i "%M%"=="rtspolicy-0" set RTS=0
if /i "%M%"=="pwrdiag-off" set PWR=0
if /i "%M%"=="v228" (set PDEF=0 & set RTS=0 & set TXAM=0 & set PWR=0 & set FT=8 & set PUS=500 & set RXBT=16)
if /i "%M%"=="v0227-poll" (set WAKE=0 & set PUS=1000 & set FT=8)
if /i "%M%"=="noamsdu" set AMSDU=0
if /i "%M%"=="notxbatch" set TXB=0
if /i "%M%"=="norxbatch" set RXB=0
if /i "%M%"=="nowake" (set WAKE=0 & set PUS=1000)
if /i "%M%"=="poll1000" set PUS=1000
if /i "%M%"=="space8us" set SPC=6
if /i "%M%"=="v227" (set RTS=0 & set TXAM=0 & set PWR=0 & set AMSDU=0 & set TXB=0 & set RXB=0 & set WAKE=0 & set PUS=1000 & set SPC=6 & set FT=8)
if /i "%M%"=="tx8023off" set T8023=0
if /i "%M%"=="miboff" set MIB=0
if /i "%M%"=="tail0" set FT=0
if /i "%M%"=="tail64" set FT=64
if /i "%M%"=="prebss1" set PB5=1
if /i "%M%"=="no5gprebss" set PB5=0
if /i "%M%"=="prefer5g" set BP=1
if /i "%M%"=="mbmclazy" set MB=2
if /i "%M%"=="mbmcoff" set MB=0
if /i "%M%"=="v234" set MB=0
if /i "%M%"=="only5g" set BP=2
if /i "%M%"=="only24g" set G=0
if /i "%M%"=="ac0bk" set AC=0
if /i "%M%"=="retry7" set RET=0
if /i "%M%"=="noedca" set EDCA=0
if /i "%M%"=="rxba32" set RXW=32
if /i "%M%"=="v226" (set AMSDU=0 & set TXB=0 & set RXB=0 & set WAKE=0 & set PUS=1000 & set SPC=6 & set T8023=0 & set MIB=0 & set FT=64 & set PB5=1)
if /i "%M%"=="v225" (set AMSDU=0 & set TXB=0 & set RXB=0 & set WAKE=0 & set PUS=1000 & set SPC=6 & set AC=0 & set RET=0 & set EDCA=0 & set RXW=32 & set BP=0 & set T8023=0 & set MIB=0 & set FT=8 & set PB5=1)
if /i "%M%"=="noreorder" set RO=0
if /i "%M%"=="txs32" (set TE=32 & set TM=0)
if /i "%M%"=="v224" (set AMSDU=0 & set TXB=0 & set RXB=0 & set WAKE=0 & set PUS=1000 & set SPC=6 & set AC=0 & set RET=0 & set EDCA=0 & set RXW=32 & set TE=32 & set TM=0 & set RO=0 & set PB5=0 & set T8023=0 & set MIB=0)
if /i "%M%"=="ht20" set BW=0
if /i "%M%"=="ht1x1" set NSS=1
if /i "%M%"=="htonly" set HT=1
if /i "%M%"=="noht" (set HT=0 & set BA=0 & set RO=0)
if /i "%M%"=="batx" set BA=1
if /i "%M%"=="noba" (set BA=0 & set RO=0)
if /i "%M%"=="nodirect" set DIR=0
if /i "%M%"=="nofastpoll" set FP=0
if /i "%M%"=="v223" (set AMSDU=0 & set TXB=0 & set RXB=0 & set WAKE=0 & set PUS=1000 & set SPC=6 & set G=0 & set AC=0 & set RET=0 & set EDCA=0 & set RXW=32 & set DIR=0 & set FP=0 & set HT=0 & set BA=0 & set RO=0 & set PB5=0 & set TE=32 & set TM=0 & set T8023=0 & set MIB=0)
if /i "%M%"=="mcu" set D=1
if /i "%M%"=="altx" set D=2
if /i "%M%"=="tx0" set D=0
if /i "%M%"=="tx8023" (set D=0 & set HT_TR=1)
if /i "%M%"=="autorate" set R=0
if /i "%M%"=="allow5g" set G=1
if /i "%M%"=="scanconn" set C=1
if /i "%M%"=="old13" (set Q=0 & set KD=0 & set BF=0)
if /i "%M%"=="old14" set KD=0
if /i "%M%"=="old17" set BF=0
if /i "%M%"=="noprobe" set PR=0
if /i "%M%"=="portsecure" set CS=2
if /i "%M%"=="portlate" set CS=1
if /i "%M%"=="portold" set CS=0
if /i "%M%"=="nopromote" set TP=0
if /i "%M%"=="fixedtx0" set TA=0
if /i "%M%"=="altx0q" set AC=2
if /i "%M%"=="oldtxd" set TF=0
if /i "%M%"=="alltxs" (set TE=1 & set TM=0)
if /i "%M%"=="notxs" (set TE=0 & set TM=0)
if /i "%M%"=="allowdemote" set TD=1
reg add "%K%" /v SwDataTx /t REG_DWORD /d %D% /f >nul
reg add "%K%" /v SwDataFixRate /t REG_DWORD /d %R% /f >nul
reg add "%K%" /v SwHdrTrans /t REG_DWORD /d %HT_TR% /f >nul
reg add "%K%" /v SwTx0Dw6 /t REG_DWORD /d 0 /f >nul
reg add "%K%" /v Sw5G /t REG_DWORD /d %G% /f >nul
reg add "%K%" /v SwScanConnected /t REG_DWORD /d %C% /f >nul
reg add "%K%" /v SwLossQuiesce /t REG_DWORD /d %Q% /f >nul
reg add "%K%" /v SwEvtPump /t REG_DWORD /d %Q% /f >nul
reg add "%K%" /v SwKeyDrain /t REG_DWORD /d %KD% /f >nul
reg add "%K%" /v SwBcnFilterMs /t REG_DWORD /d %BF% /f >nul
reg add "%K%" /v SwAltProbe /t REG_DWORD /d %PR% /f >nul
reg add "%K%" /v SwConnState /t REG_DWORD /d %CS% /f >nul
reg add "%K%" /v SwTx0Promote /t REG_DWORD /d %TP% /f >nul
reg add "%K%" /v SwTx0AutoRate /t REG_DWORD /d %TA% /f >nul
reg add "%K%" /v SwTx0TxdFix /t REG_DWORD /d %TF% /f >nul
reg add "%K%" /v SwTx0Ac /t REG_DWORD /d %AC% /f >nul
reg add "%K%" /v SwTx0TxsEvery /t REG_DWORD /d %TE% /f >nul
reg add "%K%" /v SwTx0TxsMs /t REG_DWORD /d %TM% /f >nul
reg add "%K%" /v SwTx0Demote /t REG_DWORD /d %TD% /f >nul
reg add "%K%" /v SwTx0Direct /t REG_DWORD /d %DIR% /f >nul
reg add "%K%" /v SwFastPoll /t REG_DWORD /d %FP% /f >nul
reg add "%K%" /v SwFastTail /t REG_DWORD /d %FT% /f >nul
reg add "%K%" /v SwHt /t REG_DWORD /d %HT% /f >nul
reg add "%K%" /v SwMaxBw /t REG_DWORD /d %BW% /f >nul
reg add "%K%" /v SwMaxNss /t REG_DWORD /d %NSS% /f >nul
reg add "%K%" /v SwBaOffload /t REG_DWORD /d %BA% /f >nul
reg add "%K%" /v SwRxReorder /t REG_DWORD /d %RO% /f >nul
reg add "%K%" /v SwRxBaToMs /t REG_DWORD /d %BTO% /f >nul
reg add "%K%" /v Sw5gPreBss /t REG_DWORD /d %PB5% /f >nul
reg add "%K%" /v SwTx0Retry /t REG_DWORD /d %RET% /f >nul
reg add "%K%" /v SwEdca /t REG_DWORD /d %EDCA% /f >nul
reg add "%K%" /v SwRxBaWin /t REG_DWORD /d %RXW% /f >nul
reg add "%K%" /v SwBandPref /t REG_DWORD /d %BP% /f >nul
reg add "%K%" /v SwMbmc /t REG_DWORD /d %MB% /f >nul
reg add "%K%" /v SwTx8023 /t REG_DWORD /d %T8023% /f >nul
reg add "%K%" /v SwMibDiag /t REG_DWORD /d %MIB% /f >nul
reg add "%K%" /v SwRxBaAmsdu /t REG_DWORD /d %AMSDU% /f >nul
reg add "%K%" /v SwTxBatch /t REG_DWORD /d %TXB% /f >nul
reg add "%K%" /v SwRxBatch /t REG_DWORD /d %RXB% /f >nul
reg add "%K%" /v SwRxBatchThr /t REG_DWORD /d %RXBT% /f >nul
reg add "%K%" /v SwTxWake /t REG_DWORD /d %WAKE% /f >nul
reg add "%K%" /v SwPollUs /t REG_DWORD /d %PUS% /f >nul
reg add "%K%" /v SwAmpduSpace /t REG_DWORD /d %SPC% /f >nul
reg add "%K%" /v SwRtsPolicy /t REG_DWORD /d %RTS% /f >nul
reg add "%K%" /v SwTxAmsdu /t REG_DWORD /d %TXAM% /f >nul
reg add "%K%" /v SwPwrDiag /t REG_DWORD /d %PWR% /f >nul
reg add "%K%" /v SwPubDefer /t REG_DWORD /d %PDEF% /f >nul
reg add "%K%" /v SwWorkerPrio /t REG_DWORD /d %WPRIO% /f >nul
reg add "%K%" /v SwPmCam /t REG_DWORD /d %PMCAM% /f >nul
reg add "%K%" /v SwTxWakeThr /t REG_DWORD /d %WTHR% /f >nul
for %%v in (Tx0CtParse Tx0Dw6 StaHdrTrans SwTx0Q) do reg delete "%K%" /v %%v /f >nul 2>&1
echo preset %M%: SwMbmc=%MB% SwWorkerPrio=%WPRIO% SwPmCam=%PMCAM% SwTxWakeThr=%WTHR% SwRxBatchThr=%RXBT% SwAltProbe=%PR% SwPubDefer=%PDEF% SwRtsPolicy=%RTS% SwTxAmsdu=%TXAM% SwPwrDiag=%PWR% SwFastTail=%FT% SwPollUs=%PUS% SwTxWake=%WAKE% SwRxBaAmsdu=%AMSDU% SwTxBatch=%TXB% SwRxBatch=%RXB% SwAmpduSpace=%SPC% SwTx0Ac=%AC% SwTx8023=%T8023% SwMibDiag=%MIB% SwTx0Retry=%RET% SwEdca=%EDCA% SwRxBaWin=%RXW% SwBandPref=%BP% Sw5G=%G% Sw5gPreBss=%PB5%
echo Now restart the phone.
pause
