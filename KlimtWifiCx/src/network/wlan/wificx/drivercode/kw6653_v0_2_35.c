/* SPDX-License-Identifier: MS-PL
 * Copyright (c) 2026 Ko_KO_CHICKEN */
/*
 * kw6653_v0_2.c - MT6653 core for KlimtWifiCx v0.2 (WiFiCx driver, stage W-2b: connect + data path + keys).
 * v0.2 adds (see the "station" section at the end):
 *   - KWH1 version 2 (UEFI KlimtWifiProbeDxe v0.21): TX0 data ring (128 slots, 2 KB buffers) and RX4 (48 x 4 KB);
 *   - RXD v3 parsing (groups / header offset / HDR_TRANS), TX free-done reports (packet type 6);
 *   - legacy (a/b/g) association: CH_PRIVILEGE -> STAREC (state 1) -> open auth -> assoc request (SSID, rates,
 *     RSN CCMP/PSK) -> STAREC (state 3) + BSSINFO (connected) -> abort channel privilege;
 *   - pairwise / group CCMP key install (UNI STAREC tag 0x27), RX header translation (UNI 0x12);
 *   - 802.3 data TX on TX0 (TXD + append, cut-through) and RX to a software queue read by the NetAdapter queues.
 * v0.1:
 * Derived from KlimtWifi_v0_1.c (stage W-1, verified on the phone 2026-11-17): same safety gate, KWH1 handoff,
 * UNI command / event channel, NIC capability and passive scan. Differences:
 *   - no DriverEntry: Kw6653Start()/Kw6653Stop() are called by the WiFiCx HAL (wifihal.cpp);
 *   - one worker thread owns the hardware: drains events, scans every ScanPeriodSec or when Kw6653RequestScan()
 *     is called, and keeps an AP table (BSSID, channel, RSSI guess, beacon / probe-response body);
 *   - Kw6653SnapshotAps() copies the table for the HAL, Kw6653BuildBssTlv() turns one entry into a
 *     WDI_TLV_BSS_ENTRY (layout taken from the Microsoft WiFiCx sample test data).
 * Diagnostics: HKLM\SYSTEM\CurrentControlSet\Services\KlimtWifiCx\Parameters (same names as KlimtWifi v0.1).
 * Pure ASCII, C (not C++), only <ntddk.h>.
 */

#ifdef KW_HOST_SIM
#include "kw_host_shim.h"
#else
#include <ntddk.h>
#include <ntstrsafe.h>
#endif
#include "kw6653.h"

#define KW_VERSION          0x00010223u          /* KlimtWifiCx core 0.2.35 (MBMC/DBDC enable like vendor DbdcMode 1 so 5 GHz runs on HW band 1, 5 GHz connect beacon + FW log capture); 0.2.34 (Dynamic SwWorkerPrio=12 above foreground browser + MT6653 CAM PS mode CID 0x02 Tag 0x15 + SwTxWakeThr=16 & 250us TX-inflight poll + 300s KwPublish burst defer + AP HE/ERP/HT-Prot & UpdateLp telemetry) */
#define KW_STA_IDLE         0u                     /* v0.2.18: moved up (used by KwRxFrame) */
#define KW_STA_CONNECTING   1u
#define KW_STA_CONNECTED    2u
#define KW_TAG              'iWlK'

/* ---- physical addresses (MT6991 / klimt) ---- */
#define KW_SPM_PAGE         0x1C004000ull
#define KW_SPM_MAC0         0xE34u
#define KW_SPM_PHY0         0xE40u
#define KW_PEXT_PAGE        0x169B0000ull
#define KW_PEXT_CG_STA      0x14u
#define KW_PCIE_MAC_PAGE    0x16910000ull
#define KW_MAC_RST_CTRL     0x148u
#define KW_MAC_LTSSM        0x150u
#define KW_MAC_LINK         0x154u
#define KW_BAR0_PHYS        0x50000000ull
#define KW_BAR0_SIZE        0x200000u

#define KW_PWR_MASK         0xC000001Fu          /* ACK2 ACK CLK_DIS PWR_ON_2ND PWR_ON ISO RST_B */
#define KW_PWR_ON_VAL       0xC000000Du
#define KW_CG_NEEDED        ((1u << 0) | (1u << 1) | (1u << 6) | (1u << 7) | (1u << 12) | (1u << 13) | (1u << 14) | (1u << 19))

/* ---- MT6653 BAR0 offsets (from the vendor bus2chip table) ---- */
#define KW_LPCTL            0xE0010u
#define KW_LP_IRQ           0xE0014u
#define KW_CONN_MISC        0xE00F0u
#define KW_TOP_HCR          0x1C0200u
#define KW_WD_INT_STA       0xD4200u
#define KW_WD_GLO           0xD4208u
#define KW_TXR(r)           (0xD4300u + (r) * 0x10u)
#define KW_RXR(r)           (0xD4500u + (r) * 0x10u)

/* ---- KWH1 handoff (must match KlimtWifiProbeDxe v0.20 WfHandoffWrite) ---- */
#define KWH_MAGIC           0x3148574Bu
#define KWH_VERSION         1u                   /* UEFI <= v0.20: scan only */
#define KWH_VERSION2        2u                   /* UEFI v0.21: + TX0 / RX4 data rings */
#define KWH_SIZE            0x100u
#define KWH_OFF             0x1000u
#define KWH_F_PATCH         0x01u
#define KWH_F_READY         0x02u
#define KWH_F_NICCAP        0x04u
#define KWH_F_DOMAIN        0x08u
#define KWH_F_NVRAM         0x10u
#define KWH_F_SCAN          0x20u
#define KWH_F_NVMAC         0x40u

/* expected layout (v0.20); the driver refuses to run if KWH1 says otherwise */
#define L_PAGES             36u
#define L_PAGES2            152u
#define L_OFF_TXCMD         0x0000u
#define L_NCMD              8u
#define L_OFF_TXBUF         0x9000u
#define L_TXBUF_STRIDE      0x900u
#define L_OFF_RXD           0x0100u
#define L_NRX               4u
#define L_RX_FIRST          4u
#define L_RX_N              4u
#define L_OFF_RXBUF         0x14000u
#define L_RXBUF             4096u
#define L_DMA_SIZE          (L_PAGES * 0x1000u)

#define RING_CMD            15u
#define RING_EVT            7u
#define DESC_DONE           0x80000000u
#define DESC_LS0            0x40000000u

#define KW_MAX_AP           KW6653_MAX_AP
#define KW_EV_RING          32u
#define KW_TLOG_N           32u                  /* v0.2.32: active-traffic 1 s trace ring (preserved across idle time) */

typedef struct _KW_TLOG_ENTRY {
    ULONG Sec;
    ULONG Tx;
    ULONG Rx;
    ULONG Rfull;
    ULONG Slide;
    ULONG Dup;
    ULONG Oor;
    ULONG RxqMax;
    ULONG Rate;
    ULONG Ext;
} KW_TLOG_ENTRY;

/* ---- state codes (Parameters\State) ---- */
#define ST_IDLE             0u
#define ST_WAIT             1u
#define ST_RUNNING          2u
#define ST_READONLY         3u
#define ST_MODE0            4u
#define ST_GATE_FAIL        8u
#define ST_ERROR            9u

typedef KW6653_AP KW_AP;

#define KW_PROBE_N          6u                     /* v0.2.21: TX0 probe kinds (v0.2.20: 4) */

typedef struct _KW_DEV {
    /* mappings */
    volatile UCHAR *Bar;                          /* BAR0, 2 MB, device memory */
    volatile UCHAR *Dma;                          /* DMA area, Normal non-cacheable */
    ULONGLONG       DmaPhys;
    /* handoff copy */
    ULONG           Kwh[64];
    ULONG           KwhCrcCalc;
    /* software ring state */
    ULONG           CmdIdx;
    ULONG           EvtIdx;
    ULONG           RxIdx[3];
    UCHAR           Seq;
    UCHAR           ScanSeq;
    /* last event */
    UCHAR           Evt[L_RXBUF];
    ULONG           EvtLen;
    /* results */
    ULONG           Mode;
    ULONG           State;
    ULONG           Step;
    ULONG           Err;
    ULONG           GateMac0;
    ULONG           GatePhy0;
    ULONG           GateCg;
    ULONG           GateRst;
    ULONG           GateLink;
    ULONG           GateLtssm;
    ULONG           Hcr;
    ULONG           Lpctl;
    ULONG           DrvOwnMs;
    ULONG           GloCfg;
    ULONG           T15[4];
    ULONG           R7[4];
    ULONG           Events;
    ULONG           Sleep0B;
    ULONG           Frames;
    ULONG           DataPkts;
    ULONG           OtherEvents;
    ULONG           CmdSent;
    ULONG           CmdStuck;
    ULONG           CmdNoResult;
    ULONG           NicCapTlvs;
    ULONG           AdieHw;
    UCHAR           FwMac[6];
    UCHAR           FwMacValid;
    UCHAR           Pad0;
    ULONG           Scans;
    ULONG           ScanDone;
    ULONG           ScanMs;
    ULONG           ScanChans;
    ULONG           ScanBcnCnt;
    ULONG           ScanStatus;
    ULONG           Ticks;
    ULONG           EvRing[KW_EV_RING];
    ULONG           EvCount;
    KW_AP           Ap[KW_MAX_AP];
    ULONG           ApCount;
    ULONG           Ap5g;
    ULONG           ScanNew;
    ULONG           RescanSec;
    ULONG           Snapshots;
    ULONG           ScanRequests;
    /* v0.2: data rings (KWH1 v2) */
    ULONG           KwhVer;
    ULONG           DmaSize;
    ULONG           Tx0Off;
    ULONG           Tx0N;
    ULONG           Tx0Buf;
    ULONG           Tx0Stride;
    ULONG           Rx4Off;
    ULONG           Rx4N;
    ULONG           Rx4Buf;
    ULONG           Rx4Size;
    ULONG           Tx0Idx;                       /* next slot to fill */
    ULONG           Tx0Busy[128];                 /* 0 free, else KwNowMs() when queued (|1) */
    ULONG           Tx0Free[128];                 /* 1 = free-done report seen since queued */
    /* v0.2: station */
    UCHAR           OwnMac[6];
    UCHAR           Bssid[6];
    UCHAR           StaState;                     /* 0 idle, 1 connecting, 2 connected */
    UCHAR           ApCh;
    UCHAR           ApBand;
    UCHAR           Psk;
    UCHAR           PtkSet;
    UCHAR           GtkSet;
    UCHAR           ChToken;
    UCHAR           HdrTrans;
    USHORT          Aid;
    USHORT          BasicRates;
    USHORT          OpRates;
    USHORT          BcnInt;
    UCHAR           Dtim;
    UCHAR           ShortSlot;
    UCHAR           GroupCipher;
    UCHAR           Pad1;
    UCHAR           Mgmt[1600];                   /* last management frame for us from the AP (802.11 header + body) */
    ULONG           MgmtLen;
    ULONG           MgmtNew;
    ULONG           Grant;                        /* CH_PRIVILEGE grant: 0x100 | status */
    ULONG           ConnTries;
    ULONG           ConnOk;
    ULONG           ConnFail;                     /* last failure code (KW6653_E_*) */
    ULONG           AuthStatus;
    ULONG           AssocStatus;
    ULONG           Deauths;
    ULONG           TxData;
    ULONG           TxDrop;
    ULONG           TxFreeRpt;
    ULONG           TxFreeIds;
    ULONG           RxData;
    ULONG           RxTrans;
    ULONG           Rx80211;
    ULONG           RxDrop;
    ULONG           RxMgmt;
    ULONG           RxOther;
    ULONG           KeySets;
    ULONG           KeyStatus;
    ULONG           StaCmd[16];                   /* cid<<16 | tag<<8 | status, last 16 station commands */
    ULONG           StaCmdN;
    ULONG           LastRxd[4];
    ULONG           ParseOff;                     /* header offset from the last RXD v3 parse */
    ULONG           BcnOff;                       /* last beacon: heuristic offset | ParseOff << 16 */
    ULONG           LinkLoss;                     /* last link loss: 0x10C deauth, 0x10A disassoc, 0x200 beacon lost */
    ULONG           TkipMicSwap;                  /* v0.2.2: Parameters\TkipMicSwap (default 1) */
    ULONG           TxBmc;                        /* v0.2.2: broadcast / multicast frames sent (through the AP entry) */
    ULONG           ConnHistN;                    /* v0.2.2: connection history */
    UCHAR           ConnHistBssid[8][6];
    ULONG           ConnHistRes[8];
    UCHAR           ConnHistGroup[8];
    /* v0.2.3: management TX path experiments + TX status */
    ULONG           MgmtTxMode;                   /* Parameters\MgmtTxMode: first path tried (0 gen4m TX15 Q0+fixed rate, 1 v0.2.2 TX15 Q1, 2 TX0 ALTX) */
    ULONG           MgmtModeCur;                  /* path used for assoc / deauth (the one that got an answer) */
    ULONG           MgmtModeOk;                   /* 0 = never answered, else path + 1 of the last auth answer */
    ULONG           MgmtTxCnt[3];                 /* frames sent per path */
    ULONG           MgmtTxFail[3];                /* path refused the frame (ring full / DMA stuck) */
    ULONG           MgmtLastPid;
    ULONG           TxsN;                         /* TX done reports (legacy EID 0x0F / UNI 0x2D / RX pkt type 0) */
    ULONG           Txs[16][3];                    /* [0] = src<<28 | pid<<16 | status<<8 | count, [1] = widx<<24 | sn<<12 | rate, [2] = bit31 valid | dly<<16 | flg<<12 | bw<<8 | pwr */
    ULONG           RxMgmtAny;                    /* non-beacon management frames seen while connecting (any address) */
    ULONG           RxMgmtSub;                    /* bitmap of their subtypes */
    UCHAR           MgmtLastHdr[24];              /* header of the last one */
    ULONG           RxTxsPt0;                     /* RX packets of type 0 (TX status to host) */
    /* v0.2.4: 4-way handshake diagnostics */
    ULONG           ConnT0;                       /* KwNowMs () when the last connect started */
    ULONG           AssocMs;                      /* ms after ConnT0 when the assoc response arrived */
    ULONG           RxEapol;                      /* EAPOL frames handed to Windows */
    ULONG           TxEapol;                      /* EAPOL frames Windows sent */
    ULONG           RxDropWhy[8];                 /* 802.11 data drops: 0 not connected, 1 addr/type, 2 short, 3 no LLC, 4 rxq full */
    ULONG           RxqPops;                      /* frames Windows took from the RX queue */
    /* v0.2.5: native 802.11 data frames for the OS (nwifi.sys sits on NdisMediumNative802_11) */
    ULONG           RxFmt;                        /* Parameters\RxFormat: 1 = 802.11 (FromDS + LLC/SNAP, default), 0 = 802.3 */
    ULONG           TxFrom80211;                  /* OS frames that came as 802.11 (converted to 802.3) */
    ULONG           TxFrom8023;                   /* OS frames that came as 802.3 */
    ULONG           TxBadFmt;                     /* 802.11 frames we could not convert */
    /* v0.2.6: EAPOL over the air - lowest fixed rate + TX status per frame */
    ULONG           EapolRate;                    /* Parameters\EapolFixedRate: 1 = fixed lowest rate (default), 0 = auto */
    ULONG           EapolSeq;                     /* PID 0x60..0x7F rotates */
    ULONG           EapolTxs[8];                  /* TX status of EAPOL frames by status 0..6, [7] = other */
    ULONG           EapolLastSt;                  /* status<<8 | tx count of the newest EAPOL TX status */
    /* v0.2.7: v0.2.6 showed NO TX status at all for EAPOL on TX0 802.3 -> try the paths that work for auth/assoc */
    ULONG           EapolTxMode;                  /* Parameters\EapolTxMode: 0 TX0 802.3, 1 TX15 802.11 (mgmt path 0),
                                                     2 TX0 ALTX0 802.11 (mgmt path 2), 3 = rotate 1,2,0 until one is acked (default) */
    ULONG           EapolModeOk;                  /* 0 = none acked yet, else mode + 1 */
    ULONG           EapolSent[3];                 /* EAPOL frames sent per mode */
    ULONG           EapolAck[3];                  /* TX status 0 per mode */
    ULONG           EapolNak[3];                  /* TX status != 0 per mode */
    ULONG           EapolPendDrop;                /* an EAPOL frame overwritten before the worker sent it */
    UCHAR           Tx0IsEapol[128];              /* TX0 slot carries an EAPOL frame */
    ULONG           FreeStat[4];                  /* TX0 free-report header STAT 0..3 (all frames) */
    ULONG           FreeEapol[4];                 /* same, EAPOL slots only */
    ULONG           FreeHdrLast;                  /* last free-report header word */
    ULONG           FreeCntMax;                   /* highest TX count seen in a header */
    /* v0.2.10: rebuilt from v0.2.7 (v0.2.8 / v0.2.9 hung the chip). Everything new is OFF by default */
    ULONG           Dw6Extra;                     /* Parameters\SwTx0Dw6: extra TXD DW6 bits for 802.3 data, default 0 (v0.2.9 used 0xC) */
    ULONG           StaHdrTrans;                  /* Parameters\SwHdrTrans: 1 = STAREC HDR_TRANS {to_ds 1}, default 0;
                                                     0x1ss = firmware refused it with status ss */
    ULONG           RxIvFix;                      /* 802.11 RX frames whose LLC sat 8 B earlier (software only, always on) */
    ULONG           StuckFirstMs;                 /* ms after the last connect start of the first stuck command (0 = none) */
    ULONG           StuckSta;                     /* StaState << 16 | TxData low 16 at that moment */
    /* v0.2.11: after both keys, data goes as 802.11 frames (FC protected, TXD PROTECT -> MAC encrypts with the
       pairwise key, as gen4m sends protected action frames) on the paths auth/assoc/EAPOL already proved.
       TX0 802.3 (v0.2.7) freed every data frame with STAT 1, TX count 0. */
    ULONG           DataTxMode;                   /* Parameters\SwDataTx: 0 TX0 802.3, 1 TX15 MCU 802.11, 2 TX0 ALTX0 802.11,
                                                     3 = auto 1 -> 2 -> 0 until one gets TX status 0 (default) */
    ULONG           DataFixRate;                  /* Parameters\SwDataFixRate: 1 = fixed rate index 0 on modes 1/2 (default) */
    ULONG           DataCur;                      /* auto: index into 1, 2, 0 */
    ULONG           DataModeOk;                   /* 0 = none acked yet, else mode + 1 */
    ULONG           DataSent[3];
    ULONG           DataAck[3];
    ULONG           DataNak[3];
    ULONG           DataQDrop;                    /* queue to the worker full */
    ULONG           DataSendFail;                 /* KwTx15 / KwTx0Mgmt refused */
    ULONG           DataLastSt;                   /* status << 8 | count of the newest data TX status */
    ULONG           DataModeT0;                   /* KwNowMs () of the first frame sent in the current auto mode */
    /* v0.2.12: v0.2.11 ran data on the MCU path (1587 frames acked, DHCP + browsing worked ~40 s) and then the command
       ring stopped: gen4m gives the MCU/command queue (TC4) only HIF_TX_BUFF_COUNT_TC4 = 2 buffers. So: ALTX0 first,
       never more than a few frames in flight per path, and a path whose send fails is dropped for good */
    ULONG           DataInFlight[3];              /* sent, TX status not back yet */
    ULONG           DataLastTxsMs[3];             /* KwNowMs () of the last TX status (or first send) per mode */
    ULONG           DataTxsLost;                  /* in-flight counts reset after 500 ms without any status */
    ULONG           DataBad;                      /* bit per mode: send failed -> never used again by auto */
    ULONG           McuInflightMax;               /* Parameters\SwMcuInflight: default 1 */
    /* v0.2.13: v0.2.12 stalled the command ring 23.6 s after connecting - the "security stopped/started" events came every
       ~30 s = Parameters\ScanPeriodSec 30: the driver kept doing full off-channel scans WHILE CONNECTED, with data frames
       sitting in the MCU queue. Windows also kept trying to roam to the 5 GHz BSS of the same network, whose authentication never
       succeeds yet (result 6 each time) */
    ULONG           ScanWhileConn;                /* Parameters\SwScanConnected: 1 = old behaviour; default 0 = no scan while connected */
    ULONG           ScanSkipConn;                 /* scans not done because connected (served from the table) */
    ULONG           Allow5G;                      /* Parameters\Sw5G: 1 = report 5 GHz BSSs to Windows; default 0 */
    ULONG           Hidden5G;                     /* 5 GHz entries left out of snapshots */
    ULONG           QuiesceMs;                    /* last data-quiesce wait */
    ULONG           QuiesceLeft;                  /* frames still in flight when the wait gave up */
    /* v0.2.14: v0.2.13 stayed connected 54 s / 95 s / 223 s / 764 s (wlan report) with AP deauths (0x10C) in between,
       then the command ring stopped for good right at a link-loss teardown (StuckSta state 2). Two holes: (1) the
       link-loss path called KwStaDrop (STAREC remove + BSSINFO) with a data frame still in the MCU queue - the same
       pattern as the v0.2.12 scan stall; (2) while the worker waited for TX15 to take a descriptor it never read RX7,
       and RX7 has only 4 slots (beacons, TX statuses, sleep notifies all arrive there) - an MCU that cannot post its
       event cannot go on with the command ring */
    ULONG           LossQuiesce;                  /* Parameters\SwLossQuiesce: default 1 (0 = v0.2.13 behaviour) */
    ULONG           EvtPumpOn;                    /* Parameters\SwEvtPump: default 1 (0 = v0.2.13 behaviour) */
    ULONG           PumpDepth;
    ULONG           PumpRuns;                     /* DMA-wait loops that found events */
    ULONG           PumpEvts;                     /* events handled inside DMA waits */
    ULONG           PumpStashed;                  /* events kept for the code that waits for them */
    ULONG           PumpFull;                     /* pump stopped: stash already in use */
    ULONG           StashLen;                     /* v0.2.16: number of stashed events (FIFO of KW_STASH_N) */
    ULONG           StashHead;
    ULONG           StashSz[4];
    UCHAR           Stash[4][L_RXBUF];
    ULONG           WaitCid;                      /* v0.2.16: command whose result KwUniSet waits for (0 = none) */
    ULONG           PumpLateRes;                  /* command results nobody waits for any more, dropped in the pump */
    UCHAR           EvtSave[L_RXBUF];
    ULONG           DropQuiesce;                  /* teardowns that waited for data first */
    ULONG           DeauthReason;                 /* last deauth / disassoc from the AP: sub << 16 | reason code */
    ULONG           DeauthMs;                     /* ... ms after ConnT0 */
    ULONG           DeauthLog[4];                 /* last 4: sub << 16 | reason */
    ULONG           DeauthLogN;
    ULONG           GrantInfo;                    /* CH grant: status << 24 | dbdc << 16 | band << 8 | primary ch */
    ULONG           GrantMs;                      /* granted interval ms */
    /* v0.2.15: v0.2.14 on the phone: Windows "security stopped/started/succeeded" every ~30 s WITHOUT a new association =
       the AP re-keys (4-way handshake on the running link). M2/M4 of a re-key go through the data queue (protected),
       and Windows installs the new key as soon as M4 is handed to us - while M4 can still wait in the queue behind
       data. Then M4 leaves encrypted with the NEW key (AP cannot read it) and the STAREC key command reaches the MCU
       with data in its queue. After a few good re-keys one failed: "PSK mismatch", AP deauth reason 15 (4-way
       handshake timeout), command ring stuck */
    ULONG           KeyDrainOn;                   /* Parameters\SwKeyDrain: default 1 (0 = v0.2.14 behaviour) */
    ULONG           KeyDrains;                    /* key installs that first sent the queued frames */
    ULONG           KeyDrainMs;                   /* last drain time */
    ULONG           KeyDrainLeft;                 /* frames still queued / in flight when the drain gave up */
    ULONG           KeyDrainSent;                 /* frames sent by the last drain */
    ULONG           Rekeys;                       /* pairwise key installs while a PTK was already set */
    /* v0.2.18: the v0.2.17 timeline showed the 30 s cycle: the firmware sends UNI_EVENT_BEACON_TIMEOUT (0x0C) every
       ~30 s while traffic flows, we tore the link down (k 24 a 200), Windows reconnected (new 4-way). One of these
       reconnects eventually failed and the firmware stopped answering. gen4m never acts on such an event while the
       AP is being heard: nicBeaconTimeoutFilterPolicy "Policy 1" ignores it if anything was received from the AP in
       the last 2 s (CFG_BEACON_TIMEOUT_FILTER_DURATION_DEFAULT_VALUE 2000) */
    ULONGLONG       LastBssRxMs;                  /* last frame received from our AP (data or beacon) */
    ULONG           BcnFilterMs;                  /* Parameters\SwBcnFilterMs: default 2000, 0 = v0.2.17 behaviour */
    ULONG           BcnTo;                        /* beacon-timeout events while connected */
    ULONG           BcnToIgnored;                 /* ... ignored because the AP was heard */
    ULONG           BcnToReason;                  /* last reason code (ENUM_BEACON_TIMEOUT_REASON), 0xFF = none */
    ULONG           BcnToReasons;                 /* bitmap of reasons seen */
    ULONG           BcnToAge;                     /* ms since the last AP frame when the last event came */
    ULONGLONG       TrafMs;                       /* v0.2.19: last 1 s traffic entry (Klog k 40) */
    ULONG           TrafTx, TrafAck, TrafDrop, TrafFail, TrafLost, TrafRx;
    /* v0.2.20: the v0.2.19 snapshot showed the MCU path running ~120 frames/s with no warning sign, then TX15 stopped
       for good (k 2a) - the MCU path cannot carry data. Before moving data to the TX0 ring we must learn why every
       TX0 data frame so far came back in the free report as 0x50000000 = (mt7925 layout: STAT 29:28 = 1, COUNT 27:24
       = 0) dropped without being transmitted, while ALTX0 MANAGEMENT frames go out (0x41000000 = ok, 1 try).
       Every 5 s while connected one probe goes out on TX0/ALTX0, alternating:
         null  = QoS-less Null data (FC 48 01), unprotected  -> is a DATA frame type accepted on TX0 at all?
         prot  = protected data, LLC + EtherType 88B5 (IEEE local experimental, dropped by any receiver)
                 -> does hardware encryption work on TX0?
       each on two TX0 queues: ALTX0 (Q_IDX 0x10, where management works) and AC0 (Q_IDX 0, the normal data queue),
       with PID 0xA0|n null-ALTX0, 0xA8|n null-AC0, 0xB0|n prot-ALTX0, 0xB8|n prot-AC0 (TXS) and the free-report
       header of its slot. Kind k = 0 null-ALTX0, 1 null-AC0, 2 prot-ALTX0, 3 prot-AC0 */
    ULONG           ProbeOn;                      /* Parameters\SwAltProbe: default 1 */
    ULONGLONG       ProbeMs;
    ULONG           ProbeSeq;
    ULONG           ProbeTx[KW_PROBE_N], ProbeSendFail[KW_PROBE_N], ProbeTxs[KW_PROBE_N][8], ProbeTxsLast[KW_PROBE_N];
    ULONG           ProbeFreeLast[KW_PROBE_N], ProbeFree[KW_PROBE_N][4];
    UCHAR           Tx0Probe[128];                /* slot carries probe kind + 1 */
    ULONG           Tx0NextProbe;                 /* set by the worker right before KwTx0Mgmt */
    /* v0.2.21: v0.2.20 on the phone - all four probe kinds (null / protected, ALTX0 / AC0) came back as free-done
       0x50000000 (stat 1, 0 tries) and never got a TX status, while auth / assoc on the very same TX0 ALTX0 TXD go out
       before association. So after association the hardware refuses our DATA frames. Candidates:
         a) STA_REC BASIC conn_state: we always sent 1 (CONNECT); mt76 mt7925 / mt7996 send 2 (PORT_SECURE) for every
            enabled peer - the firmware may block host data to a peer that is not port-secure (MCU-path frames are
            built by the firmware itself and are not blocked) -> Parameters\SwConnState
         b) TX blocking - TXD DW5 bit 13 / 14 BYPASS_RX/TX_BASED_TX_BLOCKING -> probe kind 5
         c) only management frames are accepted -> probe kind 4 (vendor action frame)
       Kinds 4 = mgmt action on ALTX0 (PID 0xC0|n), 5 = null on ALTX0 with the bypass bits (PID 0xC8|n). */
    ULONG           ConnStateMode;                /* Parameters\SwConnState: 0 always 1 (= v0.2.20), 1 PORT_SECURE after the
                                                     pairwise key, 2 (default) PORT_SECURE at association like mt76 */
    ULONG           ConnStateSent;                /* last BASIC conn_state sent */
    ULONG           ConnSecureN, ConnSecureSt;    /* mode 1: updates sent / last status */
    LONG            ConnRssi;
    ULONG           NoPtkDrops;                   /* mode 2: PSK connections that ended without a pairwise key */                     /* RSSI used for the STA_REC at association (mode 1 update re-uses it) */
    /* v0.2.21: TX0 data promotion. When a TX0 probe of a data kind gets 2 TX statuses "ok", data moves from TX15 (MCU)
       to TX0 (DataModeOk 3 = mode 2) with that probe's queue / flags. A health window watches it: no ack and 8 naks,
       or 24 sent and 1.5 s, or 16 lost statuses, or 32 naks in a row -> stage 1 (auto rate) falls to stage 2 (fixed
       lowest rate), stage 2 falls back to the MCU path for the rest of the driver's life (Tx0Blocked). */
    ULONG           PromoteOn;                    /* Parameters\SwTx0Promote: default 1 */
    ULONG           Tx0AutoRate;                  /* Parameters\SwTx0AutoRate: default 1 = promoted data starts with auto rate */
    ULONG           Tx0Q;                         /* KwTx80211PidF mode for data mode 2: 2 ALTX0, 3 AC_BK(Q0), 4 AC_BE(Q1) */
    ULONG           Tx0Flags;                     /* KW_TXF_BYPASS or 0 */
    ULONG           Tx0Stage;                     /* 1 auto rate, 2 fixed rate */
    ULONG           Tx0Blocked;
    ULONG           Tx0Promotes, Tx0PromKind, Tx0Demotes, Tx0StageDowns, Tx0LastWhy;
    ULONG           WinT0, WinSent, WinAck, WinNak, WinLost0, NakRun;
    /* v0.2.22: CONNAC3 (MT6653 gen4m nic_txd_v3_compose / connac3x_dump_tmac_info) TXD fix:
       DW6[15:10] = MSDU_count (1<<10 for data, 0 for mgmt Timestamp_offset), DW6[2] = DAS, no DW6[4] (unassoc only),
       DW6[25] = BW 20MHz when FixedRate else DW6[28] = VTA, and DW0[22:16] = EtherTypeOffset (14/20/23 words).
       Also move data/probe TXS PIDs into MT6653's valid host range 0x01..0x7F (data 0x08..0x1F, probes 0x20..0x37). */
    ULONG           TxdFix;                       /* Parameters\SwTx0TxdFix: default 1, 0 = legacy v0.2.21 TXD */
    /* v0.2.23: v0.2.22 proved TX0 AC0 AutoRate on the phone (37,707 TX / 83,201 RX, ~1,000 pkt/s, 0 0x50000000 drops,
       all 6 probes 100% txs ok), then disconnected at 3.5 min because (1) KwEvtPollRaw ignored D1[29:16] DmaLen and
       Pt so short packets / Pt==6 Free-Done on RX7 replayed stale Eid 0x2D TXS; (2) per-packet TXS_TO_MCU flooded the
       MCU and 4-slot RX7 ring at 1,000-2,000 events/s; (3) KwTx0Health demoted Stage 1 -> Stage 2 -> TX15 MCU in 32 ms. */
    ULONG           Tx0TxsEvery;                  /* Parameters\SwTx0TxsEvery: default 32 (1 = every frame, 0 = none after proven) */
    ULONG           Tx0DemoteOn;                  /* Parameters\SwTx0Demote: default 0 = never demote proven TX0 to TX15 MCU */
    ULONG           DataTxsReq;                   /* TX0 mode-2 data frames that requested TXS_TO_MCU */
    ULONG           NakRunT0;                     /* KwNowMs() when the current TX0 NakRun started */
    ULONG           Tx0Stage1Ack;                 /* TX0 ACKs received in Stage 1 (auto rate) */
    ULONG           Tx0StageUps;                  /* Stage 2 -> Stage 1 auto-recoveries */
    ULONG           EvtDmaLen;                    /* D1[29:16] DMA byte length of the current d->Evt */
    ULONG           Rx7Pt[8];                     /* RX7 packet count by RXD Dw0[31:27] packet type */
    ULONG           Rx7FreeRpt;                   /* Pt == 6 TX free-done reports caught on RX7 */
    ULONG           Rx7Short;                     /* RX7 packets with 0 < DmaLen < 44 */
    ULONG           Rx7Multi2d;                   /* Eid == 0x2D events with > 1 TX_DONE TLV */
    /* v0.2.24: throughput & latency speedup (Direct TX0, Adaptive FastPoll, 64-bit DMA, 512-slot RXQ,
       802.11n HT + 802.11ac VHT + WMM QoS + 2x2 MIMO + STA_REC_BA_OFFLOAD + 5 GHz FixRate/TGID) */
    ULONG           Tx0Direct;                    /* Parameters\SwTx0Direct: default 1 (direct TX0 from Kw6653DataTx under gTxLock) */
    ULONG           FastPoll;                     /* Parameters\SwFastPoll: default 1 (adaptive yield during active traffic) */
    ULONG           HtEnable;                     /* Parameters\SwHt: default 2 (0 legacy a/b/g, 1 HT 11n+WMM, 2 HT+VHT 11ac+WMM) */
    ULONG           MaxBw;                        /* Parameters\SwMaxBw: default 2 (0 20M, 1 40M, 2 80M on 5G VHT) */
    ULONG           MaxNss;                       /* Parameters\SwMaxNss: default 2 (1 = 1x1, 2 = 2x2 MIMO) */
    ULONG           BaOffload;                    /* Parameters\SwBaOffload: default 3 (bit 0 TX AMPDU 64, bit 1 RX AMPDU 32) */
    UCHAR           HwBandIdx;                    /* DBDC hardware band index from CNM GRANT (0 = 2.4G, 1 = 5G -> TXD DW1[13:12] TGID) */
    UCHAR           HwBandValid;                  /* 1 = HwBandIdx came from CNM GRANT */
    UCHAR           StaQos;                       /* 1 = WMM QoS negotiated */
    UCHAR           StaHt;                        /* 1 = HT (802.11n) negotiated */
    UCHAR           StaVht;                       /* 1 = VHT (802.11ac) negotiated */
    UCHAR           StaBw;                        /* 0 = 20 MHz, 1 = 40 MHz, 2 = 80 MHz */
    UCHAR           StaSco;                       /* 0 = SCN, 1 = SCA, 3 = SCB */
    UCHAR           StaS1;                        /* center channel S1 (20/40/80 MHz) */
    UCHAR           StaAmpduParam;                /* AP HT A-MPDU param byte */
    UCHAR           StaHtOpInfo1;                 /* AP HT Op info byte 1 */
    UCHAR           StaNss;                       /* negotiated spatial streams (1 or 2) */
    UCHAR           Pad24;
    USHORT          StaHtCap;                     /* negotiated HT capabilities */
    USHORT          StaHtExtCap;                  /* AP HT extended capabilities */
    UCHAR           StaHtMcs[8];                  /* negotiated HT RX MCS bitmask (first 8 bytes) */
    ULONG           StaVhtCap;                    /* AP VHT capabilities */
    USHORT          StaVhtRxMcs;                  /* negotiated VHT RX MCS map */
    USHORT          StaVhtTxMcs;                  /* negotiated VHT TX MCS map */
    ULONG           HtCmdSt;                      /* non-zero if FW rejected extended HT/VHT/BA STAREC (fell back to legacy) */
    ULONG           Tx0DirectSent;                /* data frames sent directly onto TX0 from Kw6653DataTx */
    ULONG           Tx0DirectFallback;            /* direct TX0 fell back to gDq */
    ULONG           FastPolls;                    /* KwRun iterations that yielded instead of sleeping 1 ms */
    ULONG           RxqMax;                       /* peak gRxq occupancy observed */
    ULONG           LastTxsRate;                  /* newest TXS rate code [11:0] seen on data frames */
    ULONGLONG       LastTrafMs;                   /* last RX/TX activity timestamp for adaptive fast-poll */
    /* v0.2.25: eliminate TX0 A-MPDU stall + host RX BA reorder + 5 GHz Pre-Auth BSS & ALTX0 Auth + Conn5gDiag */
    ULONG           Tx0TxsMs;                     /* Parameters\SwTx0TxsMs: default 1000 ms (0 = no steady TXS) */
    ULONG           LastTx0TxsReqMs;              /* KwNowMs() of last proven TX0 TXS probe */
    ULONG           RxReorderOn;                  /* Parameters\SwRxReorder: default 1 (host RX BA reorder) */
    ULONG           RxBaToMs;                     /* Parameters\SwRxBaToMs: default 40 ms head-miss timeout */
    ULONG           PreBss5g;                     /* Parameters\Sw5gPreBss: default 1 (5 GHz pre-auth BSS_INFO + gen4m ALTX0 Auth) */
    ULONG           MgmtFlagsCur;                 /* winning KW_TXF_* flags from Auth (reused for Assoc / Deauth) */
    ULONG           MgmtSwSn;                     /* 12-bit SW SN counter for KW_TXF_SWSN management frames */
    UCHAR           MbmcIdx;                      /* latest MBMC idx from EID 0x27 Tag 4 */
    UCHAR           Conn5gAuthActive;             /* 1 while capturing 5 GHz Auth TXS into Conn5gTxs[0..5] */
    USHORT          Pad25;
    ULONG           RxBaBuffered;                 /* total frames currently held across all RX BA TIDs */
    ULONG           RxBaAdd;                      /* EID 0x2C Tag 0 (RX_ADDBA) events */
    ULONG           RxBaDel;                      /* EID 0x2C Tag 1 (RX_DELBA) events */
    ULONG           RxBaTxAdd;                    /* EID 0x2C Tag 2 (TX_ADDBA) events */
    ULONG           RxBaLastWin;                  /* newest RX_ADDBA window size */
    ULONG           RxBaInOrder;                  /* fast-path in-order frames */
    ULONG           RxBaReord;                    /* out-of-order frames buffered & reordered */
    ULONG           RxBaDup;                      /* duplicate / old frames dropped */
    ULONG           RxBaTimeout;                  /* head-miss timeout flushes */
    ULONG           RxBaSlide;                    /* window-slide forced flushes */
    ULONG           RxBaFwDrop;                   /* EID 0x62 FW Drop SSN advances */
    ULONG           RxBaBar;                      /* 802.11 BAR window advances */
    ULONG           Conn5gTries;                  /* persistent 5 GHz connect telemetry (survives 2.4 GHz fallback) */
    ULONG           Conn5gOk;
    ULONG           Conn5gCh;
    ULONG           Conn5gGrant;
    ULONG           Conn5gPreBssSt;
    ULONG           Conn5gSta1St;
    ULONG           Conn5gAuthRes;
    ULONG           Conn5gWinTry;
    ULONG           Conn5gRxAny;
    ULONG           Conn5gTxs[6];
    /* v0.2.26: upload unlock (AC_BE Q1, 30 retries / remTxTime 0, UNI CID 0x04 EDCA_SET, RX BA 64, BandPref) */
    ULONG           Tx0Retry;                     /* Parameters\SwTx0Retry: default 30 (0 = legacy 7 tries + 8x64TU lifetime) */
    ULONG           EdcaOn;                       /* Parameters\SwEdca: default 1 (send UNI CID 0x04 EDCA_SET for WMM) */
    ULONG           EdcaSt;                       /* UNI CID 0x04 status (0xFFFF = not sent, 0 = OK) */
    ULONG           RxBaWin;                      /* Parameters\SwRxBaWin: default 64 (16..64; 32 = v0.2.25 rollback) */
    ULONG           BandPref;                     /* Parameters\SwBandPref: 0 normal, 1 prefer5g (+25 dB), 2 only5g */
    ULONG           Tx0RingFull;                  /* Direct TX0 fallback caused by TX0 ring full or Tx0Busy */
    UCHAR           EdcaAifs[4];                  /* negotiated WMM AC 0..3 (BE/BK/VI/VO) AIFSN */
    UCHAR           EdcaEcwMin[4];                /* negotiated WMM AC 0..3 ECWmin */
    UCHAR           EdcaEcwMax[4];                /* negotiated WMM AC 0..3 ECWmax */
    USHORT          EdcaTxop[4];                  /* negotiated WMM AC 0..3 TXOP limit (32 us units) */
    /* v0.2.27: SwTx0Ac (kills stale SwTx0Q=3 trap), safe 802.3 HW MAT auto-probe/promote,
       HW TX AMPDU MIB (UNI CID 0x22), detailed TX_ADDBA, lean FastPoll + RX7 work accounting */
    ULONG           Tx0Ac;                        /* Parameters\SwTx0Ac: default 1 (1=AC_BE Q1, 0=AC_BK Q0, 2=ALTX0) */
    ULONG           Tx8023On;                     /* Parameters\SwTx8023: default 1 (auto-probe & promote native 802.3 HW MAT) */
    ULONG           MibDiagOn;                    /* Parameters\SwMibDiag: default 1 (query HW TX AMPDU MIB via UNI CID 0x22) */
    ULONG           FastTail;                     /* Parameters\SwFastTail: default 8 (idle tail yields in FastPoll, 0..64) */
    ULONGLONG       Probe8023Ms;
    ULONG           Probe8023Sent;                /* cumulative 802.3 HW MAT probes sent */
    ULONG           Probe8023Fail;
    ULONG           Probe8023ConnSent;            /* per-connection 802.3 probes sent (max 6) */
    ULONG           Probe8023ConnOk;              /* per-connection 802.3 TXS status 0 ACKs */
    ULONG           Probe8023Txs[8];
    ULONG           Probe8023TxsLast;
    ULONG           Probe8023Free[4];
    ULONG           Probe8023FreeLast;
    ULONG           Tx8023Active;                 /* 1 = native 802.3 HW MAT active on proven TX0 */
    ULONG           Tx8023Blocked;                /* 1 = 802.3 HW MAT demoted for this session */
    ULONG           Tx8023Sent;                   /* data frames sent via native 802.3 HW MAT on TX0 */
    ULONG           Tx8023Demotes;                /* 802.3 -> 802.11 safe fallbacks */
    ULONG           Tx8023FreeErr;                /* 802.3 TX0 slots freed with STAT != 0 */
    ULONG           Tx8023FreeErrRun;             /* consecutive 802.3 TX0 STAT != 0 frees */
    UCHAR           Tx0Is8023[128];               /* 1 = TX0 slot holds a native 802.3 HW MAT data frame */
    ULONG           MibSt;                        /* last UNI CID 0x22 MIB query status (0xFFFF=not queried, 0=OK) */
    ULONG           MibEid;                       /* event ID returned by MIB query */
    ULONG           MibQueries;                   /* successful MIB queries */
    ULONG           MibFails;                     /* consecutive MIB query failures */
    ULONG           MibAmpdu;                     /* HW MIB 0xD1: TX A-MPDU count */
    ULONG           MibMpdu;                      /* HW MIB 0xD2: TX A-MPDU MPDU count */
    ULONG           MibMpduAck;                   /* HW MIB 0xD3: TX A-MPDU ACKed MPDU count */
    ULONG           MibRange[5];                  /* HW MIB 0x70..0x74: TX A-MPDU size bucket counts */
    UCHAR           TxBaTid;                      /* EID 0x2C Tag 2: last TX_ADDBA TID */
    UCHAR           TxBaAct;                      /* EID 0x2C Tag 2: last TX_ADDBA action/status */
    UCHAR           TxBaMap;                      /* EID 0x2C Tag 2: active TX BA TID bitmap */
    UCHAR           Pad27;
    USHORT          TxBaWin;                      /* EID 0x2C Tag 2: last TX_ADDBA window size */
    USHORT          Pad27b;
    /* v0.2.28: A-MSDU RX BA + Non-QoS bypass + Batched TX0/RX4 + Event Wake + 1us A-MPDU spacing */
    ULONG           RxBaAmsduOn;                  /* Parameters\SwRxBaAmsdu: default 1 (PF=3/2/1 multi-subframe A-MSDU + Non-QoS bypass) */
    ULONG           TxBatchOn;                    /* Parameters\SwTxBatch: default 1 (single TX0 doorbell + Didx cache per KwAdvance burst) */
    ULONG           RxBatchOn;                    /* Parameters\SwRxBatch: default 1 (batch RX4 CIDX doorbell every 16 frames) */
    ULONG           TxWakeOn;                     /* Parameters\SwTxWake: default 1 (gWakeEvt instant wakeup on RX re-arm / TX burst) */
    ULONG           PollUs;                       /* Parameters\SwPollUs: default 500 us active sleep timeout (250..1000) */
    ULONG           AmpduSpace;                   /* Parameters\SwAmpduSpace: default 3 (1 us gen4m HT min MPDU spacing; 6 = 8 us rollback) */
    ULONG           Tx0DidxCache;                 /* cached hardware TX0 DIDX to avoid uncached BAR0 reads on every packet */
    ULONG           Tx0DidxValid;                 /* 1 = Tx0DidxCache is valid */
    ULONG           RxBaAmsdu;                    /* A-MSDU subframes (PF != 0) handled cleanly without dup drop */
    ULONG           RxBaNonQos;                   /* Non-QoS Data frames bypassed around BA reorder (gen4m qmHandleRxPackets) */
    ULONG           RxBaAmsduHold;                /* count of TIDs currently holding WinStart mid-A-MSDU */
    ULONG           TxBatchCalls;                 /* Kw6653DataTxBatch calls */
    ULONG           TxBatchPkts;                  /* total packets handed to Kw6653DataTxBatch */
    ULONG           TxBatchMax;                   /* max packets in one Kw6653DataTxBatch call */
    ULONG           TxBatchDoorbells;             /* actual TX0 BAR0 CIDX doorbells rung in direct/batch TX */
    ULONG           RxBatchDoorbells;             /* actual RX4..6 BAR0 CIDX doorbells rung in KwDataPoll */
    ULONG           WakePulses;                   /* gWakeEvt pulses sent to wake KwRun */
    /* v0.2.29: upload regression fix + WTBL ucRtsPolicy=3 + CONNAC3 HW TX A-MSDU + TX power & RxBaDup diagnostics */
    ULONG           RtsPolicy;                    /* Parameters\SwRtsPolicy: default 3 (gen4m RTS_POLICY_LEGACY; 0 = v0.2.28 rollback) */
    ULONG           TxAmsduOn;                    /* Parameters\SwTxAmsdu: default 1 (STA_REC_BA_OFFLOAD fgTxAmsduEn + TXD DW3 bit 5) */
    ULONG           PwrDiagOn;                    /* Parameters\SwPwrDiag: default 1 (one-shot UNI CID 0x2B Tag 7 TX power query) */
    ULONGLONG       LastRxMs;                     /* last RX4/RX7 data/free activity (never updated by direct TX0 -> prevents upload spin) */
    ULONG           TxAmsduSent;                  /* native 802.3 TX0 frames emitted with HW_AMSDU_CAP (DW3 bit 5) */
    ULONG           RxBaFrag;                     /* fragmented frames bypassed around RX BA (gen4m qmHandleRxPackets) */
    ULONG           RxBaDupRetry;                 /* RxBaDup with 802.11 FC Retry bit (0x0800) set */
    ULONG           RxBaDupNoRetry;               /* RxBaDup with 802.11 FC Retry bit clear */
    ULONG           RxBaDupOld;                   /* RxBaDup from Diff >= 2048 (behind WinStart) */
    ULONG           RxBaDupSlot;                  /* RxBaDup from slot already occupied */
    ULONG           DupSampleCnt;                 /* 0 none, 1 Retry=1 sample, 2 upgraded to Retry=0 sample */
    ULONG           DupTid;
    ULONG           DupSn;
    ULONG           DupWin;
    ULONG           DupDiff;
    ULONG           DupFc;
    ULONG           DupSeq;
    ULONG           DupLen;
    ULONG           DupEt;
    ULONG           DupDw[4];                     /* RXD DW0, DW1, DW2, DW4 of captured dup sample */
    ULONG           PwrQueried;                   /* 1 = one-shot UNI CID 0x2B Tag 7 already attempted on this connection */
    ULONG           PwrSt;                        /* UNI CID 0x2B Tag 7 status (0xFFFF = not queried, 0 = OK) */
    ULONG           PwrEid;                       /* event ID returned by UNI CID 0x2B query */
    ULONG           PwrBand;                      /* reply P[2]: band (0=2G, 1=5G) */
    ULONG           PwrDbdc;                      /* reply P[1]: DBDC band index */
    ULONG           PwrIsHe;                      /* reply P[3]: IsHe flag */
    LONG            PwrCck0;                      /* signed 0.5 dBm units: CCK 1M */
    LONG            PwrOfdm0;                     /* signed 0.5 dBm units: OFDM 6M */
    LONG            PwrOfdm7;                     /* signed 0.5 dBm units: OFDM 54M */
    LONG            PwrHt0;                       /* signed 0.5 dBm units: HT20 MCS0 */
    LONG            PwrHt7;                       /* signed 0.5 dBm units: HT20 MCS7 */
    LONG            PwrMax;                       /* signed 0.5 dBm units: max bound (P[0x346]) */
    LONG            PwrMin;                       /* signed 0.5 dBm units: min bound (P[0x347]) */
    /* v0.2.30: DL regression fix (RX4 batch thr 8 + 128 cap + RX7 interleave + split RX/UL poll) + TXS TxPwr/AMPDU + RX/RTS/BaMiss MIB */
    ULONG           RxBatchThr;                   /* Parameters\SwRxBatchThr: default 8 (RX4 CIDX flush threshold, 1..16) */
    ULONG           Rx4Max;                       /* peak RX4 packets drained in one KwDataPollEx call */
    ULONG           Rx7Interleaves;               /* RX7 drains interleaved mid-RX4 burst */
    ULONG           LastTxsExt;                   /* last data TXS extended word (bit31 valid | dly<<16 | flg<<12 | bw<<8 | pwr) */
    ULONG           Conn5gTxsPwr;                 /* last 5 GHz Auth TXS extended word */
    /* v0.2.35: the vendor driver (wlan_drv_gen4m_6991_6653.ko wlanInitFeatureOptionImpl: "DbdcMode" default 1 =
       ENUM_DBDC_MODE_STATIC) enables DBDC/MBMC at start (cnmInitDbdcSetting -> cnmUpdateDbdcSetting(TRUE) -> UNI CID 0x28
       tag 0 {MbmcEn 1, AAMode 0, RfBand 0}). We never did, so the firmware ran everything on HW band 0 - the CNM grant for
       5 GHz ch 40 came back "dbdc 0" - while klimt's 5 GHz front end (connfem qm45655, layouts a-wf0/a-wf1 = band path
       0x10/0x11) belongs to band 1: Auth went out 30 times with no ACK. Parameters\SwMbmc: 1 (default) at driver start
       like the vendor, 2 right before the first 5 GHz connect, 0 never (= v0.2.34). */
    ULONG           MbmcMode;
    ULONG           MbmcSent, MbmcSt, MbmcEvts, MbmcLast, MbmcBadEvts;
    ULONG           Conn5gBcnOn;                  /* 1 from the 5 GHz grant until the connect attempt ends (StaState CONNECTING) */
    ULONG           Conn5gBcn;                    /* beacons of the target BSSID seen in that span */
    LONG            Conn5gBcnRssi;
    ULONG           Conn5gBcnAny5;                /* beacons of any 5 GHz AP in that window (radio really on 5 GHz?) */
    ULONG           Conn5gMbmc;                   /* MBMC state at the last 5 GHz try: sent | status << 8 */
    ULONG           Conn5gWin;                    /* 1 from the channel request to the end of the Auth tries (FW log capture) */
    ULONG           Fw5gN;                        /* FW log lines captured in that window */
    ULONG           MibRxCrc;                     /* HW MIB 0x00: Rx with CRC error */
    ULONG           MibRxOor;                     /* HW MIB 0x01: Rx drop due to out of resource (FIFO / RX ring overflow) */
    ULONG           MibRxMpdu;                    /* HW MIB 0x02: Rx MPDU count */
    ULONG           MibRxAmpdu;                   /* HW MIB 0x03: Rx A-MPDU count */
    ULONG           MibRtsTx;                     /* HW MIB 0x39: BSSID0 RTS TX count */
    ULONG           MibRtsRetry;                  /* HW MIB 0x3D: BSSID0 RTS retry count */
    ULONG           MibBaMiss;                    /* HW MIB 0x41: BSSID0 BA miss count */
    ULONG           MibAckFail;                   /* HW MIB 0x45: BSSID0 ACK failed count */
    ULONG           MibFrmRetry;                  /* HW MIB 0x49: BSSID0 frame retry count */
    /* v0.2.31: eliminate 133-318 ms KwPublish stalls (traffic defer + single-handle reg batch + unchanged-array skip) + UL HWM wake */
    ULONG           PubDeferOn;                   /* Parameters\SwPubDefer: default 1 (defer KwPublish/KwQueryMib during active traffic + skip unchanged) */
    ULONG           PubCount;                     /* total KwPublish calls completed */
    ULONG           PubDeferred;                  /* deferred 1-second publish intervals during active traffic */
    ULONG           PubMaxMs;                     /* peak KwPublish duration in ms */
    ULONG           PubLastMs;                    /* last KwPublish duration in ms */
    ULONG           PubInitDone;                  /* 1 after first full KwPublish wrote all arrays once */
    ULONG           PubLastEvN;
    ULONG           PubLastTxsN;
    ULONG           PubLastSklogN;
    ULONG           PubLastFlogN;
    ULONG           PubLastConnN;
    ULONG           PubLastStaN;
    ULONG           PubLastWdiN;
    ULONG           PubLastApN;
    ULONG           PubApCycle;
    ULONG           TxWakeHwm;                    /* proactive half-full TX0 wakeups sent during upload bursts */
    /* v0.2.32..34: worker priority, CAM PS mode, exact Tx0InFlight HWM, RX4 anti-starvation, Thermal/FwLog/LP filtering, Tlog00..31 */
    ULONG           WorkerPrio;                   /* Parameters\SwWorkerPrio: default 12 (dynamic 8..15 > fg browser 10, < realtime 16; 0 = OS default 8) */
    ULONG           PmCamOn;                      /* Parameters\SwPmCam: default 1 (UNI CID 0x02 Tag 0x15 CAM; 2 = +Tag 0x1B PM_DISABLE; 0 = off) */
    ULONG           PmCamSt;                      /* return status of KwStaPmCam (0xFFFF = not sent) */
    ULONG           TxWakeThr;                    /* Parameters\SwTxWakeThr: default 16 (wake KwRun on Tx0InFlight >= Thr; 0 = Tx0N/2 = 64) */
    ULONG           Tx0InFlight;                  /* exact TX0 slots busy awaiting RX7 Free-Done (under gTxLock) */
    ULONGLONG       LastTx0ReapMs;                /* throttle KwStaService 50 ms orphan-slot BAR0 scan to 20 ms */
    ULONG           FwLogEvts;                    /* UNI EID 0x04 FwLog2Host events filtered cleanly out of EvRing */
    ULONG           ThermalEvts;                  /* UNI EID 0x35 ThermalProtect events received */
    ULONG           ThermalLast;                  /* last EID 0x35 TLV header/data word */
    ULONG           LpAbsEvts;                    /* v0.2.33: benign UNI EID 0x29 BssIsAbsence + EID 0x77 UpdateLp filtered out of OtherEvents */
    ULONG           LpLast;                       /* v0.2.34: last EID 0x77 UpdateLp (Scen<<24 | Delay<<16 | Pkt&0xFFFF) or 0x29<<24|Tag */
    USHORT          ApHtCap;                      /* v0.2.34: AP beacon HT Capabilities (for 40M/SGI/2x2 telemetry) */
    UCHAR           ApHtOp1;                      /* v0.2.34: AP beacon HT Operation Info 1 */
    UCHAR           ApCapFlags;                   /* v0.2.34: b0=HT b1=40MCap b2=HT40Op b3=VHT b4=HE b5=EHT b6=ERPProt b7=HTProt */
    ULONGLONG       LastRxBurstMs;                /* v0.2.33: last genuine DL RX burst (>=256 B frame or >=4 pkts; never set by upload ACKs) */
    ULONG           RxLateNotifies;               /* v0.2.33: KwRxNotifyIfNeeded fired with RxWork==0 && !KwRxqEmpty() (livelock prevention) */
    ULONG           SecRxqMax;                    /* per-second peak gRxq depth (reset each 1 s tick) */
    ULONG           TrafRfull;                    /* snapshot of Tx0RingFull at last 1 s tick */
    ULONG           TrafSlide;                    /* snapshot of RxBaSlide at last 1 s tick */
    ULONG           TrafDup;                      /* snapshot of RxBaDup at last 1 s tick */
    ULONG           TrafOor;                      /* snapshot of MibRxOor at last 1 s tick */
    ULONG           TlogN;                        /* total active-traffic 1 s entries recorded (dTx + dRx >= 16) */
    ULONG           PubLastTlogN;                 /* last TlogN published to registry */
    KW_TLOG_ENTRY   Tlog[KW_TLOG_N];              /* ring of last 32 active-traffic seconds (survives idle time) */
} KW_DEV;

/* v0.2.7: one EAPOL frame (802.11 form) handed from the data path to the worker, under gTxLock */
static UCHAR         gEapolBuf[1600];
static ULONG         gEapolLen;
static ULONG         gEapolMode;
static volatile LONG gEapolPend;

static ULONG KwDataMode (KW_DEV *d);

/* v0.2.11: data frames (802.11 or v0.2.27 native 802.3) from the data path to the worker, ring under gTxLock */
#define KW_DQ_N             256u                  /* v0.2.24: 256-slot data queue + QoS 26 B header room */
#define KW_DQ_MAX           (26u + 8u + 1500u + 10u)
static UCHAR         gDq[KW_DQ_N][KW_DQ_MAX];
static UCHAR         gDirectBuf[KW_DQ_MAX];       /* v0.2.24: aligned scratch buffer for Direct TX0 under gTxLock */
static USHORT        gDqLen[KW_DQ_N];
static UCHAR         gDqMode[KW_DQ_N];
static UCHAR         gDqFmt[KW_DQ_N];             /* v0.2.27: 0 = 802.11 frame, 1 = native 802.3 frame for HW MAT */
static ULONG         gDqHead;                     /* next to fill  (data path) */
static ULONG         gDqTail;                     /* next to send  (worker)    */

/* v0.2.25/28: host RX Block Ack reordering buffer (8 TIDs x 64 SN slots + shared 256-node FIFO pool for A-MSDU subframes) */
#define KW_RXBA_TIDS        8u
#define KW_RXBA_WIN_MAX     64u
#define KW_RXBA_SLOT_MAX    1520u
#define KW_RXBA_POOL_N      256u
#define KW_RXBA_NONE        0xFFFFu

typedef struct _KW_RXBA_NODE {
    USHORT    Next;                               /* KW_RXBA_NONE = end of free list or slot FIFO chain */
    USHORT    Len;                                /* 802.3 length (14..1514) */
    UCHAR     Pf;                                 /* RXD DW4[1:0]: 0 normal, 1 A-MSDU last, 2 middle, 3 first */
    UCHAR     Pad;
    USHORT    Sn;                                 /* 12-bit 802.11 SN */
    UCHAR     Buf[KW_RXBA_SLOT_MAX];
} KW_RXBA_NODE;

typedef struct _KW_RXBA_TID {
    UCHAR     Active;
    UCHAR     WinSize;                            /* 2..64 */
    UCHAR     AmsduActive;                        /* 1 = delivered PF=3/2 at WinStart, awaiting PF=1 at same WinStart */
    UCHAR     DropDupAmsdu;                       /* 1 = dropped dup PF=3 at LastRxSn, drop follow-on PF=2/1 */
    USHORT    WinStart;                           /* next expected 12-bit SN (0..4095) */
    USHORT    LastRxSn;                           /* last SN seen on this TID */
    ULONG     Count;                              /* nodes currently buffered in this TID */
    ULONG     RxCount;                            /* frames processed since RX_ADDBA */
    ULONGLONG HoldT0;                             /* KwNowMs() when current head-of-window hole / A-MSDU wait started */
    USHORT    Head[KW_RXBA_WIN_MAX];              /* KW_RXBA_NONE = empty, else pool index of first subframe */
    USHORT    Tail[KW_RXBA_WIN_MAX];              /* KW_RXBA_NONE = empty, else pool index of last subframe */
    UCHAR     LastPf[KW_RXBA_WIN_MAX];            /* PF of the last queued subframe at this slot */
} KW_RXBA_TID;

typedef struct _KW_RXBA {
    UCHAR        PoolInit;
    UCHAR        Pad;
    USHORT       FreeHead;
    ULONG        FreeCount;
    KW_RXBA_TID  Tid[KW_RXBA_TIDS];
    KW_RXBA_NODE Pool[KW_RXBA_POOL_N];
} KW_RXBA;

static KW_RXBA *gRxBa;

/* v0.2.4 globals (frame log, queue counters) */
#define KW_FLOG_N  16
static volatile LONG gFlogN;
#define KW_KLOG_N 64u                             /* v0.2.16 key / EAPOL timeline */
static volatile LONG gKlogN;
static ULONG         gKlogT[KW_KLOG_N], gKlogK[KW_KLOG_N], gKlogA[KW_KLOG_N], gKlogB[KW_KLOG_N], gKlogTx[KW_KLOG_N], gKlogNl[KW_KLOG_N];
static ULONGLONG     gKlogT0;
static volatile LONG gKlogKeys;                   /* v0.2.17: key installs this session (decides whether the log is kept) */
/* v0.2.19: copy of the timeline taken at the first TX15 stall of the session (SKlog00..63, kept as PSKlog00..63) */
static ULONG         gSklogT[KW_KLOG_N], gSklogK[KW_KLOG_N], gSklogA[KW_KLOG_N], gSklogB[KW_KLOG_N], gSklogTx[KW_KLOG_N], gSklogNl[KW_KLOG_N];
static ULONG         gSklogN;                     /* gKlogN at the snapshot, 0 = none */
static UCHAR gDelTlv[48];
static ULONG gDelTlvLen, gDelKeysN;

static ULONG         gFlogA[KW_FLOG_N];           /* ms after ConnT0 */
static ULONG         gFlogB[KW_FLOG_N];           /* kind<<24 | len */
static ULONG         gFlogC[KW_FLOG_N];           /* EtherType<<16 | EAPOL key info (or fc for 802.11 drops) */
static ULONG         gFlogD[KW_FLOG_N];           /* extra: first 4 bytes after EtherType / drop reason */
static volatile LONG gQStat[16];

#ifdef KW_HOST_SIM
static KW_DEV *gDev;
#endif

/* ======================================================================== */
/*  platform layer (kernel); the host simulator provides the same functions */
/* ======================================================================== */

#ifndef KW_HOST_SIM

static HANDLE          gThreadHandle;
static PKTHREAD        gThread;
static KEVENT          gStop;
static KEVENT          gWakeEvt;                  /* v0.2.28: auto-reset event for instant KwRun wakeup on RX re-arm / TX burst */
static volatile LONG   gRunSleeping;
static UNICODE_STRING  gParamPath;
static WCHAR           gParamBuf[300];
static KW_DEV         *gDev;

static volatile VOID *KwMap (ULONGLONG Phys, SIZE_T Size, ULONG Protect)
{
    PHYSICAL_ADDRESS Pa;
    Pa.QuadPart = (LONGLONG)Phys;
    return MmMapIoSpaceEx (Pa, Size, Protect);
}

static VOID KwUnmap (volatile VOID *Va, SIZE_T Size)
{
    if (Va != NULL) {
        MmUnmapIoSpace ((PVOID)Va, Size);
    }
}

static ULONG KwRd (KW_DEV *d, ULONG Off)
{
    return READ_REGISTER_ULONG ((volatile ULONG *)(d->Bar + Off));
}

static VOID KwWr (KW_DEV *d, ULONG Off, ULONG Val)
{
    WRITE_REGISTER_ULONG ((volatile ULONG *)(d->Bar + Off), Val);
}

static ULONG KwPhysRd (ULONGLONG Page, ULONG Off)
{
    volatile UCHAR *Va;
    ULONG           V;

    Va = (volatile UCHAR *)KwMap (Page, PAGE_SIZE, PAGE_READWRITE | PAGE_NOCACHE);
    if (Va == NULL) {
        return 0xFFFFFFFFu;
    }

    V = READ_REGISTER_ULONG ((volatile ULONG *)(Va + Off));
    KwUnmap (Va, PAGE_SIZE);
    return V;
}

static BOOLEAN KwStopping (VOID)
{
    return (BOOLEAN)(KeReadStateEvent (&gStop) != 0);
}

static VOID KwSleepMs (ULONG Ms)
{
    LARGE_INTEGER T;
    T.QuadPart = -(LONGLONG)Ms * 10000;
    KeWaitForSingleObject (&gStop, Executive, KernelMode, FALSE, &T);
}

static VOID KwYield (VOID)
{
    LARGE_INTEGER T;
    T.QuadPart = 0;                               /* v0.2.24: yield timeslice (~10 us) without sleeping a 1-2 ms timer tick */
    KeDelayExecutionThread (KernelMode, FALSE, &T);
}

static ULONGLONG KwNowMs (VOID)
{
    LARGE_INTEGER T;
    KeQuerySystemTimePrecise (&T);
    return (ULONGLONG)T.QuadPart / 10000u;
}

static VOID KwBarrier (VOID)
{
    /* DMA area is Normal non-cacheable: make descriptor/buffer stores visible to the device before the doorbell,
       and order descriptor reads before buffer reads */
    __dsb (_ARM64_BARRIER_SY);
}

static FAST_MUTEX gApLock;

static VOID KwLockAps (VOID)
{
    ExAcquireFastMutex (&gApLock);
}

static VOID KwUnlockAps (VOID)
{
    ExReleaseFastMutex (&gApLock);
}

static HANDLE gPubKey = NULL;                     /* v0.2.31: single open registry handle across KwPublish */

static VOID KwRegBeginPublish (VOID)
{
    OBJECT_ATTRIBUTES Oa;

    if (gPubKey != NULL) {
        return;
    }

    InitializeObjectAttributes (&Oa, &gParamPath, OBJ_KERNEL_HANDLE | OBJ_CASE_INSENSITIVE, NULL, NULL);
    if (!NT_SUCCESS (ZwOpenKey (&gPubKey, KEY_SET_VALUE, &Oa))) {
        gPubKey = NULL;
    }
}

static VOID KwRegEndPublish (VOID)
{
    if (gPubKey != NULL) {
        ZwClose (gPubKey);
        gPubKey = NULL;
    }
}

static VOID KwRegDword (PCWSTR Name, ULONG V)
{
    if (gPubKey != NULL) {
        UNICODE_STRING Vn;
        RtlInitUnicodeString (&Vn, Name);
        ZwSetValueKey (gPubKey, &Vn, 0, REG_DWORD, &V, sizeof (V));
        return;
    }

    RtlWriteRegistryValue (RTL_REGISTRY_ABSOLUTE, gParamPath.Buffer, Name, REG_DWORD, &V, sizeof (V));
}

static VOID KwRegSz (PCWSTR Name, PCWSTR S)
{
    size_t Len = 0;
    if (NT_SUCCESS (RtlStringCchLengthW (S, 512, &Len))) {
        if (gPubKey != NULL) {
            UNICODE_STRING Vn;
            RtlInitUnicodeString (&Vn, Name);
            ZwSetValueKey (gPubKey, &Vn, 0, REG_SZ, (PVOID)S, (ULONG)((Len + 1) * sizeof (WCHAR)));
            return;
        }

        RtlWriteRegistryValue (RTL_REGISTRY_ABSOLUTE, gParamPath.Buffer, Name, REG_SZ, (PVOID)S, (ULONG)((Len + 1) * sizeof (WCHAR)));
    }
}

static ULONG KwRegReadDword (PCWSTR Name, ULONG Default)
{
    OBJECT_ATTRIBUTES             Oa;
    HANDLE                        Key;
    UNICODE_STRING                Vn;
    UCHAR                         Buf[sizeof (KEY_VALUE_PARTIAL_INFORMATION) + 8];
    PKEY_VALUE_PARTIAL_INFORMATION Pi;
    ULONG                         Got;
    ULONG                         V;

    V = Default;
    InitializeObjectAttributes (&Oa, &gParamPath, OBJ_KERNEL_HANDLE | OBJ_CASE_INSENSITIVE, NULL, NULL);
    if (!NT_SUCCESS (ZwOpenKey (&Key, KEY_READ, &Oa))) {
        return V;
    }

    RtlInitUnicodeString (&Vn, Name);
    Pi = (PKEY_VALUE_PARTIAL_INFORMATION)Buf;
    if (NT_SUCCESS (ZwQueryValueKey (Key, &Vn, KeyValuePartialInformation, Pi, sizeof (Buf), &Got)) &&
        (Pi->Type == REG_DWORD) && (Pi->DataLength == sizeof (ULONG))) {
        RtlCopyMemory (&V, Pi->Data, sizeof (ULONG));
    }

    ZwClose (Key);
    return V;
}

/* v0.2.10: copy a REG_SZ value (up to 255 chars) to another name; nothing if the source is missing */
static VOID KwRegCopySz (PCWSTR From, PCWSTR To)
{
    OBJECT_ATTRIBUTES             Oa;
    HANDLE                        Key;
    UNICODE_STRING                Vn;
    static UCHAR                  Buf[sizeof (KEY_VALUE_PARTIAL_INFORMATION) + 512];
    PKEY_VALUE_PARTIAL_INFORMATION Pi;
    ULONG                         Got;

    InitializeObjectAttributes (&Oa, &gParamPath, OBJ_KERNEL_HANDLE | OBJ_CASE_INSENSITIVE, NULL, NULL);
    if (!NT_SUCCESS (ZwOpenKey (&Key, KEY_READ, &Oa))) {
        return;
    }

    RtlInitUnicodeString (&Vn, From);
    Pi = (PKEY_VALUE_PARTIAL_INFORMATION)Buf;
    RtlZeroMemory (Buf, sizeof (Buf));
    if (NT_SUCCESS (ZwQueryValueKey (Key, &Vn, KeyValuePartialInformation, Pi, sizeof (Buf) - 2u, &Got)) &&
        (Pi->Type == REG_SZ) && (Pi->DataLength >= 2u) && (Pi->DataLength <= 510u)) {
        ((WCHAR *)Pi->Data)[Pi->DataLength / 2u] = 0;
        ZwClose (Key);
        KwRegSz (To, (PCWSTR)Pi->Data);
        return;
    }

    ZwClose (Key);
}

#define KwPrintW RtlStringCchPrintfW

#endif /* !KW_HOST_SIM */

/* ======================================================================== */
/*  helpers                                                                 */
/* ======================================================================== */

static volatile LONG gScanRequest;

static ULONG KwCrc32 (const UCHAR *P, ULONG N)
{
    ULONG C;
    ULONG i;
    ULONG b;

    C = 0xFFFFFFFFu;                              /* same algorithm as the UEFI side (reflected 0xEDB88320) */
    for (i = 0; i < N; i++) {
        C ^= P[i];
        for (b = 0; b < 8; b++) {
            C = (C >> 1) ^ (0xEDB88320u & (0u - (C & 1u)));
        }
    }

    return ~C;
}

static ULONG KwDmaRd32 (KW_DEV *d, ULONG Off)
{
    return *(volatile ULONG *)(d->Dma + Off);
}

static VOID KwDmaWr32 (KW_DEV *d, ULONG Off, ULONG V)
{
    *(volatile ULONG *)(d->Dma + Off) = V;
}

static VOID KwDmaCopyIn (KW_DEV *d, UCHAR *Dst, ULONG Off, ULONG Len)
{
    ULONG i = 0;

    if ((Off & 7u) == 0) {                        /* v0.2.24/32: 4x64-bit unrolled reads from Normal Non-Cacheable DMA */
        for (; i + 32u <= Len; i += 32u) {
            ULONGLONG V0 = *(volatile ULONGLONG *)(d->Dma + Off + i + 0u);
            ULONGLONG V1 = *(volatile ULONGLONG *)(d->Dma + Off + i + 8u);
            ULONGLONG V2 = *(volatile ULONGLONG *)(d->Dma + Off + i + 16u);
            ULONGLONG V3 = *(volatile ULONGLONG *)(d->Dma + Off + i + 24u);
            RtlCopyMemory (Dst + i + 0u, &V0, 8);
            RtlCopyMemory (Dst + i + 8u, &V1, 8);
            RtlCopyMemory (Dst + i + 16u, &V2, 8);
            RtlCopyMemory (Dst + i + 24u, &V3, 8);
        }

        for (; i + 8u <= Len; i += 8u) {
            ULONGLONG V = *(volatile ULONGLONG *)(d->Dma + Off + i);
            RtlCopyMemory (Dst + i, &V, 8);
        }
    }

    for (; i + 4u <= Len; i += 4u) {
        ULONG V = *(volatile ULONG *)(d->Dma + Off + i);
        RtlCopyMemory (Dst + i, &V, 4);
    }

    if (i < Len) {
        ULONG V = *(volatile ULONG *)(d->Dma + Off + i);
        ULONG k;

        for (k = 0; i + k < Len; k++) {           /* v0.2.11: never write past Dst (Len not a multiple of 4) */
            Dst[i + k] = (UCHAR)(V >> (8u * k));
        }
    }
}

static VOID KwDmaCopyOut (KW_DEV *d, ULONG Off, const UCHAR *Src, ULONG Len)
{
    ULONG i = 0;

    if ((Off & 7u) == 0) {                        /* v0.2.24/32: 4x64-bit unrolled writes to Normal Non-Cacheable DMA */
        for (; i + 32u <= Len; i += 32u) {
            ULONGLONG V0, V1, V2, V3;
            RtlCopyMemory (&V0, Src + i + 0u, 8);
            RtlCopyMemory (&V1, Src + i + 8u, 8);
            RtlCopyMemory (&V2, Src + i + 16u, 8);
            RtlCopyMemory (&V3, Src + i + 24u, 8);
            *(volatile ULONGLONG *)(d->Dma + Off + i + 0u)  = V0;
            *(volatile ULONGLONG *)(d->Dma + Off + i + 8u)  = V1;
            *(volatile ULONGLONG *)(d->Dma + Off + i + 16u) = V2;
            *(volatile ULONGLONG *)(d->Dma + Off + i + 24u) = V3;
        }

        for (; i + 8u <= Len; i += 8u) {
            ULONGLONG V;
            RtlCopyMemory (&V, Src + i, 8);
            *(volatile ULONGLONG *)(d->Dma + Off + i) = V;
        }
    }

    for (; i + 4u <= Len; i += 4u) {
        ULONG V;
        RtlCopyMemory (&V, Src + i, 4);
        *(volatile ULONG *)(d->Dma + Off + i) = V;
    }

    if (i < Len) {
        ULONG V = 0;
        ULONG k;

        for (k = 0; i + k < Len; k++) {           /* v0.2.11: never read past Src (found by ASan in the simulator) */
            V |= (ULONG)Src[i + k] << (8u * k);
        }

        *(volatile ULONG *)(d->Dma + Off + i) = V;
    }
}

static VOID Put32 (UCHAR *P, ULONG V)
{
    P[0] = (UCHAR)V;
    P[1] = (UCHAR)(V >> 8);
    P[2] = (UCHAR)(V >> 16);
    P[3] = (UCHAR)(V >> 24);
}

static USHORT Le16 (const UCHAR *P)
{
    return (USHORT)(P[0] | (P[1] << 8));
}

static ULONG Le32 (const UCHAR *P)
{
    return (ULONG)P[0] | ((ULONG)P[1] << 8) | ((ULONG)P[2] << 16) | ((ULONG)P[3] << 24);
}

static VOID KwEv (KW_DEV *d, ULONG Code, ULONG Data)
{
    d->EvRing[d->EvCount % KW_EV_RING] = (Code << 24) | (Data & 0x00FFFFFFu);
    d->EvCount++;
}

/* event codes */
#define EV_START        1u   /* mode */
#define EV_GATE         2u   /* which gate failed (1 spm mac0, 2 spm phy0, 3 cg, 4 rst, 5 link, 6 hcr, 7 t15 base, 8 map, 9 kwh) */
#define EV_KWH          3u   /* flags */
#define EV_DRVOWN       4u   /* ms (0xFFFFFF timeout) */
#define EV_DRAIN        5u   /* events drained at start */
#define EV_CMD          6u   /* cid<<8 | status (0xFF stuck, 0xFE no result) */
#define EV_NICCAP       7u   /* tlvs */
#define EV_SCAN         8u   /* aps<<8 | done */
#define EV_EID          9u   /* unexpected eid */
#define EV_STOP         10u  /* reason */

/* ======================================================================== */
/*  WFDMA                                                                   */
/* ======================================================================== */

static VOID KwTxFreeRpt (KW_DEV *d, const UCHAR *B, ULONG Len);
static VOID KwTxsRecord (KW_DEV *d, ULONG Src, const UCHAR *T, ULONG TLen);

/* one RX7 slot: TRUE if a UNI event or raw 802.11 frame was copied to d->Evt.
   v0.2.23: honour WFDMA D1[29:16] SDL0 (verified in gen4m kalDevPortRead), zero past CopyLen so a short packet can
   never replay stale bytes from an earlier Eid 0x2D TXS, and dispatch Pt==6 (TX free-done) / Pt==0 (raw TXS) directly. */
static BOOLEAN KwEvtPollRaw (KW_DEV *d)
{
    ULONG Tries;

    for (Tries = 0; Tries < 32u; Tries++) {
        ULONG D1;
        ULONG DescOff;
        ULONG BufOff;
        ULONG DmaLen;
        ULONG CopyLen;
        ULONG Dw0;
        ULONG Pt;
        ULONG Len;

        DescOff = L_OFF_RXD + (RING_EVT - L_RX_FIRST) * 0x40u + d->EvtIdx * 16u;
        BufOff  = L_OFF_RXBUF + ((RING_EVT - L_RX_FIRST) * L_NRX + d->EvtIdx) * L_RXBUF;
        D1      = KwDmaRd32 (d, DescOff + 4);
        if ((D1 & DESC_DONE) == 0) {
            return FALSE;
        }

        KwBarrier ();
        DmaLen  = (D1 >> 16) & 0x3FFFu;
        CopyLen = ((DmaLen != 0) && (DmaLen <= L_RXBUF)) ? DmaLen : L_RXBUF;
        KwDmaCopyIn (d, d->Evt, BufOff, CopyLen);
        if (CopyLen < 128u) {
            RtlZeroMemory (d->Evt + CopyLen, 128u - CopyLen);
        }

        KwDmaWr32 (d, DescOff + 4, L_RXBUF << 16);    /* give the slot back */
        KwBarrier ();
        KwWr (d, KW_RXR (RING_EVT) + 8, d->EvtIdx);
        d->EvtIdx = (d->EvtIdx + 1) % L_NRX;
        d->Events++;

        Dw0 = Le32 (d->Evt);
        Pt  = Dw0 >> 27;
        d->Rx7Pt[Pt & 7u]++;
        if ((DmaLen != 0) && (DmaLen < 44u)) {
            d->Rx7Short++;
        }

        if (Pt == 6u) {                           /* TX free-done report on RX7 */
            d->Rx7FreeRpt++;
            KwTxFreeRpt (d, d->Evt, CopyLen);
            continue;
        }

        if ((Pt == 0u) && (CopyLen >= 16u)) {     /* raw TXS_TO_HOST on RX7 */
            UCHAR T[8];

            d->RxTxsPt0++;
            RtlCopyMemory (T, d->Evt + 8, 8);
            KwTxsRecord (d, 3u, T, 0u);
            continue;
        }

        if ((Pt == 2u) || ((Pt == 7u) && ((Dw0 & 0x10000u) != 0))) {
            d->EvtLen    = 0;                     /* raw 802.11 frame on RX7 (beacon/mgmt); KwEvtIsFrame sees it */
            d->EvtDmaLen = CopyLen;
            return TRUE;
        }

        if (CopyLen < 44u) {                      /* short non-frame packet: never read stale bytes at +32..+59 */
            d->OtherEvents++;
            continue;
        }

        Len = 32u + Le16 (d->Evt + 32);
        if (Len > CopyLen) {
            Len = CopyLen;
        }

        d->EvtLen    = Len;
        d->EvtDmaLen = CopyLen;
        return TRUE;
    }

    return FALSE;
}

/* v0.2.14: an event the pump kept back comes first */
static BOOLEAN KwEvtPoll (KW_DEV *d)
{
    if (d->StashLen != 0) {
        ULONG k = d->StashHead % 4u;

        RtlCopyMemory (d->Evt, d->Stash[k], d->StashSz[k]);
        if (d->StashSz[k] < 128u) {
            RtlZeroMemory (d->Evt + d->StashSz[k], 128u - d->StashSz[k]);
        }

        d->EvtLen    = d->StashSz[k];
        d->EvtDmaLen = d->StashSz[k];
        d->StashHead++;
        d->StashLen--;
        return TRUE;
    }

    return KwEvtPollRaw (d);
}

static BOOLEAN KwEvtReady (KW_DEV *d)
{
    ULONG DescOff;

    if (d->StashLen != 0) {
        return TRUE;
    }

    DescOff = L_OFF_RXD + (RING_EVT - L_RX_FIRST) * 0x40u + d->EvtIdx * 16u;
    return (BOOLEAN)((KwDmaRd32 (d, DescOff + 4) & DESC_DONE) != 0);
}

static VOID KwRxFrame (KW_DEV *d, const UCHAR *B, ULONG Len, ULONG Ring);
static ULONG KwMbmcSet (KW_DEV *d, UCHAR En);   /* v0.2.35 */
/* v0.2.35: firmware log text (UNI EID 0x04 FwLog2Host, decoded like UEFI WfFwLog) captured during 5 GHz connects */
#define KW_FW5G_N           24u
#define KW_FW5G_L           72u
static CHAR gFw5g[KW_FW5G_N][KW_FW5G_L + 1];

static VOID KwStaService (KW_DEV *d);
static VOID KwStaShutdown (KW_DEV *d);
static VOID KwStaInit (KW_DEV *d);
static VOID KwRxPacket (KW_DEV *d, const UCHAR *B, ULONG Len, ULONG Ring);
static VOID KwStaFrame (KW_DEV *d, const UCHAR *F, ULONG Len);
static BOOLEAN KwStaEvent (KW_DEV *d);
static ULONG KwEvtDrain (KW_DEV *d);
static BOOLEAN KwRxNotifyIfNeeded (VOID);
static VOID KwKlog (KW_DEV *d, ULONG Kind, ULONG A, ULONG B);
static VOID KwKlogSnap (VOID);

static BOOLEAN KwRx4Ready (KW_DEV *d)
{
    ULONG DescOff = (d->KwhVer == KWH_VERSION2)
                    ? (d->Rx4Off + d->RxIdx[0] * 16u)
                    : (L_OFF_RXD + d->RxIdx[0] * 16u);

    return (BOOLEAN)((KwDmaRd32 (d, DescOff + 4) & DESC_DONE) != 0);
}

/* RX4..RX6 data rings */
static ULONG KwDataPollEx (KW_DEV *d, BOOLEAN DrainEvt)
{
    ULONG r;
    ULONG n;
    ULONG Rx4Cnt = 0;
    ULONG Thr    = (d->RxBatchThr != 0) ? d->RxBatchThr : 4u;
    ULONG DescOff;
    ULONG BufOff;
    ULONG D1;
    ULONG Len;
    static UCHAR Pkt[L_RXBUF];

    n = 0;
    for (r = 0; r < 3; r++) {
        ULONG RingN     = ((r == 0) && (d->KwhVer == KWH_VERSION2)) ? d->Rx4N : L_NRX;
        ULONG Unflushed = 0;
        ULONG LastIdx   = 0;

        for (;;) {
            if ((r == 0) && (d->KwhVer == KWH_VERSION2)) {   /* v0.2: RX4 = 48-slot ring from KWH1 v2 */
                DescOff = d->Rx4Off + d->RxIdx[0] * 16u;
                BufOff  = d->Rx4Buf + d->RxIdx[0] * d->Rx4Size;
            } else {
                DescOff = L_OFF_RXD + r * 0x40u + d->RxIdx[r] * 16u;
                BufOff  = L_OFF_RXBUF + (r * L_NRX + d->RxIdx[r]) * L_RXBUF;
            }
            D1      = KwDmaRd32 (d, DescOff + 4);
            if ((D1 & DESC_DONE) == 0) {
                break;
            }

            KwBarrier ();
            Len = (D1 >> 16) & 0x3FFFu;
            if ((Len == 0) || (Len > L_RXBUF)) {
                Len = L_RXBUF;
            }

            KwDmaCopyIn (d, Pkt, BufOff, Len);    /* v0.2.23/32: 4x64-bit unrolled copy of Len bytes */
            KwDmaWr32 (d, DescOff + 4, L_RXBUF << 16);   /* v0.2.24: give the RX4 slot back to WFDMA before parsing */
            LastIdx      = d->RxIdx[r];
            d->RxIdx[r]  = (d->RxIdx[r] + 1u) % RingN;
            Unflushed++;
            if ((d->RxBatchOn == 0) || (Unflushed >= Thr)) {   /* v0.2.32: default Thr=4 keeps >=44/48 RX4 slots free */
                KwBarrier ();
                KwWr (d, KW_RXR (L_RX_FIRST + r) + 8, LastIdx);
                Unflushed = 0;
                d->RxBatchDoorbells++;
            }

            if (Len < 64u) {
                RtlZeroMemory (Pkt + Len, 64u - Len);
            }

            KwRxPacket (d, Pkt, Len, 4 + r);
            d->DataPkts++;
            if (r == 0) {
                Rx4Cnt++;
            }

            n++;
            if (DrainEvt && ((n & 15u) == 0)) {   /* v0.2.32: wake NetRxQueue mid-burst every 16 pkts so TCP ACKs pipeline */
                if (Unflushed != 0) {
                    KwBarrier ();
                    KwWr (d, KW_RXR (L_RX_FIRST + r) + 8, LastIdx);
                    Unflushed = 0;
                    d->RxBatchDoorbells++;
                }

                KwRxNotifyIfNeeded ();
                if (((n & 31u) == 0) && (d->WaitCid == 0) && KwEvtReady (d)) {
                    KwEvtDrain (d);               /* v0.2.30: service 4-slot RX7 mid-burst so Free-Done/TXS never starve */
                    d->Rx7Interleaves++;
                }
            }

            if (n >= 128u) {                      /* v0.2.30: restore 128-pkt cap (with mid-burst RX7 interleave) */
                if (Unflushed != 0) {
                    KwBarrier ();
                    KwWr (d, KW_RXR (L_RX_FIRST + r) + 8, LastIdx);
                    d->RxBatchDoorbells++;
                }

                if (Rx4Cnt > d->Rx4Max) {
                    d->Rx4Max = Rx4Cnt;
                }

                return n;
            }
        }

        if (Unflushed != 0) {
            KwBarrier ();
            KwWr (d, KW_RXR (L_RX_FIRST + r) + 8, LastIdx);
            d->RxBatchDoorbells++;
        }
    }

    if (Rx4Cnt > d->Rx4Max) {
        d->Rx4Max = Rx4Cnt;
    }

    return n;
}

static ULONG KwDataPoll (KW_DEV *d)
{
    return KwDataPollEx (d, FALSE);
}

/* is the event in d->Evt a raw 802.11 frame? (Pt==2, or Pt==7 with Dw0 bit 16 set, or legacy EID 0 len <= 32) */
static BOOLEAN KwEvtIsFrame (KW_DEV *d)
{
    ULONG Dw0 = Le32 (d->Evt);
    ULONG Pt  = Dw0 >> 27;

    if ((Pt == 2u) || ((Pt == 7u) && ((Dw0 & 0x10000u) != 0))) {
        return TRUE;
    }

    return (BOOLEAN)((d->Evt[36] == 0) && (d->EvtLen <= 32));
}

static VOID KwHandleFrameEvt (KW_DEV *d)
{
    ULONG FLen;

    FLen = Le32 (d->Evt) & 0xFFFFu;               /* RXD dw0[15:0] = whole packet length for frames */
    if ((FLen < 0x60) || (FLen > L_RXBUF)) {
        FLen = (d->EvtDmaLen != 0) ? d->EvtDmaLen : L_RXBUF;
    } else if ((d->EvtDmaLen != 0) && (FLen > d->EvtDmaLen)) {
        FLen = d->EvtDmaLen;
    }

    d->Frames++;
    KwRxPacket (d, d->Evt, FLen, 7);
}

/*
 * v0.2.14: called while the worker waits for TX15 to take a descriptor. Frames, TX statuses and sleep notifies are
 * handled here (nobody waits for them); anything else (command results, NIC_CAP, grant, key status ...) is kept in a
 * one-event stash that KwEvtPoll returns first. d->Evt of the caller is saved and restored around it.
 */
static VOID KwEvtPump (KW_DEV *d)
{
    ULONG   n;
    ULONG   SaveLen;
    ULONG   SaveDmaLen;
    BOOLEAN Saved = FALSE;
    UCHAR   Eid;

    if ((d->EvtPumpOn == 0) || (d->PumpDepth != 0)) {
        return;
    }

    d->PumpDepth++;
    SaveLen    = d->EvtLen;
    SaveDmaLen = d->EvtDmaLen;
    if (SaveLen > L_RXBUF) {
        SaveLen = L_RXBUF;
    }

    for (n = 0; n < 16u; n++) {
        if (d->StashLen >= 4u) {
            ULONG D1 = KwDmaRd32 (d, L_OFF_RXD + (RING_EVT - L_RX_FIRST) * 0x40u + d->EvtIdx * 16u + 4);

            if ((D1 & DESC_DONE) == 0) {
                break;
            }

            d->PumpFull++;                        /* the next event could not be kept: leave it in the ring */
            break;
        }

        if (!Saved) {
            ULONG D1 = KwDmaRd32 (d, L_OFF_RXD + (RING_EVT - L_RX_FIRST) * 0x40u + d->EvtIdx * 16u + 4);

            if ((D1 & DESC_DONE) == 0) {
                break;
            }

            RtlCopyMemory (d->EvtSave, d->Evt, SaveLen);
            Saved = TRUE;
        }

        if (!KwEvtPollRaw (d)) {
            break;
        }

        if (n == 0) {
            d->PumpRuns++;
        }

        d->PumpEvts++;
        Eid = d->Evt[36];
        if (KwEvtIsFrame (d)) {
            KwHandleFrameEvt (d);
        } else if (Eid == 0x0B) {
            d->Sleep0B++;
        } else if ((Eid == 0x2D) || (Eid == 0x0F)) {
            if (!KwStaEvent (d)) {
                d->OtherEvents++;
            }
        } else if ((Eid == 0x01) && (Le16 (d->Evt + 44) != d->WaitCid)) {
            d->PumpLateRes++;                     /* v0.2.16: result of a command that already timed out */
        } else {
            ULONG L = (d->EvtLen > L_RXBUF) ? L_RXBUF : d->EvtLen;
            ULONG k = (d->StashHead + d->StashLen) % 4u;

            RtlCopyMemory (d->Stash[k], d->Evt, L);
            d->StashSz[k] = (L != 0) ? L : 1u;
            d->StashLen++;
            d->PumpStashed++;
        }
    }

    if (Saved) {
        RtlCopyMemory (d->Evt, d->EvtSave, SaveLen);
        d->EvtLen    = SaveLen;
        d->EvtDmaLen = SaveDmaLen;
    }

    d->PumpDepth--;
}

/* send one UNI command on TX15; TRUE when the DMA engine took it */
static BOOLEAN KwSendUni (KW_DEV *d, USHORT Cid, UCHAR Option, const UCHAR *Pl, ULONG PLen)
{
    static UCHAR Pkt[L_TXBUF_STRIDE];
    ULONG        Len;
    ULONG        BufOff;
    ULONG        DescOff;
    ULONG        Next;
    ULONG        t;

    Len = 0x30u + PLen;
    if ((Len > L_TXBUF_STRIDE) || ((Len & 3u) != 0)) {
        return FALSE;
    }

    RtlZeroMemory (Pkt, sizeof (Pkt));
    Put32 (Pkt + 0, Len | (2u << 23) | (0x20u << 25));   /* DW0: len | PKT_FT 2 (CMD) | Q_IDX 0x20 */
    Put32 (Pkt + 4, 1u << 14);                    /* DW1: header format = command */
    Pkt[0x20] = (UCHAR)(Len - 0x20);
    Pkt[0x21] = (UCHAR)((Len - 0x20) >> 8);
    Pkt[0x22] = (UCHAR)Cid;
    Pkt[0x23] = (UCHAR)(Cid >> 8);
    Pkt[0x25] = 0xA0;
    Pkt[0x27] = ++d->Seq;
    Pkt[0x2A] = 0;                                /* S2D: host -> N9 */
    Pkt[0x2B] = Option;
    if (PLen != 0) {
        RtlCopyMemory (Pkt + 0x30, Pl, PLen);
    }

    BufOff  = L_OFF_TXBUF + d->CmdIdx * L_TXBUF_STRIDE;
    DescOff = L_OFF_TXCMD + d->CmdIdx * 16u;
    KwDmaCopyOut (d, BufOff, Pkt, Len);
    KwDmaWr32 (d, DescOff + 0, (ULONG)(d->DmaPhys + BufOff));
    KwDmaWr32 (d, DescOff + 4, (Len << 16) | DESC_LS0);
    KwDmaWr32 (d, DescOff + 8, 0);
    KwDmaWr32 (d, DescOff + 12, 0);
    KwBarrier ();
    Next = (d->CmdIdx + 1) % L_NCMD;
    KwWr (d, KW_TXR (RING_CMD) + 8, Next);
    d->CmdIdx = Next;
    d->CmdSent++;
    for (t = 0; t < 200; t++) {                   /* up to ~200 ms for the DMA engine */
        if (KwRd (d, KW_TXR (RING_CMD) + 12) == Next) {
            return TRUE;
        }

        if (KwDataPoll (d) != 0) {                /* v0.2.32: keep RX4 draining while TX15 takes a command */
            KwRxNotifyIfNeeded ();
        }
        KwEvtPump (d);                            /* v0.2.14: keep RX7 free for the MCU */
        KwSleepMs (1);
    }

    d->CmdStuck++;
    if (d->StuckFirstMs == 0) {                   /* v0.2.10: when did the command ring first stop? */
        d->StuckFirstMs = ((ULONG)KwNowMs () - d->ConnT0) | 1u;
        d->StuckSta     = ((ULONG)d->StaState << 16) | (d->TxData & 0xFFFFu);
        KwKlog (d, 0x2Bu, Cid, d->TxData);        /* v0.2.19: first stall = a command */
        if (d->StaState != KW_STA_IDLE) {
            KwKlogSnap ();
        }
    }

    return FALSE;
}

static VOID KwDriverOwn (KW_DEV *d)
{
    ULONGLONG T0;
    ULONG     Lp;

    KwWr (d, KW_LPCTL, 1u << 1);                  /* HOST_CLR_OWN */
    T0 = KwNowMs ();
    Lp = KwRd (d, KW_LPCTL);
    while ((Lp & (1u << 2)) != 0) {
        if (KwNowMs () - T0 > 500) {
            d->Lpctl    = Lp;
            d->DrvOwnMs = 0xFFFFFFu;
            KwEv (d, EV_DRVOWN, 0xFFFFFFu);
            return;
        }

        KwSleepMs (1);
        Lp = KwRd (d, KW_LPCTL);
    }

    d->Lpctl    = Lp;
    d->DrvOwnMs = (ULONG)(KwNowMs () - T0);
}

/*
 * Wait for the CMD_RESULT (EID 0x01) whose CID matches. Frames and other events seen meanwhile are processed.
 * Returns status (0 = ok), 0xFE = no result, 0xFF = DMA did not take the command.
 */
static ULONG KwUniSet (KW_DEV *d, USHORT Cid, const UCHAR *Pl, ULONG PLen)
{
    ULONGLONG T0;
    UCHAR     Eid;

    d->WaitCid = Cid;                             /* v0.2.16: the pump keeps only this command's result */
    if (!KwSendUni (d, Cid, 0x07, Pl, PLen)) {
        d->WaitCid = 0;
        KwEv (d, EV_CMD, ((ULONG)Cid << 8) | 0xFFu);
        KwKlog (d, 0x26u, Cid, 0xFFu);
        return 0xFF;
    }

    T0 = KwNowMs ();
    while (KwNowMs () - T0 < 3000) {
        if (KwStopping () && (KwNowMs () - T0 >= 300)) {
            break;                                /* stopping: still give the firmware 300 ms (station teardown) */
        }

        if (KwDataPoll (d) != 0) {                /* v0.2.33: wake NetRxQueue immediately while waiting for UNI CMD_RESULT */
            KwRxNotifyIfNeeded ();
        }
        if (!KwEvtPoll (d)) {
            KwSleepMs (1);
            continue;
        }

        Eid = d->Evt[36];
        if (KwEvtIsFrame (d)) {
            KwHandleFrameEvt (d);
            continue;
        }

        if (Eid == 0x0B) {
            d->Sleep0B++;
            continue;
        }

        if ((Eid == 0x01) && (Le16 (d->Evt + 44) == Cid)) {
            ULONG St = Le32 (d->Evt + 48);
            d->WaitCid = 0;
            KwEv (d, EV_CMD, ((ULONG)Cid << 8) | (St & 0xFFu));
            return St;
        }

        if (KwStaEvent (d)) {
            continue;
        }

        d->OtherEvents++;
        KwEv (d, EV_EID, ((ULONG)Eid << 8) | 1u);
    }

    d->WaitCid = 0;
    d->CmdNoResult++;
    KwEv (d, EV_CMD, ((ULONG)Cid << 8) | 0xFEu);
    KwKlog (d, 0x27u, Cid, 0xFEu);
    return 0xFE;
}

/* ======================================================================== */
/*  802.11 frame parsing (same heuristic as the UEFI probe v0.20)           */
/* ======================================================================== */

/* RSSI guess: RXD group bytes +0x44/+0x45 look like per-chain RCPI (wifi17/18 dumps: 0x48 0x3C, 0x4F 0x66, 0x1B 0x1A);
   RSSI = RCPI / 2 - 110. Unverified - only used for the bar graph in Windows. */
static LONG KwRssiGuess (const UCHAR *B, ULONG Len)
{
    ULONG G;
    ULONG Off;
    ULONG R0;
    ULONG R1;

    /* v0.2: RXD v3 = 32 B + G4 16 + G1 16 + G2 16 + G3 16 (RxVector 8, RxInfo 4, RCPI 4) + G5 96 */
    if (Len < 0x40) {
        return -95;
    }

    G   = (Le32 (B + 4) >> 16) & 0x1Fu;
    Off = 32u + (((G & 8u) != 0) ? 16u : 0u) + (((G & 1u) != 0) ? 16u : 0u) + (((G & 2u) != 0) ? 16u : 0u);
    if (((G & 4u) == 0) || (Off + 16u > Len)) {
        return -95;
    }

    R0 = B[Off + 12];
    R1 = B[Off + 13];
    if ((R1 > R0) && (R1 < 0xF0u)) {
        R0 = R1;
    }

    if ((R0 == 0) || (R0 >= 0xF0u)) {
        return -95;
    }

    return (LONG)(R0 / 2u) - 110;
}

static VOID KwRxFrame (KW_DEV *d, const UCHAR *B, ULONG Len, ULONG Ring)
{
    ULONG  i;
    ULONG  k;
    ULONG  o;
    ULONG  BodyEnd;
    UCHAR  Ch;
    UCHAR  HtCh;
    UCHAR  SLen;
    KW_AP *A;

    if (Len > L_RXBUF) {
        Len = L_RXBUF;
    }

    for (i = 24; (i + 40 < Len) && (i < 220); i++) {
        if (((B[i] != 0x80) && (B[i] != 0x50)) || (B[i + 1] != 0x00)) {
            continue;
        }

        if ((B[i] == 0x80) && ((B[i + 4] & B[i + 5] & B[i + 6] & B[i + 7] & B[i + 8] & B[i + 9]) != 0xFF)) {
            continue;                             /* beacon: addr1 must be broadcast */
        }

        if ((B[i + 36] != 0) || (B[i + 37] > 32) || (i + 38 + B[i + 37] > Len)) {
            continue;
        }

        d->BcnOff = i | (d->ParseOff << 16);     /* v0.2 diag: heuristic header offset | RXD-parse offset << 16 */
        if ((d->StaState == KW_STA_CONNECTED) && (RtlCompareMemory (d->Bssid, B + i + 16, 6) == 6)) {
            d->LastBssRxMs = KwNowMs ();          /* v0.2.18: our AP's beacon */
        }

        if ((d->Conn5gBcnOn != 0) && (d->StaState == KW_STA_CONNECTING) && (B[i] == 0x80)) {
                                                  /* v0.2.35: is the radio really listening on the AP's 5 GHz channel? */
            ULONG q;
            UCHAR Bc = 0;

            for (q = i + 36; (q + 3 <= Len) && (q + 2u + B[q + 1] <= Len); q += 2u + B[q + 1]) {
                if ((B[q] == 3) && (B[q + 1] == 1)) {
                    Bc = B[q + 2];                /* DS parameter set */
                    break;
                }

                if ((B[q] == 61) && (B[q + 1] >= 1) && (Bc == 0)) {
                    Bc = B[q + 2];                /* HT operation primary channel (5 GHz APs often omit DS) */
                }
            }

            if (Bc > 14) {
                d->Conn5gBcnAny5++;
            }

            if (RtlCompareMemory (d->Bssid, B + i + 16, 6) == 6) {
                d->Conn5gBcn++;
                d->Conn5gBcnRssi = KwRssiGuess (B, Len);
            }
        }
        SLen    = B[i + 37];
        Ch      = 0;
        HtCh    = 0;
        BodyEnd = i + 36;                         /* end of the last complete IE (drops FCS / padding) */
        for (o = i + 36; o + 2 <= Len; o += 2u + B[o + 1]) {
            if (o + 2u + B[o + 1] > Len) {
                break;
            }

            BodyEnd = o + 2u + B[o + 1];
            if ((B[o] == 3) && (B[o + 1] == 1) && (Ch == 0)) {
                Ch = B[o + 2];
            }

            if ((B[o] == 61) && (B[o + 1] >= 1) && (HtCh == 0)) {
                HtCh = B[o + 2];
            }
        }

        if (Ch == 0) {
            Ch = HtCh;
        }

        KwLockAps ();
        A = NULL;
        for (k = 0; k < d->ApCount; k++) {
            if (RtlCompareMemory (d->Ap[k].Bssid, B + i + 16, 6) == 6) {
                A = &d->Ap[k];
                break;
            }
        }

        if (A == NULL) {
            if (d->ApCount >= KW_MAX_AP) {
                /* table full: reuse the oldest entry */
                ULONG Old = 0;
                for (k = 1; k < KW_MAX_AP; k++) {
                    if (d->Ap[k].LastSeenMs < d->Ap[Old].LastSeenMs) {
                        Old = k;
                    }
                }

                A = &d->Ap[Old];
            } else {
                A = &d->Ap[d->ApCount];
                d->ApCount++;
            }

            RtlZeroMemory (A, sizeof (*A));
            RtlCopyMemory (A->Bssid, B + i + 16, 6);
            d->ScanNew++;
            if (Ch > 14) {
                d->Ap5g++;
            }
        }

        A->Ch      = Ch;
        A->Band    = (UCHAR)((Ch > 14) ? 2 : 1); /* WDI_BAND_ID_5000 = 2, WDI_BAND_ID_2400 = 1 */
        A->SsidLen = SLen;
        for (k = 0; k < SLen; k++) {
            A->Ssid[k] = ((B[i + 38 + k] >= 0x20) && (B[i + 38 + k] < 0x7F)) ? (CHAR)B[i + 38 + k] : '?';
        }

        A->Ssid[SLen]  = 0;
        A->Frame       = B[i];
        A->Ring        = (UCHAR)Ring;
        A->Rssi        = KwRssiGuess (B, Len);
        A->LastSeenMs  = (ULONG)KwNowMs ();
        A->Seen++;
        A->BodyLen = (USHORT)(BodyEnd - (i + 24));
        if (A->BodyLen > KW6653_BODY_MAX) {
            A->BodyLen = KW6653_BODY_MAX;
        }

        RtlCopyMemory (A->Body, B + i + 24, A->BodyLen);
        KwUnlockAps ();
        return;
    }
}

/* ======================================================================== */
/*  NIC capability                                                          */
/* ======================================================================== */

static VOID KwNicCap (KW_DEV *d)
{
    static const UCHAR Pl[8] = { 0, 0, 0, 0, 3, 0, 4, 0 };   /* CHIP_CONFIG tag 3 NIC_CAPABILITY */
    ULONGLONG T0;
    ULONG     ELen;
    ULONG     o;
    USHORT    Tag;
    USHORT    TLen;
    UCHAR    *E;

    if (!KwSendUni (d, 0x0E, 0x02, Pl, sizeof (Pl))) {
        KwEv (d, EV_NICCAP, 0xFFu);
        return;
    }

    T0 = KwNowMs ();
    while (KwNowMs () - T0 < 3000) {
        if (KwStopping ()) {
            return;
        }

        if (KwDataPoll (d) != 0) {                /* v0.2.33: wake NetRxQueue immediately while waiting for UNI CMD_RESULT */
            KwRxNotifyIfNeeded ();
        }
        if (!KwEvtPoll (d)) {
            KwSleepMs (1);
            continue;
        }

        if (KwEvtIsFrame (d)) {
            KwHandleFrameEvt (d);
            continue;
        }

        if (d->Evt[36] == 0x0B) {
            d->Sleep0B++;
            continue;
        }

        if (d->Evt[36] != 0x43) {
            d->OtherEvents++;
            KwEv (d, EV_EID, ((ULONG)d->Evt[36] << 8) | 2u);
            continue;
        }

        E    = d->Evt + 32;
        ELen = Le16 (E);
        if ((ELen > d->EvtLen - 32) || (ELen < 0x10)) {
            ELen = d->EvtLen - 32;
        }

        d->NicCapTlvs = 0;
        for (o = 0x10; o + 4 <= ELen; o += TLen) {
            Tag  = Le16 (E + o);
            TLen = Le16 (E + o + 2);
            if ((TLen < 4) || (o + TLen > ELen)) {
                break;
            }

            d->NicCapTlvs++;
            if ((Tag == 7) && (TLen >= 10)) {
                RtlCopyMemory (d->FwMac, E + o + 4, 6);
                d->FwMacValid = 1;
            }

            if ((Tag == 20) && (TLen >= 8)) {
                d->AdieHw = Le32 (E + o + 4);
            }
        }

        KwEv (d, EV_NICCAP, d->NicCapTlvs);
        return;
    }

    KwEv (d, EV_NICCAP, 0xFEu);
}

/* ======================================================================== */
/*  scan (UNI SCAN_REQ, same payload as UEFI v0.20)                          */
/* ======================================================================== */

static const UCHAR gCh5[25] = {
    36, 40, 44, 48, 52, 56, 60, 64, 100, 104, 108, 112, 116, 120, 124, 128, 132, 136, 140, 144, 149, 153, 157, 161, 165
};

static ULONG KwBuildScan (KW_DEV *d, UCHAR *Pl, ULONG Max)
{
    UCHAR *p;
    ULONG  n;
    ULONG  k;

    RtlZeroMemory (Pl, Max);
    Pl[0] = ++d->ScanSeq;                         /* ucSeqNum (UEFI used 1) */
    Pl[1] = 0;                                    /* ucBssIndex */
    p     = Pl + 4;
    p[0]  = 1;  p[2] = 16;                        /* tag 1 SCAN_REQ, 16 B */
    p[4]  = 0;                                    /* passive */
    p[8]  = 110; p[10] = 110;                     /* min dwell, dwell (ms) */
    p    += 16;
    p[0]  = 10; p[2] = 8;                         /* tag 10 SSID: wildcard, 0 SSIDs */
    p[4]  = 1;
    p    += 8;
    p[0]  = 11; p[2] = 12;                        /* tag 11 BSSID (all zero) */
    p    += 12;
    n     = 13 + (ULONG)sizeof (gCh5);
    p[0]  = 12;                                   /* tag 12 CHANNEL */
    p[2]  = (UCHAR)(8 + n * 2);
    p[3]  = (UCHAR)((8 + n * 2) >> 8);
    p[4]  = 4;                                    /* SCAN_CHANNEL_SPECIFIED */
    p[5]  = (UCHAR)n;
    for (k = 0; k < 13; k++) {
        p[8 + k * 2]     = 1;                     /* BAND_2G4 */
        p[8 + k * 2 + 1] = (UCHAR)(k + 1);
    }

    for (k = 0; k < sizeof (gCh5); k++) {
        p[8 + (13 + k) * 2]     = 2;              /* BAND_5G */
        p[8 + (13 + k) * 2 + 1] = gCh5[k];
    }

    p    += 8 + n * 2;
    p[0]  = 13; p[2] = 8;                         /* tag 13 IE (none) */
    p    += 8;
    p[0]  = 14; p[2] = 12;                        /* tag 14 MISC */
    p    += 12;
    return (ULONG)(p - Pl);
}

static VOID KwScan (KW_DEV *d)
{
    UCHAR     Pl[256];
    ULONG     PLen;
    ULONG     St;
    ULONGLONG T0;
    BOOLEAN   Done;

    d->ScanNew = 0;
    PLen       = KwBuildScan (d, Pl, sizeof (Pl));
    T0         = KwNowMs ();
    St         = KwUniSet (d, 0x16, Pl, PLen);
    d->ScanStatus = St;
    Done       = FALSE;
    if (St == 0) {
        while (!Done && (KwNowMs () - T0 < 15000)) {
            if (KwStopping ()) {
                break;
            }

            KwDataPoll (d);
            if (!KwEvtPoll (d)) {
                KwSleepMs (1);
                continue;
            }

            if (KwEvtIsFrame (d)) {
                KwHandleFrameEvt (d);
                continue;
            }

            if (d->Evt[36] == 0x0B) {
                d->Sleep0B++;
                continue;
            }

            if (d->Evt[36] == 0x0E) {             /* SCAN_DONE: {seq, pad3} + tag 0 BASIC */
                Done = TRUE;
                if (d->EvtLen >= 44 + 4 + 12) {
                    d->ScanChans  = d->Evt[44 + 4 + 4];
                    d->ScanBcnCnt = Le32 (d->Evt + 44 + 4 + 8);
                }

                continue;
            }

            d->OtherEvents++;
            KwEv (d, EV_EID, ((ULONG)d->Evt[36] << 8) | 3u);
        }

        /* late frames */
        KwDataPoll (d);
    }

    d->Scans++;
    d->ScanDone = Done ? 1u : 0u;
    d->ScanMs   = (ULONG)(KwNowMs () - T0);
    KwEv (d, EV_SCAN, (d->ScanNew << 8) | d->ScanDone);
}

/* ======================================================================== */
/*  registry output                                                         */
/* ======================================================================== */

/* v0.2.1: WDI command / indication trace from the WiFiCx side (Kw6653Trace), published as Wdi00..Wdi31 */
#define KW_TRACE_N 32u
static volatile LONG    gTraceN;
static ULONG            gTraceMsg[KW_TRACE_N];
static ULONG            gTraceSt[KW_TRACE_N];
static ULONG            gTraceMs[KW_TRACE_N];

/* v0.2.1: "rsn <hex> wpa1 rsnx <hex>" of a beacon body (after the 12 fixed bytes) */
static VOID KwHexIe (WCHAR *S, ULONG Cch, const UCHAR *Body, ULONG BodyLen)
{
    static const char Hx[] = "0123456789abcdef";
    ULONG o = 12;
    ULONG w = 0;

    S[0] = 0;
    while ((o + 2 <= BodyLen) && (w + 8 < Cch)) {
        UCHAR Id = Body[o];
        UCHAR L  = Body[o + 1];
        const char *Tag = NULL;
        ULONG j;

        if (o + 2u + L > BodyLen) {
            break;
        }

        if (Id == 48) {
            Tag = "rsn ";
        } else if (Id == 244) {
            Tag = "rsnx ";
        } else if ((Id == 221) && (L >= 4) && (Body[o + 2] == 0x00) && (Body[o + 3] == 0x50) && (Body[o + 4] == 0xF2) && (Body[o + 5] == 1)) {
            Tag = "wpa1 ";
        }

        if (Tag != NULL) {
            for (j = 0; (Tag[j] != 0) && (w + 1 < Cch); j++) {
                S[w++] = (WCHAR)Tag[j];
            }

            for (j = 0; (j < L) && (j < 36u) && (w + 3 < Cch); j++) {
                S[w++] = (WCHAR)Hx[Body[o + 2 + j] >> 4];
                S[w++] = (WCHAR)Hx[Body[o + 2 + j] & 15];
            }

            if (w + 1 < Cch) {
                S[w++] = L' ';
            }
        }

        o += 2u + L;
    }

    if (w == 0) {
        const char *N = "open";
        for (; (*N != 0) && (w + 1 < Cch); N++) {
            S[w++] = (WCHAR)*N;
        }
    }

    S[w] = 0;
}

/* v0.2.30: decode MT6653 TXS 7-bit signed 0.5 dBm i1TxPwr (gen4m nicTxProcessTxDoneEvent) */
static LONG KwTxPwrHalf (ULONG Raw)
{
    ULONG V = Raw & 0x7Fu;
    return ((V & 0x40u) != 0) ? ((LONG)V - 128) : (LONG)V;
}

static VOID KwFmtHalfDbm (WCHAR *Buf, ULONG Cch, LONG Half)
{
    LONG Abs = (Half < 0) ? -Half : Half;
    KwPrintW (Buf, Cch, L"%s%d.%u", (Half < 0) ? L"-" : L"", Abs / 2, (ULONG)((ULONG)Abs & 1u) * 5u);
}

static VOID KwPublish (KW_DEV *d)
{
    WCHAR     Name[16];
    WCHAR     S[256];
    ULONG     k;
    ULONGLONG PubT0    = KwNowMs ();
    BOOLEAN   FullPub  = (BOOLEAN)((d->PubInitDone == 0) || (d->PubDeferOn == 0));

    d->PubCount++;
    KwRegBeginPublish ();
    KwRegDword (L"Version", KW_VERSION);
    KwRegDword (L"ModeUsed", d->Mode);
    KwRegDword (L"State", d->State);
    KwRegDword (L"Step", d->Step);
    KwRegDword (L"Err", d->Err);
    KwRegDword (L"GateMac0", d->GateMac0);
    KwRegDword (L"GatePhy0", d->GatePhy0);
    KwRegDword (L"GateCg", d->GateCg);
    KwRegDword (L"GateRst", d->GateRst);
    KwRegDword (L"GateLink", d->GateLink);
    KwRegDword (L"GateLtssm", d->GateLtssm);
    KwRegDword (L"Hcr", d->Hcr);
    KwRegDword (L"DmaPhys", (ULONG)d->DmaPhys);
    KwRegDword (L"KwhFlags", d->Kwh[30]);
    KwRegDword (L"KwhProbe", d->Kwh[3]);
    KwRegDword (L"KwhCrc", d->Kwh[63]);
    KwRegDword (L"KwhCrcCalc", d->KwhCrcCalc);
    KwRegDword (L"KwhAps", d->Kwh[34]);
    KwRegDword (L"KwhAp5g", d->Kwh[35]);
    KwRegDword (L"KwhHcr", d->Kwh[37]);
    KwRegDword (L"KwhCountry", d->Kwh[33]);
    KwRegDword (L"KwhSessions", d->Kwh[38]);
    KwRegDword (L"Lpctl", d->Lpctl);
    KwRegDword (L"DrvOwnMs", d->DrvOwnMs);
    KwRegDword (L"GloCfg", d->GloCfg);
    KwRegDword (L"T15Base", d->T15[0]);
    KwRegDword (L"T15Cidx", d->T15[2]);
    KwRegDword (L"T15Didx", d->T15[3]);
    KwRegDword (L"R7Base", d->R7[0]);
    KwRegDword (L"R7Cidx", d->R7[2]);
    KwRegDword (L"R7Didx", d->R7[3]);
    KwRegDword (L"Events", d->Events);
    KwRegDword (L"Sleep0B", d->Sleep0B);
    KwRegDword (L"Frames", d->Frames);
    KwRegDword (L"DataPkts", d->DataPkts);
    KwRegDword (L"OtherEvents", d->OtherEvents);
    KwRegDword (L"CmdSent", d->CmdSent);
    KwRegDword (L"CmdStuck", d->CmdStuck);
    KwRegDword (L"CmdNoResult", d->CmdNoResult);
    KwRegDword (L"NicCapTlvs", d->NicCapTlvs);
    KwRegDword (L"AdieHw", d->AdieHw);
    KwRegDword (L"Scans", d->Scans);
    KwRegDword (L"ScanDone", d->ScanDone);
    KwRegDword (L"ScanMs", d->ScanMs);
    KwRegDword (L"ScanChans", d->ScanChans);
    KwRegDword (L"ScanBcnCnt", d->ScanBcnCnt);
    KwRegDword (L"ScanStatus", d->ScanStatus);
    KwRegDword (L"ApCount", d->ApCount);
    KwRegDword (L"Ap5g", d->Ap5g);
    KwRegDword (L"Ticks", d->Ticks);
    KwRegDword (L"Snapshots", d->Snapshots);
    KwRegDword (L"ScanRequests", d->ScanRequests);
    KwRegDword (L"EvCount", d->EvCount);
    if (FullPub || (d->EvCount != d->PubLastEvN)) {
        for (k = 0; k < KW_EV_RING; k++) {
            ULONG Idx = (d->EvCount > KW_EV_RING) ? (d->EvCount - KW_EV_RING + k) : k;
            KwPrintW (Name, 16, L"Ev%02u", k);
            KwRegDword (Name, (Idx < d->EvCount) ? d->EvRing[Idx % KW_EV_RING] : 0);
        }
        d->PubLastEvN = d->EvCount;
    }

    if (d->FwMacValid) {
        KwPrintW (S, 160, L"%02x:%02x:%02x:%02x:%02x:%02x", d->FwMac[0], d->FwMac[1], d->FwMac[2], d->FwMac[3], d->FwMac[4], d->FwMac[5]);
        KwRegSz (L"FwMac", S);
    }

    {
        const UCHAR *M = (const UCHAR *)&d->Kwh[31];
        KwPrintW (S, 160, L"%02x:%02x:%02x:%02x:%02x:%02x", M[0], M[1], M[2], M[3], M[4], M[5]);
        KwRegSz (L"OwnMac", S);
    }

    /* v0.2: data path / station */
    KwRegDword (L"KwhVer", d->KwhVer);
    KwRegDword (L"KwhPhyAct", d->Kwh[48]);
    KwRegDword (L"KwhPhyCal", d->Kwh[49]);
    KwRegDword (L"KwhShdl", d->Kwh[50]);
    KwRegDword (L"KwhFwLogs", d->Kwh[51]);
    KwRegDword (L"Tx0N", d->Tx0N);
    KwRegDword (L"Rx4N", d->Rx4N);
    KwRegDword (L"HdrTrans", d->HdrTrans);
    KwRegDword (L"StaState", d->StaState);
    KwRegDword (L"StaCh", d->ApCh);
    KwRegDword (L"StaAid", d->Aid);
    KwRegDword (L"StaPsk", d->Psk);
    KwRegDword (L"StaRates", ((ULONG)d->BasicRates << 16) | d->OpRates);
    KwRegDword (L"Grant", d->Grant);
    KwRegDword (L"ConnTries", d->ConnTries);
    KwRegDword (L"ConnOk", d->ConnOk);
    KwRegDword (L"ConnLast", d->ConnFail);
    KwRegDword (L"AuthStatus", d->AuthStatus);
    KwRegDword (L"AssocStatus", d->AssocStatus);
    KwRegDword (L"Deauths", d->Deauths);
    KwRegDword (L"KeySets", d->KeySets);
    KwRegDword (L"KeyStatus", d->KeyStatus);
    KwRegDword (L"PtkGtk", ((ULONG)d->PtkSet << 4) | d->GtkSet);
    KwRegDword (L"TxData", d->TxData);
    KwRegDword (L"TxDrop", d->TxDrop);
    KwRegDword (L"TxFreeRpt", d->TxFreeRpt);
    KwRegDword (L"TxFreeIds", d->TxFreeIds);
    KwRegDword (L"Tx0Cidx", (d->Tx0N != 0) ? KwRd (d, KW_TXR (0) + 8) : 0);
    KwRegDword (L"Tx0Didx", (d->Tx0N != 0) ? KwRd (d, KW_TXR (0) + 12) : 0);
    KwRegDword (L"RxData", d->RxData);
    KwRegDword (L"RxTrans", d->RxTrans);
    KwRegDword (L"Rx80211", d->Rx80211);
    KwRegDword (L"RxDrop", d->RxDrop);
    KwRegDword (L"RxMgmt", d->RxMgmt);
    KwRegDword (L"RxOther", d->RxOther);
    KwRegDword (L"BcnOff", d->BcnOff);
    KwRegDword (L"LinkLoss", d->LinkLoss);
    KwRegDword (L"TxBmc", d->TxBmc);
    KwRegDword (L"TkipMicSwap", d->TkipMicSwap);
    KwRegDword (L"ConnHistN", d->ConnHistN);
    KwRegDword (L"MgmtTxMode", d->MgmtTxMode);
    KwRegDword (L"MgmtModeOk", d->MgmtModeOk);
    KwPrintW (S, 160, L"tx %u/%u/%u fail %u/%u/%u lastpid 0x%02x", d->MgmtTxCnt[0], d->MgmtTxCnt[1], d->MgmtTxCnt[2],
              d->MgmtTxFail[0], d->MgmtTxFail[1], d->MgmtTxFail[2], d->MgmtLastPid);
    KwRegSz (L"MgmtPaths", S);
    KwRegDword (L"TxsN", d->TxsN);
    KwRegDword (L"RxTxsPt0", d->RxTxsPt0);
    if (FullPub || (d->TxsN != d->PubLastTxsN)) {
        for (k = 0; k < 16u; k++) {
            ULONG Idx = (d->TxsN > 16u) ? (d->TxsN - 16u + k) : k;
            KwPrintW (Name, 16, L"Txs%u", k);
            if (Idx < d->TxsN) {
                const ULONG *X = d->Txs[Idx % 16u];
                if ((X[2] & 0x80000000u) != 0) {
                    WCHAR PwrS[16];
                    KwFmtHalfDbm (PwrS, 16, KwTxPwrHalf (X[2]));
                    KwPrintW (S, 160, L"src %u pid 0x%02x status %u count %u widx %u sn %u rate 0x%03x pwr %ls bw %u flg %x dly %u",
                              X[0] >> 28, (X[0] >> 16) & 0xFFu, (X[0] >> 8) & 0xFFu, X[0] & 0xFFu,
                              X[1] >> 24, (X[1] >> 12) & 0xFFFu, X[1] & 0xFFFu,
                              PwrS, (X[2] >> 8) & 0xFu, (X[2] >> 12) & 0xFu, (X[2] >> 16) & 0x7FFFu);
                } else {
                    KwPrintW (S, 160, L"src %u pid 0x%02x status %u count %u widx %u sn %u rate 0x%03x",
                              X[0] >> 28, (X[0] >> 16) & 0xFFu, (X[0] >> 8) & 0xFFu, X[0] & 0xFFu,
                              X[1] >> 24, (X[1] >> 12) & 0xFFFu, X[1] & 0xFFFu);
                }
            } else {
                S[0] = 0;
            }

            KwRegSz (Name, S);
        }
        d->PubLastTxsN = d->TxsN;
    }

    KwRegDword (L"RxMgmtAny", d->RxMgmtAny);
    KwRegDword (L"AssocMs", d->AssocMs);
    KwRegDword (L"RxEapol", d->RxEapol);
    KwRegDword (L"TxEapol", d->TxEapol);
    KwRegDword (L"RxqPops", d->RxqPops);
    KwRegDword (L"RxFormat", d->RxFmt);
    KwPrintW (S, 160, L"from80211 %u from8023 %u bad %u", d->TxFrom80211, d->TxFrom8023, d->TxBadFmt);
    KwRegSz (L"TxFormat", S);
    KwRegDword (L"EapolFixedRate", d->EapolRate);
    KwPrintW (S, 160, L"ok %u lifetime %u rts %u noack %u aging %u flush %u s6 %u other %u last 0x%04x", d->EapolTxs[0],
              d->EapolTxs[1], d->EapolTxs[2], d->EapolTxs[3], d->EapolTxs[4], d->EapolTxs[5], d->EapolTxs[6], d->EapolTxs[7],
              d->EapolLastSt);
    KwRegSz (L"EapolTxs", S);
    KwRegDword (L"EapolTxMode", d->EapolTxMode);
    KwRegDword (L"EapolModeOk", d->EapolModeOk);
    KwPrintW (S, 160, L"sent %u/%u/%u ack %u/%u/%u nak %u/%u/%u pendrop %u", d->EapolSent[0], d->EapolSent[1], d->EapolSent[2],
              d->EapolAck[0], d->EapolAck[1], d->EapolAck[2], d->EapolNak[0], d->EapolNak[1], d->EapolNak[2], d->EapolPendDrop);
    KwRegSz (L"EapolPaths", S);
    KwPrintW (S, 160, L"stat %u/%u/%u/%u eapol %u/%u/%u/%u cntmax %u last 0x%08x rpt %u ids %u", d->FreeStat[0], d->FreeStat[1], d->FreeStat[2],
              d->FreeStat[3], d->FreeEapol[0], d->FreeEapol[1], d->FreeEapol[2], d->FreeEapol[3], d->FreeCntMax, d->FreeHdrLast,
              d->TxFreeRpt, d->TxFreeIds);
    KwRegSz (L"TxFreeStat", S);
    KwRegDword (L"CfgTx0Dw6", d->Dw6Extra);
    KwRegDword (L"CfgHdrTrans", d->StaHdrTrans);
    KwRegDword (L"CfgDataTx", d->DataTxMode);
    KwRegDword (L"CfgDataFixRate", d->DataFixRate);
    KwRegDword (L"CfgMcuInflight", d->McuInflightMax);
    KwRegDword (L"CfgScanConnected", d->ScanWhileConn);
    KwRegDword (L"Cfg5G", d->Allow5G);
    KwPrintW (S, 256, L"scanskip %u hidden5g %u quiesce %u ms left %u", d->ScanSkipConn, d->Hidden5G, d->QuiesceMs, d->QuiesceLeft);
    KwRegSz (L"ConnGuard", S);
    KwRegDword (L"CfgLossQuiesce", d->LossQuiesce);   /* v0.2.14 */
    KwRegDword (L"CfgEvtPump", d->EvtPumpOn);
    KwPrintW (S, 256, L"runs %u evts %u stashed %u full %u dropwait %u late %u", d->PumpRuns, d->PumpEvts, d->PumpStashed, d->PumpFull, d->DropQuiesce, d->PumpLateRes);
    KwRegSz (L"EvtPump", S);
    KwPrintW (S, 256, L"n %u last %x reason %u at %u log %x %x %x %x", d->DeauthLogN, d->DeauthReason >> 16, d->DeauthReason & 0xFFFFu,
              d->DeauthMs, d->DeauthLog[0], d->DeauthLog[1], d->DeauthLog[2], d->DeauthLog[3]);
    KwRegSz (L"DeauthWhy", S);
    KwPrintW (S, 256, L"ch %u band %u dbdc %u status %u ms %u", d->GrantInfo & 0xFFu, (d->GrantInfo >> 8) & 0xFFu,
              (d->GrantInfo >> 16) & 0xFFu, d->GrantInfo >> 24, d->GrantMs);
    KwRegSz (L"GrantInfo", S);
    KwRegDword (L"CfgKeyDrain", d->KeyDrainOn);   /* v0.2.15 */
    KwPrintW (S, 256, L"drains %u rekeys %u last %u ms sent %u left %u", d->KeyDrains, d->Rekeys, d->KeyDrainMs, d->KeyDrainSent, d->KeyDrainLeft);
    KwRegSz (L"KeyDrain", S);
    KwRegDword (L"CfgBcnFilterMs", d->BcnFilterMs);   /* v0.2.18 */
    KwPrintW (S, 256, L"events %u ignored %u last reason %u reasons %x age %u ms", d->BcnTo, d->BcnToIgnored, d->BcnToReason, d->BcnToReasons, d->BcnToAge);
    KwRegSz (L"BcnTimeout", S);
    KwRegDword (L"CfgAltProbe", d->ProbeOn);      /* v0.2.20: TX0 probes, per kind: sent sendfail txs(ok/nak) last-txs free(stat0/1/2/3) last-free */
    {
        static const WCHAR *Pn[KW_PROBE_N] = { L"ProbeNullAltx", L"ProbeNullAc", L"ProbeProtAltx", L"ProbeProtAc",
                                               L"ProbeMgmtAltx", L"ProbeNullBypass" };   /* v0.2.21: + 4, 5 */
        ULONG q;

        for (q = 0; q < KW_PROBE_N; q++) {
            KwPrintW (S, 256, L"sent %u fail %u txs ok %u nak %u other %u last %06x free %u/%u/%u/%u last %08x", d->ProbeTx[q], d->ProbeSendFail[q],
                      d->ProbeTxs[q][0], d->ProbeTxs[q][3], d->ProbeTxs[q][1] + d->ProbeTxs[q][2] + d->ProbeTxs[q][4] + d->ProbeTxs[q][5] + d->ProbeTxs[q][6] + d->ProbeTxs[q][7],
                      d->ProbeTxsLast[q], d->ProbeFree[q][0], d->ProbeFree[q][1], d->ProbeFree[q][2], d->ProbeFree[q][3], d->ProbeFreeLast[q]);
            KwRegSz (Pn[q], S);
        }
    }
    KwRegDword (L"CfgConnState", d->ConnStateMode);   /* v0.2.21 */
    KwRegDword (L"CfgTx0Promote", d->PromoteOn);
    KwRegDword (L"CfgTx0AutoRate", d->Tx0AutoRate);
    KwRegDword (L"CfgTx0TxdFix", d->TxdFix);          /* v0.2.22 */
    KwRegDword (L"CfgTx0Q", d->Tx0Q);
    KwRegDword (L"CfgTx0TxsEvery", d->Tx0TxsEvery);   /* v0.2.23 */
    KwRegDword (L"CfgTx0Demote", d->Tx0DemoteOn);
    KwRegDword (L"CfgTx0Direct", d->Tx0Direct);       /* v0.2.24 */
    KwRegDword (L"CfgFastPoll", d->FastPoll);
    KwRegDword (L"CfgHt", d->HtEnable);
    KwRegDword (L"CfgMaxBw", d->MaxBw);
    KwRegDword (L"CfgMaxNss", d->MaxNss);
    KwRegDword (L"CfgBaOffload", d->BaOffload);
    KwRegDword (L"CfgTx0TxsMs", d->Tx0TxsMs);         /* v0.2.25 */
    KwRegDword (L"CfgRxReorder", d->RxReorderOn);
    KwRegDword (L"CfgRxBaToMs", d->RxBaToMs);
    KwRegDword (L"Cfg5gPreBss", d->PreBss5g);
    KwRegDword (L"CfgMbmc", d->MbmcMode);             /* v0.2.35 */
    KwRegDword (L"CfgTx0Retry", d->Tx0Retry);         /* v0.2.26 */
    KwRegDword (L"CfgEdca", d->EdcaOn);
    KwRegDword (L"CfgRxBaWin", d->RxBaWin);
    KwRegDword (L"CfgBandPref", d->BandPref);
    KwRegDword (L"CfgTx0Ac", d->Tx0Ac);               /* v0.2.27 */
    KwRegDword (L"CfgTx8023", d->Tx8023On);
    KwRegDword (L"CfgMibDiag", d->MibDiagOn);
    KwRegDword (L"CfgFastTail", d->FastTail);
    KwRegDword (L"CfgRxBaAmsdu", d->RxBaAmsduOn);     /* v0.2.28 */
    KwRegDword (L"CfgTxBatch", d->TxBatchOn);
    KwRegDword (L"CfgRxBatch", d->RxBatchOn);
    KwRegDword (L"CfgTxWake", d->TxWakeOn);
    KwRegDword (L"CfgPollUs", d->PollUs);
    KwRegDword (L"CfgAmpduSpace", d->AmpduSpace);
    KwRegDword (L"CfgRtsPolicy", d->RtsPolicy);       /* v0.2.29 */
    KwRegDword (L"CfgTxAmsdu", d->TxAmsduOn);
    KwRegDword (L"CfgPwrDiag", d->PwrDiagOn);
    KwRegDword (L"CfgRxBatchThr", d->RxBatchThr);     /* v0.2.30/32 */
    KwRegDword (L"CfgPubDefer", d->PubDeferOn);       /* v0.2.31 */
    KwRegDword (L"CfgWorkerPrio", d->WorkerPrio);     /* v0.2.32..34 */
    KwRegDword (L"CfgPmCam", d->PmCamOn);             /* v0.2.34 */
    KwRegDword (L"CfgTxWakeThr", d->TxWakeThr);       /* v0.2.34 */
    KwPrintW (S, 256, L"evts %u last %08x fwlog %u lp %u/%08x pm %x ap %04x/%02x/%02x",
              d->ThermalEvts, d->ThermalLast, d->FwLogEvts, d->LpAbsEvts, d->LpLast,
              d->PmCamSt, (ULONG)d->ApHtCap, (ULONG)d->ApHtOp1, (ULONG)d->ApCapFlags);
    KwRegSz (L"ThermalDiag", S);
    KwRegDword (L"TlogN", d->TlogN);
    if (FullPub || (d->TlogN != d->PubLastTlogN)) {
        ULONG i0 = (d->TlogN > KW_TLOG_N) ? (d->TlogN - KW_TLOG_N) : 0u;

        for (k = 0; k < KW_TLOG_N; k++) {
            KwPrintW (Name, 16, L"Tlog%02u", k);
            if (i0 + k < d->TlogN) {
                const KW_TLOG_ENTRY *E = &d->Tlog[(i0 + k) % KW_TLOG_N];
                WCHAR                PwrS[16];

                if ((E->Ext & 0x80000000u) != 0) {
                    KwFmtHalfDbm (PwrS, 16, KwTxPwrHalf (E->Ext));
                } else {
                    KwPrintW (PwrS, 16, L"na");
                }

                KwPrintW (S, 256, L"t %u tx %u rx %u rfull %u slide %u dup %u oor %u rxqm %u rate %03x pwr %ls",
                          E->Sec, E->Tx, E->Rx, E->Rfull, E->Slide, E->Dup, E->Oor, E->RxqMax, E->Rate, PwrS);
            } else {
                S[0] = 0;
            }

            KwRegSz (Name, S);
        }
        d->PubLastTlogN = d->TlogN;
    }
    KwPrintW (S, 256, L"calls %u pkts %u max %u txdb %u rxdb %u wake %u rx4max %u r7ilv %u pub %u/%u/%u hwm %u ln %u",
              d->TxBatchCalls, d->TxBatchPkts, d->TxBatchMax, d->TxBatchDoorbells, d->RxBatchDoorbells, d->WakePulses,
              d->Rx4Max, d->Rx7Interleaves, d->PubMaxMs, d->PubDeferred, d->PubCount, d->TxWakeHwm, d->RxLateNotifies);
    KwRegSz (L"BatchDiag", S);
    KwPrintW (S, 256, L"sent %u fail %u txs ok %u nak %u other %u last %06x free %u/%u/%u/%u last %08x act %u blk %u tx %u amsdu %u dem %u ferr %u",
              d->Probe8023Sent, d->Probe8023Fail, d->Probe8023Txs[0], d->Probe8023Txs[3],
              d->Probe8023Txs[1] + d->Probe8023Txs[2] + d->Probe8023Txs[4] + d->Probe8023Txs[5] + d->Probe8023Txs[6] + d->Probe8023Txs[7],
              d->Probe8023TxsLast, d->Probe8023Free[0], d->Probe8023Free[1], d->Probe8023Free[2], d->Probe8023Free[3],
              d->Probe8023FreeLast, d->Tx8023Active, d->Tx8023Blocked, d->Tx8023Sent, d->TxAmsduSent, d->Tx8023Demotes, d->Tx8023FreeErr);
    KwRegSz (L"Probe8023", S);
    KwPrintW (S, 256, L"st %x eid %x q %u ampdu %u mpdu %u ack %u r %u/%u/%u/%u/%u",
              d->MibSt, d->MibEid, d->MibQueries, d->MibAmpdu, d->MibMpdu, d->MibMpduAck,
              d->MibRange[0], d->MibRange[1], d->MibRange[2], d->MibRange[3], d->MibRange[4]);
    KwRegSz (L"MibDiag", S);
    KwPrintW (S, 256, L"crc %u oor %u rmpdu %u rampdu %u rts %u rtsr %u bamiss %u ackf %u retry %u",
              d->MibRxCrc, d->MibRxOor, d->MibRxMpdu, d->MibRxAmpdu,
              d->MibRtsTx, d->MibRtsRetry, d->MibBaMiss, d->MibAckFail, d->MibFrmRetry);
    KwRegSz (L"MibRxDiag", S);
    KwPrintW (S, 256, L"st %x eid %x band %u dbdc %u he %u cck %d ofdm %d/%d ht %d/%d max %d min %d",
              d->PwrSt, d->PwrEid, d->PwrBand, d->PwrDbdc, d->PwrIsHe,
              d->PwrCck0, d->PwrOfdm0, d->PwrOfdm7, d->PwrHt0, d->PwrHt7, d->PwrMax, d->PwrMin);
    KwRegSz (L"PwrDiag", S);
    {
        WCHAR PwrS[16];
        if ((d->LastTxsExt & 0x80000000u) != 0) {
            KwFmtHalfDbm (PwrS, 16, KwTxPwrHalf (d->LastTxsExt));
        } else {
            KwPrintW (PwrS, 16, L"na");
        }

        KwPrintW (S, 256, L"phy %u bw %u nss %u qos %u ba %u band %u s1 %u sco %u dir %u fb %u fp %u rxqm %u rate %03x htst %x edca %x rfull %u pwr %ls flg %x",
                  (d->StaVht != 0) ? 2u : ((d->StaHt != 0) ? 1u : 0u),
                  (d->StaBw == 2u) ? 80u : ((d->StaBw == 1u) ? 40u : 20u),
                  (d->StaNss != 0) ? (ULONG)d->StaNss : 1u,
                  (ULONG)d->StaQos, d->BaOffload, (ULONG)d->HwBandIdx, (ULONG)d->StaS1, (ULONG)d->StaSco,
                  d->Tx0DirectSent, d->Tx0DirectFallback, d->FastPolls, d->RxqMax, d->LastTxsRate, d->HtCmdSt,
                  d->EdcaSt, d->Tx0RingFull, PwrS, (d->LastTxsExt >> 12) & 0xFu);
        KwRegSz (L"SpeedDiag", S);
    }
    {
        ULONG ActMask = 0;
        ULONG t;

        if (gRxBa != NULL) {
            for (t = 0; t < 8u; t++) {
                if (gRxBa->Tid[t].Active != 0) {
                    ActMask |= 1u << t;
                }
            }
        }

        KwPrintW (S, 256, L"act %02x win %u hold %u add %u del %u txba %u txbm %02x txw %u txa %x in %u reord %u dup %u to %u slide %u fwdrp %u bar %u amsdu %u nqos %u frag %u",
                  ActMask, d->RxBaLastWin, d->RxBaBuffered, d->RxBaAdd, d->RxBaDel, d->RxBaTxAdd,
                  (ULONG)d->TxBaMap, (ULONG)d->TxBaWin, (ULONG)d->TxBaAct,
                  d->RxBaInOrder, d->RxBaReord, d->RxBaDup, d->RxBaTimeout, d->RxBaSlide, d->RxBaFwDrop, d->RxBaBar,
                  d->RxBaAmsdu, d->RxBaNonQos, d->RxBaFrag);
        KwRegSz (L"RxBaDiag", S);
        KwPrintW (S, 256, L"tot %u retry %u noretry %u old %u slot %u s %u tid %u sn %u win %u diff %u fc %04x seq %04x len %u et %04x dw %08x %08x %08x %08x",
                  d->RxBaDup, d->RxBaDupRetry, d->RxBaDupNoRetry, d->RxBaDupOld, d->RxBaDupSlot, d->DupSampleCnt,
                  d->DupTid, d->DupSn, d->DupWin, d->DupDiff, d->DupFc, d->DupSeq, d->DupLen, d->DupEt,
                  d->DupDw[0], d->DupDw[1], d->DupDw[2], d->DupDw[3]);
        KwRegSz (L"DupDiag", S);
    }
    {
        WCHAR Pwr5S[16];
        if ((d->Conn5gTxsPwr & 0x80000000u) != 0) {
            KwFmtHalfDbm (Pwr5S, 16, KwTxPwrHalf (d->Conn5gTxsPwr));
        } else {
            KwPrintW (Pwr5S, 16, L"na");
        }

        KwPrintW (S, 256, L"try %u ok %u ch %u g %08x bss %x sta %x auth %x win %u rx %u pwr %ls txs %08x %08x %08x %08x %08x %08x",
                  d->Conn5gTries, d->Conn5gOk, d->Conn5gCh, d->Conn5gGrant, d->Conn5gPreBssSt, d->Conn5gSta1St,
                  d->Conn5gAuthRes, d->Conn5gWinTry, d->Conn5gRxAny, Pwr5S,
                  d->Conn5gTxs[0], d->Conn5gTxs[1], d->Conn5gTxs[2], d->Conn5gTxs[3], d->Conn5gTxs[4], d->Conn5gTxs[5]);
        KwRegSz (L"Conn5gDiag", S);
        KwPrintW (S, 256, L"mbmc mode %u sent %u st %x evts %u bad %u last %08x | at5g %x | bcn %u rssi %d any5g %u | fwlog %u",
                  d->MbmcMode, d->MbmcSent, d->MbmcSt, d->MbmcEvts, d->MbmcBadEvts, d->MbmcLast, d->Conn5gMbmc,
                  d->Conn5gBcn, d->Conn5gBcnRssi, d->Conn5gBcnAny5, d->Fw5gN);
        KwRegSz (L"Conn5gDiag2", S);       /* v0.2.35 */
        {
            ULONG q;
            WCHAR Nm[8];

            for (q = 0; q < KW_FW5G_N; q++) {    /* all 24, so lines of an older session never linger */
                KwPrintW (Nm, 8, L"Fw5g%02u", q);
                if (q < d->Fw5gN) {
                    KwPrintW (S, 256, L"%S", gFw5g[q]);
                } else {
                    S[0] = 0;
                }
                KwRegSz (Nm, S);
            }
        }
    }
    KwPrintW (S, 256, L"pt %u/%u/%u/%u/%u/%u/%u/%u free %u short %u multi2d %u",
              d->Rx7Pt[0], d->Rx7Pt[1], d->Rx7Pt[2], d->Rx7Pt[3], d->Rx7Pt[4], d->Rx7Pt[5], d->Rx7Pt[6], d->Rx7Pt[7],
              d->Rx7FreeRpt, d->Rx7Short, d->Rx7Multi2d);
    KwRegSz (L"Rx7Diag", S);
    KwPrintW (S, 256, L"mode %u sent %u secure-updates %u status %x noptk-drops %u", d->ConnStateMode, d->ConnStateSent, d->ConnSecureN,
              d->ConnSecureSt, d->NoPtkDrops);
    KwRegSz (L"ConnState", S);
    KwPrintW (S, 256, L"datamode %u q %u flags %x stage %u blocked %u promotes %u kind %u stagedowns %u demotes %u why %x win %u/%u/%u run %u lost %u txsreq %u up %u",
              (d->DataModeOk != 0) ? (d->DataModeOk - 1u) : 99u, d->Tx0Q, d->Tx0Flags, d->Tx0Stage, d->Tx0Blocked, d->Tx0Promotes,
              d->Tx0PromKind, d->Tx0StageDowns, d->Tx0Demotes, d->Tx0LastWhy, d->WinSent, d->WinAck, d->WinNak, d->NakRun,
              d->DataTxsLost - d->WinLost0, d->DataTxsReq, d->Tx0StageUps);
    KwRegSz (L"Tx0Data", S);
    {                                             /* v0.2.16: key / EAPOL timeline, oldest first */
        ULONG N = (ULONG)gKlogN, j, i0 = (N > KW_KLOG_N) ? (N - KW_KLOG_N) : 0u;
        WCHAR Nm[8];

        KwRegDword (L"KlogNow", (ULONG)(KwNowMs () - gKlogT0));
        KwRegDword (L"KlogKeys", (ULONG)gKlogKeys);
        KwRegDword (L"KlogN", N);
        for (j = 0; j < KW_KLOG_N; j++) {
            ULONG i = (i0 + j) % KW_KLOG_N;

            KwPrintW (Nm, 8, L"Klog%02u", j);
            if (i0 + j < N) {
                KwPrintW (S, 256, L"t %u k %02x a %x b %x tx %u nl %u", gKlogT[i], gKlogK[i], gKlogA[i], gKlogB[i], gKlogTx[i], gKlogNl[i]);
            } else {
                S[0] = 0;
            }

            KwRegSz (Nm, S);
        }

        KwRegDword (L"SKlogN", gSklogN);          /* v0.2.19: snapshot at the first TX15 stall (0 = none) */
        if (FullPub || (gSklogN != d->PubLastSklogN)) {
            for (j = 0; j < KW_KLOG_N; j++) {
                ULONG i0s = (gSklogN > KW_KLOG_N) ? (gSklogN - KW_KLOG_N) : 0u;
                ULONG i   = (i0s + j) % KW_KLOG_N;

                KwPrintW (Nm, 8, L"SKlog%02u", j);
                if ((gSklogN != 0) && (i0s + j < gSklogN)) {
                    KwPrintW (S, 256, L"t %u k %02x a %x b %x tx %u nl %u", gSklogT[i], gSklogK[i], gSklogA[i], gSklogB[i], gSklogTx[i], gSklogNl[i]);
                } else {
                    S[0] = 0;
                }

                KwRegSz (Nm, S);
            }
            d->PubLastSklogN = gSklogN;
        }

        KwPrintW (S, 256, L"n %u len %u %02x%02x%02x%02x %02x%02x%02x%02x %02x%02x%02x%02x %02x%02x%02x%02x %02x%02x%02x%02x %02x%02x%02x%02x", gDelKeysN, gDelTlvLen,
                  gDelTlv[0], gDelTlv[1], gDelTlv[2], gDelTlv[3], gDelTlv[4], gDelTlv[5], gDelTlv[6], gDelTlv[7],
                  gDelTlv[8], gDelTlv[9], gDelTlv[10], gDelTlv[11], gDelTlv[12], gDelTlv[13], gDelTlv[14], gDelTlv[15],
                  gDelTlv[16], gDelTlv[17], gDelTlv[18], gDelTlv[19], gDelTlv[20], gDelTlv[21], gDelTlv[22], gDelTlv[23]);
        KwRegSz (L"DelKeyTlv", S);
    }
    KwPrintW (S, 256, L"mode %u ok %u sent %u/%u/%u ack %u/%u/%u nak %u/%u/%u qdrop %u fail %u last 0x%04x fly %u/%u lost %u bad %x",
              KwDataMode (d), d->DataModeOk, d->DataSent[0], d->DataSent[1], d->DataSent[2], d->DataAck[0], d->DataAck[1],
              d->DataAck[2], d->DataNak[0], d->DataNak[1], d->DataNak[2], d->DataQDrop, d->DataSendFail, d->DataLastSt,
              d->DataInFlight[1], d->DataInFlight[2], d->DataTxsLost, d->DataBad);
    KwRegSz (L"DataPaths", S);
    KwRegDword (L"RxIvFix", d->RxIvFix);
    KwRegDword (L"StuckFirstMs", d->StuckFirstMs);
    KwRegDword (L"StuckSta", d->StuckSta);
    /* v0.2.10: one-line summary of this driver session; the next driver start keeps it as PrevSess1 (then PrevSess2) */
    KwPrintW (S, 256, L"v%x ticks %u conn %u/%u keys %u/%x tx %u fs %u/%u/%u cm %u rx %u eap %u/%u data %u ok %u ack %u/%u nak %u/%u cmd %u stuck %u@%u sta %x ll %x dr %x pump %u/%u rk %u/%u bto %u/%u cs %u t0 %u/%u/%u tf %u r7f %u ht %u/%u dir %u m8 %u/%u",
              KW_VERSION & 0xFFFFu, d->Ticks, d->ConnTries, d->ConnOk, d->KeySets, (d->PtkSet << 4) | d->GtkSet, d->TxData,
              d->FreeStat[0], d->FreeStat[1], d->FreeStat[2], d->FreeCntMax, d->RxData, d->EapolModeOk, d->TxEapol,
              KwDataMode (d), d->DataModeOk, d->DataAck[1], d->DataAck[2], d->DataNak[1], d->DataNak[2],
              d->CmdSent, d->CmdStuck, d->StuckFirstMs, d->StuckSta, d->LinkLoss, d->DeauthReason, d->PumpRuns, d->PumpEvts, d->Rekeys, d->KeyDrainLeft, d->BcnTo, d->BcnToIgnored,
              d->ConnStateSent, d->Tx0Promotes, d->Tx0StageDowns, d->Tx0Demotes, d->TxdFix, d->Rx7FreeRpt,
              (d->StaVht != 0) ? 2u : ((d->StaHt != 0) ? 1u : 0u), (d->StaBw == 2u) ? 80u : ((d->StaBw == 1u) ? 40u : 20u), d->Tx0DirectSent,
              d->Tx8023Active, d->Tx8023Sent);
    KwRegSz (L"Sess", S);
    KwPrintW (S, 160, L"notconn %u addr %u short %u nollc %u qfull %u", d->RxDropWhy[0], d->RxDropWhy[1], d->RxDropWhy[2],
              d->RxDropWhy[3], d->RxDropWhy[4]);
    KwRegSz (L"RxDropWhy", S);
    KwPrintW (S, 160, L"tx mode %d adv %d pkts %d ok %d drop %d / rx mode %d adv %d pkts %d arm %d notify %d",
              gQStat[0], gQStat[1], gQStat[2], gQStat[3], gQStat[4], gQStat[8], gQStat[9], gQStat[10], gQStat[11], gQStat[12]);
    KwRegSz (L"Queues", S);
    KwRegDword (L"FlogN", (ULONG)gFlogN);
    if (FullPub || ((ULONG)gFlogN != d->PubLastFlogN)) {
        for (k = 0; k < KW_FLOG_N; k++) {
            ULONG N   = (ULONG)gFlogN;
            ULONG Idx = (N > KW_FLOG_N) ? (N - KW_FLOG_N + k) : k;
            KwPrintW (Name, 16, L"Flog%02u", k);
            if (Idx < N) {
                ULONG j = Idx % KW_FLOG_N;
                KwPrintW (S, 160, L"t %d kind %02x len %u et/info %08x x %08x", (LONG)gFlogA[j], gFlogB[j] >> 24,
                          gFlogB[j] & 0xFFFFFFu, gFlogC[j], gFlogD[j]);
            } else {
                S[0] = 0;
            }

            KwRegSz (Name, S);
        }
        d->PubLastFlogN = (ULONG)gFlogN;
    }
    KwRegDword (L"RxMgmtSub", d->RxMgmtSub);
    {
        const UCHAR *H = d->MgmtLastHdr;
        KwPrintW (S, 160, L"fc %02x%02x a1 %02x:%02x:%02x:%02x:%02x:%02x a2 %02x:%02x:%02x:%02x:%02x:%02x a3 %02x:%02x:%02x:%02x:%02x:%02x",
                  H[0], H[1], H[4], H[5], H[6], H[7], H[8], H[9], H[10], H[11], H[12], H[13], H[14], H[15],
                  H[16], H[17], H[18], H[19], H[20], H[21]);
        KwRegSz (L"MgmtLast", S);
    }
    if (FullPub || (d->ConnHistN != d->PubLastConnN)) {
        for (k = 0; k < 8u; k++) {
            ULONG Idx = (d->ConnHistN > 8u) ? (d->ConnHistN - 8u + k) : k;
            KwPrintW (Name, 16, L"Conn%u", k);
            if (Idx < d->ConnHistN) {
                const UCHAR *B = d->ConnHistBssid[Idx % 8u];
                KwPrintW (S, 160, L"%02x:%02x:%02x:%02x:%02x:%02x psk %u group %u -> result %u status %u",
                          B[0], B[1], B[2], B[3], B[4], B[5], (d->ConnHistGroup[Idx % 8u] >> 7) & 1u,
                          d->ConnHistGroup[Idx % 8u] & 0x7Fu, d->ConnHistRes[Idx % 8u] & 0xFFFFu, d->ConnHistRes[Idx % 8u] >> 16);
            } else {
                S[0] = 0;
            }

            KwRegSz (Name, S);
        }
        d->PubLastConnN = d->ConnHistN;
    }
    for (k = 0; k < 4; k++) {
        KwPrintW (Name, 16, L"LastRxd%u", k);
        KwRegDword (Name, d->LastRxd[k]);
    }

    if (FullPub || (d->StaCmdN != d->PubLastStaN)) {
        for (k = 0; k < 16; k++) {
            ULONG Idx = (d->StaCmdN > 16u) ? (d->StaCmdN - 16u + k) : k;
            KwPrintW (Name, 16, L"Sta%02u", k);
            KwRegDword (Name, (Idx < d->StaCmdN) ? d->StaCmd[Idx % 16u] : 0);
        }
        d->PubLastStaN = d->StaCmdN;
    }

    KwPrintW (S, 160, L"%02x:%02x:%02x:%02x:%02x:%02x", d->Bssid[0], d->Bssid[1], d->Bssid[2], d->Bssid[3], d->Bssid[4], d->Bssid[5]);
    KwRegSz (L"StaBssid", S);

    KwRegDword (L"WdiN", (ULONG)gTraceN);
    if (FullPub || ((ULONG)gTraceN != d->PubLastWdiN)) {
        for (k = 0; k < KW_TRACE_N; k++) {
            ULONG n   = (ULONG)gTraceN;
            ULONG Idx = (n > KW_TRACE_N) ? (n - KW_TRACE_N + k) : k;
            KwPrintW (Name, 16, L"Wdi%02u", k);
            if (Idx < n) {
                ULONG m = gTraceMsg[Idx % KW_TRACE_N];
                KwPrintW (S, 160, L"%S 0x%04x st 0x%08x t %u", (m & 0x80000000u) ? "ind" : "cmd", m & 0xFFFFu,
                          gTraceSt[Idx % KW_TRACE_N], gTraceMs[Idx % KW_TRACE_N]);
            } else {
                S[0] = 0;
            }

            KwRegSz (Name, S);
        }
        d->PubLastWdiN = (ULONG)gTraceN;
    }

    if (FullPub || (d->ApCount != d->PubLastApN) || (d->StaState != KW_STA_CONNECTED) || ((d->PubApCycle % 3u) == 0)) {
        for (k = 0; (k < d->ApCount) && (k < 32u); k++) {
            KW_AP *A = &d->Ap[k];
            KwHexIe (S, 160, A->Body, A->BodyLen);     /* v0.2.1: security IEs of this AP */
            KwPrintW (Name, 16, L"ApSec%02u", k);
            KwRegSz (Name, S);
            KwPrintW (Name, 16, L"Ap%02u", k);
            KwPrintW (
                S,
                160,
                L"ch %u %02x:%02x:%02x:%02x:%02x:%02x rssi %d seen %u body %u %S \"%S\"",
                A->Ch,
                A->Bssid[0], A->Bssid[1], A->Bssid[2], A->Bssid[3], A->Bssid[4], A->Bssid[5],
                A->Rssi,
                A->Seen,
                A->BodyLen,
                (A->Frame == 0x80) ? "beacon" : "probe-resp",
                (A->SsidLen == 0) ? "<hidden>" : A->Ssid
                );
            KwRegSz (Name, S);
        }
        d->PubLastApN = d->ApCount;
    }
    d->PubApCycle++;
    d->PubInitDone = 1u;
    KwRegEndPublish ();
    {
        ULONG Dur = (ULONG)(KwNowMs () - PubT0);
        d->PubLastMs = Dur;
        if (Dur > d->PubMaxMs) {
            d->PubMaxMs = Dur;
        }
    }
}

/* ======================================================================== */
/*  main sequence                                                           */
/* ======================================================================== */

/* ======================================================================== */
/*  v0.2 station: RXD v3 parsing, TX0 data path, legacy association, keys  */
/* ======================================================================== */

#define KW_WIDX_BMC         0u                     /* gen4m: BC entry is allocated first at BSS activation */
#define KW_WIDX_AP          1u                     /* then the AP's STA record */
#define KW_RXQ_N            512u                   /* v0.2.24: 512 slots (~820 KB) to absorb A-MPDU RX bursts */
#define KW_RXQ_SLOT         1600u

typedef struct _KW_RXQ {
    ULONG  Head;                                  /* next to pop */
    ULONG  Tail;                                  /* next to push */
    ULONG  Drops;
    USHORT Len[KW_RXQ_N];
    UCHAR  Buf[KW_RXQ_N][KW_RXQ_SLOT];
} KW_RXQ;

static KW_RXQ          *gRxq;
static KSPIN_LOCK       gTxLock;
static KSPIN_LOCK       gRxLock;
static KW6653_NOTIFY   *gRxNotifyFn;
static PVOID            gRxNotifyCtx;
static volatile LONG    gRxArmed;
static volatile LONG    gRxNotifyBusy;
static KW6653_NOTIFY   *gLinkFn;
static PVOID            gLinkCtx;
static volatile LONG    gLinkLost;

static VOID Put16 (UCHAR *P, ULONG V)
{
    P[0] = (UCHAR)V;
    P[1] = (UCHAR)(V >> 8);
}

static VOID KwStaLog (KW_DEV *d, ULONG Cid, ULONG Tag, ULONG St)
{
    d->StaCmd[d->StaCmdN % 16u] = (Cid << 16) | ((Tag & 0xFFu) << 8) | (St & 0xFFu);
    d->StaCmdN++;
}

static ULONG KwStaUni (KW_DEV *d, USHORT Cid, ULONG Tag, const UCHAR *Pl, ULONG PLen)
{
    ULONG St = KwUniSet (d, Cid, Pl, PLen);
    KwStaLog (d, Cid, Tag, St);
    return St;
}

/* ---- RX software queue ------------------------------------------------- */

/* v0.2.4: frame log (16 entries, published as Flog00..15) + NetAdapter queue counters (Kw6653QStat, published as Q00..15) */

/* v0.2.16: key / EAPOL timeline, 48 entries, time = ms since driver start (KlogNow published for reference).
   kinds: 01 02 03 06 07 = EAPOL (as Flog: rx uc, rx group, tx 802.3, tx clear 802.11, tx protected; a = key info, b = replay<<16 | len)
          20 set key (a = pair<<8 | id, b = result | PtkSet<<16 | GtkSet<<17 before), 21 delete keys (a = TLV len, b = first 4 TLV bytes),
          22 connect (a = tries), 23 AP deauth/disassoc (a = sub, b = reason), 24 link-loss teardown (a = reason), 25 EAPOL TX status (a = pid, b = status<<8 | count),
          26 command not taken by the DMA (a = cid), 27 command without result (a = cid) */

static VOID KwFw5gCapture (KW_DEV *d)
{
    ULONG TLen;
    ULONG i;
    ULONG n = 0;
    UCHAR c;

    if ((d->EvtLen < 52u) || (d->Fw5gN >= KW_FW5G_N)) {
        return;
    }

    TLen = Le16 (d->Evt + 46);
    if ((TLen < 8u) || (44u + TLen > d->EvtLen)) {
        TLen = d->EvtLen - 44u;
    }

    for (i = 52; (i < 44u + TLen) && (d->Fw5gN < KW_FW5G_N); i++) {
        c = d->Evt[i];
        if ((c == 0) || (c == '\n') || (c == '\r') || (n == KW_FW5G_L)) {
            if (n != 0) {
                gFw5g[d->Fw5gN][n] = 0;
                d->Fw5gN++;
                n = 0;
            }

            if ((c == 0) || (c == '\n') || (c == '\r') || (d->Fw5gN >= KW_FW5G_N)) {
                continue;
            }
        }

        gFw5g[d->Fw5gN][n++] = ((c >= 0x20) && (c < 0x7F) && (c != '"')) ? (CHAR)c : '.';
    }

    if ((n != 0) && (d->Fw5gN < KW_FW5G_N)) {
        gFw5g[d->Fw5gN][n] = 0;
        d->Fw5gN++;
    }
}

static VOID KwKlog (KW_DEV *d, ULONG Kind, ULONG A, ULONG B)
{
    ULONG i = ((ULONG)InterlockedIncrement (&gKlogN) - 1u) % KW_KLOG_N;

    gKlogT[i]  = (ULONG)(KwNowMs () - gKlogT0);
    gKlogK[i]  = Kind;
    gKlogA[i]  = A;
    gKlogB[i]  = B;
    gKlogTx[i] = d->TxData;
    gKlogNl[i] = d->RxDropWhy[3];
}

static VOID KwKlogSnap (VOID)
{
    ULONG N = (ULONG)gKlogN;

    if ((gSklogN != 0) || (N == 0)) {
        return;
    }

    RtlCopyMemory (gSklogT, gKlogT, sizeof (gSklogT));
    RtlCopyMemory (gSklogK, gKlogK, sizeof (gSklogK));
    RtlCopyMemory (gSklogA, gKlogA, sizeof (gSklogA));
    RtlCopyMemory (gSklogB, gKlogB, sizeof (gSklogB));
    RtlCopyMemory (gSklogTx, gKlogTx, sizeof (gSklogTx));
    RtlCopyMemory (gSklogNl, gKlogNl, sizeof (gSklogNl));
    gSklogN = N;
}

static VOID KwFlog (KW_DEV *d, ULONG Kind, ULONG Len, ULONG C, ULONG D)
{
    ULONG i = (ULONG)InterlockedIncrement (&gFlogN) - 1u;

    if ((C >> 16) == 0x888Eu) {
        KwKlog (d, Kind, C & 0xFFFFu, D);         /* v0.2.16 */
    }

    gFlogA[i % KW_FLOG_N] = (ULONG)KwNowMs () - d->ConnT0;
    gFlogB[i % KW_FLOG_N] = (Kind << 24) | (Len & 0xFFFFFFu);
    gFlogC[i % KW_FLOG_N] = C;
    gFlogD[i % KW_FLOG_N] = D;
}

/* EtherType<<16 | EAPOL-Key info, from "EtherType + payload" */
static ULONG KwEtInfo (const UCHAR *Rest, ULONG RestLen, ULONG *Extra)
{
    ULONG Et = (RestLen >= 2) ? (((ULONG)Rest[0] << 8) | Rest[1]) : 0;
    ULONG Ki = 0;

    *Extra = (RestLen >= 6) ? (((ULONG)Rest[2] << 24) | ((ULONG)Rest[3] << 16) | ((ULONG)Rest[4] << 8) | Rest[5]) : 0;
    if ((Et == 0x888Eu) && (RestLen >= 9)) {
        Ki = ((ULONG)Rest[7] << 8) | Rest[8];     /* version, type, len(2), descriptor, KEY INFO (big endian) */
        if (RestLen >= 19) {                      /* v0.2.6: x = replay counter low 16 | EAPOL body length */
            *Extra = ((ULONG)Rest[17] << 24) | ((ULONG)Rest[18] << 16) | ((ULONG)Rest[4] << 8) | Rest[5];
        }
    }

    return (Et << 16) | Ki;
}

static VOID KwRxqPush (KW_DEV *d, const UCHAR *Da, const UCHAR *Sa, const UCHAR *Rest, ULONG RestLen)
{
    ULONG Info;
    ULONG Extra;

    Info = KwEtInfo (Rest, RestLen, &Extra);
    if ((Info >> 16) == 0x888Eu) {
        d->RxEapol++;
    }

    KwFlog (d, ((Da[0] & 1u) != 0) ? 2u : 1u, RestLen + 12u, Info, Extra);   /* 1 rx unicast, 2 rx group */

    KIRQL Irql;
    ULONG Next;

    if ((gRxq == NULL) || (RestLen + 30u > KW_RXQ_SLOT)) {
        d->RxDrop++;
        return;
    }

    KeAcquireSpinLock (&gRxLock, &Irql);
    Next = (gRxq->Tail + 1u) % KW_RXQ_N;
    if (Next == gRxq->Head) {
        gRxq->Drops++;
        d->RxDrop++;
        d->RxDropWhy[4]++;
    } else if (d->RxFmt == 1u) {                  /* v0.2.5: 802.11 data, FromDS: A1 DA, A2 BSSID, A3 SA, then LLC/SNAP + EtherType + payload */
        UCHAR *B = gRxq->Buf[gRxq->Tail];

        RtlZeroMemory (B, 24);
        B[0] = 0x08;                              /* data */
        B[1] = 0x02;                              /* FromDS */
        RtlCopyMemory (B + 4, Da, 6);
        RtlCopyMemory (B + 10, d->Bssid, 6);
        RtlCopyMemory (B + 16, Sa, 6);
        B[24] = 0xAA;
        B[25] = 0xAA;
        B[26] = 0x03;
        B[27] = 0x00;
        B[28] = 0x00;
        B[29] = 0x00;
        RtlCopyMemory (B + 30, Rest, RestLen);
        gRxq->Len[gRxq->Tail] = (USHORT)(RestLen + 30u);
        gRxq->Tail            = Next;
        d->RxData++;
    } else {
        RtlCopyMemory (gRxq->Buf[gRxq->Tail], Da, 6);
        RtlCopyMemory (gRxq->Buf[gRxq->Tail] + 6, Sa, 6);
        RtlCopyMemory (gRxq->Buf[gRxq->Tail] + 12, Rest, RestLen);
        gRxq->Len[gRxq->Tail] = (USHORT)(RestLen + 12u);
        gRxq->Tail            = Next;
        d->RxData++;
    }

    if (Next != gRxq->Head) {
        ULONG Used = (gRxq->Tail >= gRxq->Head) ? (gRxq->Tail - gRxq->Head) : (KW_RXQ_N - gRxq->Head + gRxq->Tail);
        if (Used > d->RxqMax) {
            d->RxqMax = Used;
        }
        if (Used > d->SecRxqMax) {
            d->SecRxqMax = Used;
        }
        if (RestLen >= 256u) {
            d->LastRxBurstMs = KwNowMs ();        /* v0.2.33: DL payload frame (never set by 40-66 B upload TCP ACKs) */
        }
    }

    KeReleaseSpinLock (&gRxLock, Irql);
}

static VOID KwRxqFlush (VOID)
{
    KIRQL Irql;

    if (gRxq == NULL) {
        return;
    }

    KeAcquireSpinLock (&gRxLock, &Irql);
    gRxq->Head = gRxq->Tail;
    KeReleaseSpinLock (&gRxLock, Irql);
}

static ULONG KwRxqPop (UCHAR *Buf, ULONG Max)
{
    KIRQL Irql;
    ULONG L = 0;

    if (gRxq == NULL) {
        return 0;
    }

    KeAcquireSpinLock (&gRxLock, &Irql);
    while (gRxq->Head != gRxq->Tail) {
        L = gRxq->Len[gRxq->Head];
        if (L <= Max) {
            RtlCopyMemory (Buf, gRxq->Buf[gRxq->Head], L);
        } else {
            L = 0;                                /* does not fit the posted buffer: drop it, try the next one */
            gRxq->Drops++;
        }

        gRxq->Head = (gRxq->Head + 1u) % KW_RXQ_N;
        if (L != 0) {
            break;
        }
    }

    KeReleaseSpinLock (&gRxLock, Irql);
    return L;
}

static BOOLEAN KwRxqEmpty (VOID)
{
    return (BOOLEAN)((gRxq == NULL) || (gRxq->Head == gRxq->Tail));
}

static BOOLEAN KwRxNotifyIfNeeded (VOID)
{
    if (!KwRxqEmpty () && (InterlockedExchange (&gRxArmed, 0) != 0)) {
        KW6653_NOTIFY *Fn;
        PVOID          Ctx;

        InterlockedIncrement (&gRxNotifyBusy);    /* Kw6653SetRxNotify waits for this to drop back to 0 */
        Fn  = gRxNotifyFn;
        Ctx = gRxNotifyCtx;
        if ((Fn != NULL) && (Ctx != NULL)) {
            Fn (Ctx);
        }

        InterlockedDecrement (&gRxNotifyBusy);
        return TRUE;
    }

    return FALSE;
}

/* v0.2.28: event-driven wakeup for KwRun (safe <= DISPATCH_LEVEL, Wait=FALSE) */
static VOID KwWakeWorker (VOID)
{
#ifndef KW_HOST_SIM
    if (gRunSleeping != 0) {
        if (gDev != NULL) {
            gDev->WakePulses++;
        }

        KeSetEvent (&gWakeEvt, IO_NO_INCREMENT, FALSE);
    }
#else
    if (gDev != NULL) {
        gDev->WakePulses++;
    }
#endif
}

static VOID KwWaitWakeUs (ULONG Us)
{
#ifndef KW_HOST_SIM
    PVOID         Objs[2];
    LARGE_INTEGER T;

    Objs[0]    = &gStop;
    Objs[1]    = &gWakeEvt;
    T.QuadPart = -(LONGLONG)Us * 10LL;
    InterlockedExchange (&gRunSleeping, 1);
    if (!KwRxqEmpty () && (gRxArmed != 0)) {
        InterlockedExchange (&gRunSleeping, 0);
        return;
    }

    KeWaitForMultipleObjects (2, Objs, WaitAny, Executive, KernelMode, FALSE, &T, NULL);
    InterlockedExchange (&gRunSleeping, 0);
#else
    (void)Us;
    KwSleepMs (1u);
#endif
}

/* ---- v0.2.25/28: host software RX Block Ack reordering with A-MSDU PF=3/2/1 support (worker thread only) ---- */

static VOID KwRxBaEnsureInit (VOID)
{
    ULONG t;
    ULONG k;

    if ((gRxBa == NULL) || (gRxBa->PoolInit != 0)) {
        return;
    }

    for (k = 0; k < KW_RXBA_POOL_N; k++) {
        gRxBa->Pool[k].Next = (USHORT)((k + 1u < KW_RXBA_POOL_N) ? (k + 1u) : KW_RXBA_NONE);
        gRxBa->Pool[k].Len  = 0;
    }

    gRxBa->FreeHead  = 0;
    gRxBa->FreeCount = KW_RXBA_POOL_N;
    for (t = 0; t < KW_RXBA_TIDS; t++) {
        for (k = 0; k < KW_RXBA_WIN_MAX; k++) {
            gRxBa->Tid[t].Head[k]   = KW_RXBA_NONE;
            gRxBa->Tid[t].Tail[k]   = KW_RXBA_NONE;
            gRxBa->Tid[t].LastPf[k] = 0;
        }
    }

    gRxBa->PoolInit = 1u;
}

static VOID KwRxBaSetAmsduActive (KW_DEV *d, KW_RXBA_TID *B, UCHAR Val)
{
    if (B->AmsduActive == Val) {
        return;
    }

    B->AmsduActive = Val;
    if (Val != 0) {
        d->RxBaAmsduHold++;
    } else if (d->RxBaAmsduHold != 0) {
        d->RxBaAmsduHold--;
    }
}

static VOID KwRxBaFreeNode (USHORT Idx)
{
    if ((gRxBa == NULL) || (Idx >= KW_RXBA_POOL_N)) {
        return;
    }

    gRxBa->Pool[Idx].Len  = 0;
    gRxBa->Pool[Idx].Next = gRxBa->FreeHead;
    gRxBa->FreeHead       = Idx;
    gRxBa->FreeCount++;
}

static UCHAR KwRxBaDeliverSlot (KW_DEV *d, KW_RXBA_TID *B, ULONG Slot, BOOLEAN Deliver)
{
    USHORT Idx   = B->Head[Slot];
    UCHAR  EndPf = B->LastPf[Slot];

    B->Head[Slot]   = KW_RXBA_NONE;
    B->Tail[Slot]   = KW_RXBA_NONE;
    B->LastPf[Slot] = 0;
    while (Idx < KW_RXBA_POOL_N) {
        KW_RXBA_NODE *N    = &gRxBa->Pool[Idx];
        USHORT        Next = N->Next;
        ULONG         L    = N->Len;

        if (Deliver && (L >= 14u)) {
            KwRxqPush (d, N->Buf, N->Buf + 6, N->Buf + 12, L - 12u);
        }

        if (B->Count != 0) {
            B->Count--;
        }

        if (d->RxBaBuffered != 0) {
            d->RxBaBuffered--;
        }

        KwRxBaFreeNode (Idx);
        Idx = Next;
    }

    return EndPf;
}

static VOID KwRxBaDrain (KW_DEV *d, KW_RXBA_TID *B)
{
    ULONG Step;

    for (Step = 0; Step < KW_RXBA_WIN_MAX; Step++) {
        ULONG Slot = B->WinStart & (KW_RXBA_WIN_MAX - 1u);
        UCHAR EndPf;

        if (B->Head[Slot] == KW_RXBA_NONE) {
            break;
        }

        EndPf = KwRxBaDeliverSlot (d, B, Slot, TRUE);
        if (EndPf <= 1u) {                        /* 0 normal or 1 A-MSDU LAST -> SN complete */
            KwRxBaSetAmsduActive (d, B, 0u);
            B->WinStart = (USHORT)((B->WinStart + 1u) & 0xFFFu);
        } else {                                  /* 3 FIRST or 2 MIDDLE without LAST yet (gen4m qmPopOutDueToFallWithin) */
            ULONG NextSlot = (B->WinStart + 1u) & (KW_RXBA_WIN_MAX - 1u);

            if (B->Head[NextSlot] != KW_RXBA_NONE) {   /* AP already moved to SN+1: LAST subframe was lost */
                KwRxBaSetAmsduActive (d, B, 0u);
                B->WinStart = (USHORT)((B->WinStart + 1u) & 0xFFFu);
            } else {
                KwRxBaSetAmsduActive (d, B, 1u);
                B->HoldT0 = KwNowMs ();
                break;
            }
        }
    }

    if (B->Count != 0) {
        B->HoldT0 = KwNowMs ();
    }
}

static USHORT KwRxBaAllocNode (KW_DEV *d, KW_RXBA_TID *Cur)
{
    USHORT Idx;

    if (gRxBa->FreeHead == KW_RXBA_NONE) {        /* extreme multi-subframe pressure: reclaim oldest hole from Cur or any TID */
        ULONG Pass;

        for (Pass = 0; (Pass < 2u) && (gRxBa->FreeHead == KW_RXBA_NONE); Pass++) {
            ULONG t;

            for (t = 0; (t < KW_RXBA_TIDS) && (gRxBa->FreeHead == KW_RXBA_NONE); t++) {
                KW_RXBA_TID *B = (Pass == 0u) ? Cur : &gRxBa->Tid[t];
                ULONG        k;

                if ((B == NULL) || (B->Count == 0)) {
                    if (Pass == 0u) {
                        break;
                    }
                    continue;
                }

                for (k = 0; k < KW_RXBA_WIN_MAX; k++) {
                    ULONG Slot = (B->WinStart + k) & (KW_RXBA_WIN_MAX - 1u);

                    if (B->Head[Slot] != KW_RXBA_NONE) {
                        KwRxBaSetAmsduActive (d, B, 0u);
                        B->WinStart = (USHORT)((B->WinStart + k) & 0xFFFu);
                        KwRxBaDrain (d, B);
                        break;
                    }
                }

                if (Pass == 0u) {
                    break;
                }
            }
        }
    }

    Idx = gRxBa->FreeHead;
    if (Idx >= KW_RXBA_POOL_N) {
        return KW_RXBA_NONE;
    }

    gRxBa->FreeHead = gRxBa->Pool[Idx].Next;
    if (gRxBa->FreeCount != 0) {
        gRxBa->FreeCount--;
    }

    gRxBa->Pool[Idx].Next = KW_RXBA_NONE;
    return Idx;
}

static VOID KwRxBaFlushAll (KW_DEV *d, ULONG Tid, BOOLEAN Deliver)
{
    KW_RXBA_TID *B;
    ULONG        k;

    if ((gRxBa == NULL) || (Tid >= KW_RXBA_TIDS)) {
        return;
    }

    KwRxBaEnsureInit ();
    B = &gRxBa->Tid[Tid];
    if (B->Count != 0) {
        for (k = 0; k < KW_RXBA_WIN_MAX; k++) {
            ULONG Slot = (B->WinStart + k) & (KW_RXBA_WIN_MAX - 1u);

            if (B->Head[Slot] != KW_RXBA_NONE) {
                KwRxBaDeliverSlot (d, B, Slot, Deliver);
            }
        }
    }

    for (k = 0; k < KW_RXBA_WIN_MAX; k++) {
        B->Head[k]   = KW_RXBA_NONE;
        B->Tail[k]   = KW_RXBA_NONE;
        B->LastPf[k] = 0;
    }

    KwRxBaSetAmsduActive (d, B, 0u);
    B->DropDupAmsdu = 0;
    B->Active       = 0;
    B->Count        = 0;
    B->RxCount      = 0;
}

static VOID KwRxBaResetAll (KW_DEV *d)
{
    ULONG t;

    if (gRxBa == NULL) {
        return;
    }

    KwRxBaEnsureInit ();
    for (t = 0; t < KW_RXBA_TIDS; t++) {
        KwRxBaFlushAll (d, t, FALSE);
    }

    d->RxBaBuffered  = 0;
    d->RxBaAmsduHold = 0;
}

static VOID KwRxBaAdd (KW_DEV *d, ULONG Tid, ULONG WinSize, ULONG Ssn)
{
    KW_RXBA_TID *B;

    if ((gRxBa == NULL) || (Tid >= KW_RXBA_TIDS)) {
        return;
    }

    KwRxBaEnsureInit ();
    KwRxBaFlushAll (d, Tid, TRUE);
    if (WinSize < 2u) {
        WinSize = 2u;
    }

    if (WinSize > KW_RXBA_WIN_MAX) {
        WinSize = KW_RXBA_WIN_MAX;
    }

    B               = &gRxBa->Tid[Tid];
    B->Active       = 1u;
    B->WinSize      = (UCHAR)WinSize;
    B->WinStart     = (USHORT)(Ssn & 0xFFFu);
    B->LastRxSn     = B->WinStart;
    B->DropDupAmsdu = 0;
    B->Count        = 0;
    B->RxCount      = 0;
    B->HoldT0       = KwNowMs ();
    KwRxBaSetAmsduActive (d, B, 0u);
    d->RxBaAdd++;
    d->RxBaLastWin = WinSize;
}

static VOID KwRxBaDel (KW_DEV *d, ULONG Tid)
{
    if ((gRxBa == NULL) || (Tid >= KW_RXBA_TIDS)) {
        return;
    }

    KwRxBaFlushAll (d, Tid, TRUE);
    d->RxBaDel++;
}

static VOID KwRxBaAdvanceTo (KW_DEV *d, ULONG Tid, ULONG TargetSn, BOOLEAN Inclusive)
{
    KW_RXBA_TID *B;
    ULONG        NewStart;
    ULONG        Diff;
    ULONG        k;

    if ((gRxBa == NULL) || (Tid >= KW_RXBA_TIDS)) {
        return;
    }

    KwRxBaEnsureInit ();
    B = &gRxBa->Tid[Tid];
    if (B->Active == 0) {
        return;
    }

    NewStart = Inclusive ? ((TargetSn + 1u) & 0xFFFu) : (TargetSn & 0xFFFu);
    Diff     = (NewStart - B->WinStart) & 0xFFFu;
    if ((Diff == 0) || (Diff >= 2048u)) {
        return;
    }

    if (Diff >= KW_RXBA_WIN_MAX) {
        for (k = 0; k < KW_RXBA_WIN_MAX; k++) {
            ULONG Slot = (B->WinStart + k) & (KW_RXBA_WIN_MAX - 1u);

            if (B->Head[Slot] != KW_RXBA_NONE) {
                KwRxBaDeliverSlot (d, B, Slot, TRUE);
            }
        }
    } else {
        for (k = 0; k < Diff; k++) {
            ULONG Slot = (B->WinStart + k) & (KW_RXBA_WIN_MAX - 1u);

            if (B->Head[Slot] != KW_RXBA_NONE) {
                KwRxBaDeliverSlot (d, B, Slot, TRUE);
            }
        }
    }

    KwRxBaSetAmsduActive (d, B, 0u);
    B->DropDupAmsdu = 0;
    B->WinStart     = (USHORT)NewStart;
    KwRxBaDrain (d, B);
}

typedef struct _KW_RX_META {
    ULONG Fc;
    ULONG SeqCtrl;
    ULONG Dw0;
    ULONG Dw1;
    ULONG Dw2;
    ULONG Dw4;
} KW_RX_META;

/* v0.2.29: zero-hot-path-cost RxBaDup root-cause diagnostics (only called on duplicate drop) */
static VOID KwRxBaNoteDup (KW_DEV *d, ULONG Tid, ULONG Sn, ULONG Win, ULONG Diff, ULONG IsSlot,
                           ULONG RestLen, const UCHAR *Rest, const KW_RX_META *M)
{
    ULONG Fc      = (M != NULL) ? M->Fc : 0u;
    ULONG IsRetry = ((Fc & 0x0800u) != 0) ? 1u : 0u;

    d->RxBaDup++;
    if (IsRetry != 0) {
        d->RxBaDupRetry++;
    } else {
        d->RxBaDupNoRetry++;
    }

    if (IsSlot != 0) {
        d->RxBaDupSlot++;
    } else {
        d->RxBaDupOld++;
    }

    if ((d->DupSampleCnt == 0) || ((d->DupSampleCnt == 1u) && (IsRetry == 0))) {
        d->DupSampleCnt = (IsRetry == 0) ? 2u : 1u;
        d->DupTid       = Tid;
        d->DupSn        = Sn;
        d->DupWin       = Win;
        d->DupDiff      = Diff;
        d->DupFc        = Fc;
        d->DupSeq       = (M != NULL) ? M->SeqCtrl : 0u;
        d->DupLen       = 12u + RestLen;
        d->DupEt        = ((Rest != NULL) && (RestLen >= 2u)) ? (((ULONG)Rest[0] << 8) | Rest[1]) : 0u;
        d->DupDw[0]     = (M != NULL) ? M->Dw0 : 0u;
        d->DupDw[1]     = (M != NULL) ? M->Dw1 : 0u;
        d->DupDw[2]     = (M != NULL) ? M->Dw2 : 0u;
        d->DupDw[3]     = (M != NULL) ? M->Dw4 : 0u;
    }
}

/* Store a frame (or append an A-MSDU subframe) into slot Sn % 64 of TID B. Returns TRUE if buffered, FALSE if dup/full. */
static BOOLEAN KwRxBaStoreSlot (KW_DEV *d, KW_RXBA_TID *B, ULONG Tid, ULONG Sn, ULONG Pf, const UCHAR *Da, const UCHAR *Sa,
                                const UCHAR *Rest, ULONG RestLen, const KW_RX_META *Meta)
{
    ULONG         Slot = Sn & (KW_RXBA_WIN_MAX - 1u);
    USHORT        Idx;
    KW_RXBA_NODE *N;

    if (B->Head[Slot] != KW_RXBA_NONE) {
        if (!(((Pf == 1u) || (Pf == 2u)) && (B->LastPf[Slot] >= 2u))) {
            if (Pf == 3u) {
                B->DropDupAmsdu = 1u;             /* duplicate A-MSDU FIRST -> drop follow-on MIDDLE/LAST too */
            }

            KwRxBaNoteDup (d, Tid, Sn, (ULONG)B->WinStart, (Sn - B->WinStart) & 0xFFFu, 1u, RestLen, Rest, Meta);
            return FALSE;
        }
    }

    Idx = KwRxBaAllocNode (d, B);
    if (Idx == KW_RXBA_NONE) {
        KwRxqPush (d, Da, Sa, Rest, RestLen);     /* pool exhausted even after reclaim: deliver rather than drop */
        return TRUE;
    }

    N      = &gRxBa->Pool[Idx];
    N->Len = (USHORT)(12u + RestLen);
    N->Pf  = (UCHAR)Pf;
    N->Sn  = (USHORT)Sn;
    RtlCopyMemory (N->Buf, Da, 6);
    RtlCopyMemory (N->Buf + 6, Sa, 6);
    RtlCopyMemory (N->Buf + 12, Rest, RestLen);
    if (B->Head[Slot] == KW_RXBA_NONE) {
        B->Head[Slot] = Idx;
        B->Tail[Slot] = Idx;
    } else {
        gRxBa->Pool[B->Tail[Slot]].Next = Idx;
        B->Tail[Slot]                   = Idx;
    }

    B->LastPf[Slot] = (UCHAR)Pf;
    if (B->Count == 0) {
        B->HoldT0 = KwNowMs ();
    }

    B->Count++;
    d->RxBaBuffered++;
    d->RxBaReord++;
    return TRUE;
}

/* v0.2.28/29: Pf = RXD DW4[1:0] (gen4m nic_rxd_v3_fill_rfb / qmProcessPktWithReordering: 0 normal, 1 A-MSDU last, 2 middle, 3 first) */
static VOID KwRxBaInputMeta (KW_DEV *d, ULONG Tid, ULONG Sn, ULONG Pf, const UCHAR *Da, const UCHAR *Sa,
                             const UCHAR *Rest, ULONG RestLen, const KW_RX_META *Meta)
{
    KW_RXBA_TID *B;
    ULONG        Diff;
    ULONG        NewStart;
    ULONG        Shift;
    ULONG        k;

    if ((gRxBa == NULL) || (d->RxReorderOn == 0) || (Tid >= KW_RXBA_TIDS) ||
        (gRxBa->Tid[Tid].Active == 0) || (RestLen + 12u > KW_RXBA_SLOT_MAX)) {
        KwRxqPush (d, Da, Sa, Rest, RestLen);
        return;
    }

    KwRxBaEnsureInit ();
    B    = &gRxBa->Tid[Tid];
    Sn  &= 0xFFFu;
    Pf  &= 3u;
    if (d->RxBaAmsduOn == 0) {
        Pf = 0u;                                  /* SwRxBaAmsdu=0: exact v0.2.27 rollback */
    } else if (Pf != 0u) {
        d->RxBaAmsdu++;
    }

    if ((B->DropDupAmsdu != 0) && ((Pf == 1u) || (Pf == 2u)) && (Sn == (ULONG)B->LastRxSn)) {
        KwRxBaNoteDup (d, Tid, Sn, (ULONG)B->WinStart, (Sn - B->WinStart) & 0xFFFu, 0u, RestLen, Rest, Meta);
        if (Pf == 1u) {
            B->DropDupAmsdu = 0;
        }

        return;
    }

    B->DropDupAmsdu = 0;
    if (B->AmsduActive != 0) {                    /* currently mid-A-MSDU at WinStart (waiting for PF=1) */
        if (Sn == (ULONG)B->WinStart) {
            B->LastRxSn = (USHORT)Sn;
            if ((Pf == 1u) || (Pf == 2u)) {
                B->RxCount++;
                d->RxBaInOrder++;
                KwRxqPush (d, Da, Sa, Rest, RestLen);
                if (Pf == 1u) {                   /* A-MSDU LAST -> now advance WinStart & drain! */
                    KwRxBaSetAmsduActive (d, B, 0u);
                    B->WinStart = (USHORT)((B->WinStart + 1u) & 0xFFFu);
                    KwRxBaDrain (d, B);
                } else {
                    B->HoldT0 = KwNowMs ();
                }

                return;
            }

            if (Pf == 3u) {
                B->DropDupAmsdu = 1u;             /* duplicate A-MSDU FIRST at same WinStart */
            }

            KwRxBaNoteDup (d, Tid, Sn, (ULONG)B->WinStart, 0u, 1u, RestLen, Rest, Meta);
            return;
        }

        /* New SN arrived before PF=1: previous A-MSDU lost its LAST subframe -> advance WinStart cleanly */
        KwRxBaSetAmsduActive (d, B, 0u);
        B->WinStart = (USHORT)((B->WinStart + 1u) & 0xFFFu);
        KwRxBaDrain (d, B);
    }

    B->LastRxSn = (USHORT)Sn;
    Diff = (Sn - B->WinStart) & 0xFFFu;
    if ((B->RxCount == 0) && (Diff >= 2048u)) {
        if (Diff >= (4096u - 64u)) {
            KwRxqPush (d, Da, Sa, Rest, RestLen); /* pre-ADDBA in-flight frame just behind SSN */
            return;
        }

        B->WinStart = (USHORT)Sn;                 /* SSN mismatch on first frame: resync cleanly */
        Diff        = 0;
    }

    B->RxCount++;
    if (Diff == 0) {                              /* fast path: in-order, zero extra copy */
        d->RxBaInOrder++;
        KwRxqPush (d, Da, Sa, Rest, RestLen);
        if (Pf <= 1u) {                           /* 0 normal or 1 A-MSDU LAST -> advance WinStart */
            B->WinStart = (USHORT)((B->WinStart + 1u) & 0xFFFu);
            KwRxBaDrain (d, B);
        } else {                                  /* 3 FIRST or 2 MIDDLE -> keep WinStart until PF=1 arrives */
            KwRxBaSetAmsduActive (d, B, 1u);
            B->HoldT0 = KwNowMs ();
        }

        return;
    }

    if (Diff >= 2048u) {                          /* old / duplicate frame behind WinStart */
        if (Pf == 3u) {
            B->DropDupAmsdu = 1u;
        }

        KwRxBaNoteDup (d, Tid, Sn, (ULONG)B->WinStart, Diff, 0u, RestLen, Rest, Meta);
        return;
    }

    if (Diff < (ULONG)B->WinSize) {
        KwRxBaStoreSlot (d, B, Tid, Sn, Pf, Da, Sa, Rest, RestLen, Meta);
        return;
    }

    /* Diff >= WinSize && Diff < 2048: slide window forward so Sn fits at window end */
    NewStart = (Sn - (ULONG)B->WinSize + 1u) & 0xFFFu;
    Shift    = (NewStart - B->WinStart) & 0xFFFu;
    d->RxBaSlide++;
    if (Shift >= KW_RXBA_WIN_MAX) {
        for (k = 0; k < KW_RXBA_WIN_MAX; k++) {
            ULONG Slot = (B->WinStart + k) & (KW_RXBA_WIN_MAX - 1u);

            if (B->Head[Slot] != KW_RXBA_NONE) {
                KwRxBaDeliverSlot (d, B, Slot, TRUE);
            }
        }
    } else {
        for (k = 0; k < Shift; k++) {
            ULONG Slot = (B->WinStart + k) & (KW_RXBA_WIN_MAX - 1u);

            if (B->Head[Slot] != KW_RXBA_NONE) {
                KwRxBaDeliverSlot (d, B, Slot, TRUE);
            }
        }
    }

    B->WinStart = (USHORT)NewStart;
    if (B->WinStart == (USHORT)Sn) {
        KwRxqPush (d, Da, Sa, Rest, RestLen);
        if (Pf <= 1u) {
            B->WinStart = (USHORT)((B->WinStart + 1u) & 0xFFFu);
        } else {
            KwRxBaSetAmsduActive (d, B, 1u);
            B->HoldT0 = KwNowMs ();
        }
    } else {
        KwRxBaStoreSlot (d, B, Tid, Sn, Pf, Da, Sa, Rest, RestLen, Meta);
    }

    if (B->AmsduActive == 0) {
        KwRxBaDrain (d, B);
    }
}

static VOID KwRxBaTimeout (KW_DEV *d)
{
    ULONGLONG Now;
    ULONG     t;
    ULONG     Flushed = 0;

    if ((gRxBa == NULL) || ((d->RxBaBuffered == 0) && (d->RxBaAmsduHold == 0))) {
        return;
    }

    Now = KwNowMs ();
    for (t = 0; t < KW_RXBA_TIDS; t++) {
        KW_RXBA_TID *B = &gRxBa->Tid[t];
        ULONG        Step;

        if ((B->Active == 0) || ((B->Count == 0) && (B->AmsduActive == 0))) {
            continue;
        }

        if ((Now - B->HoldT0) < (ULONGLONG)d->RxBaToMs) {
            continue;
        }

        d->RxBaTimeout++;
        if (B->AmsduActive != 0) {
            KwRxBaSetAmsduActive (d, B, 0u);
            B->WinStart = (USHORT)((B->WinStart + 1u) & 0xFFFu);
            KwRxBaDrain (d, B);
            Flushed = 1u;
            continue;
        }

        for (Step = 0; Step < KW_RXBA_WIN_MAX; Step++) {
            ULONG Slot = B->WinStart & (KW_RXBA_WIN_MAX - 1u);

            if (B->Head[Slot] != KW_RXBA_NONE) {
                break;
            }

            B->WinStart = (USHORT)((B->WinStart + 1u) & 0xFFFu);
        }

        KwRxBaDrain (d, B);
        Flushed = 1u;
    }

    if (Flushed != 0) {
        KwRxNotifyIfNeeded ();
    }
}

/* ---- RXD v3 ------------------------------------------------------------ */

/* TX free-done report (packet type 6, version 5): words from #2: b31 pair (wlan/qid), b30 header (status),
   else MSDU ids [14:0] and [29:15] (0x7FFF = none). Our MSDU id = TX0 slot. */
static VOID KwTxFreeRpt (KW_DEV *d, const UCHAR *B, ULONG Len)
{
    ULONG L;
    ULONG i;
    ULONG W;
    ULONG Id;
    ULONG k;
    ULONG Hdr;
    KIRQL Irql;

    L = Le32 (B) & 0xFFFFu;
    if ((L == 0) || (L > Len)) {
        L = Len;
    }

    d->TxFreeRpt++;
    KeAcquireSpinLock (&gTxLock, &Irql);
    Hdr = 0;
    for (i = 8; i + 4 <= L; i += 4) {
        W = Le32 (B + i);
        if ((W & 0x80000000u) != 0) {
            continue;                             /* pair word (wlan idx / qid) */
        }

        if ((W & 0x40000000u) != 0) {             /* header word. v0.2.20: back to the mt76 mt7925 (connac3 mobile) layout -
                                                     STAT [29:28], TX count [27:24]; with the gen4m "besra" layout (STAT 29,
                                                     count 28:24) every data frame would have been "ok after exactly 16 tries",
                                                     which does not match the AP never answering */
            Hdr = W;
            d->FreeHdrLast = W;
            d->FreeStat[(W >> 28) & 3u]++;
            if (((W >> 24) & 0xFu) > d->FreeCntMax) {
                d->FreeCntMax = (W >> 24) & 0xFu;
            }

            continue;
        }

        for (k = 0; k < 2; k++) {
            Id = (k == 0) ? (W & 0x7FFFu) : ((W >> 15) & 0x7FFFu);
            if ((Id != 0x7FFFu) && (Id < d->Tx0N)) {
                d->Tx0Free[Id] = 1;
                if (d->Tx0Busy[Id] != 0) {        /* v0.2.32: release slot immediately & maintain exact Tx0InFlight */
                    d->Tx0Busy[Id] = 0;
                    if (d->Tx0InFlight != 0) {
                        d->Tx0InFlight--;
                    }
                }
                d->TxFreeIds++;
                if ((Id < 128u) && (d->Tx0IsEapol[Id] != 0)) {
                    d->Tx0IsEapol[Id] = 0;
                    d->FreeEapol[(Hdr >> 28) & 3u]++;
                }

                if ((Id < 128u) && (d->Tx0Probe[Id] != 0)) {   /* v0.2.20 / v0.2.27 */
                    ULONG Tag = d->Tx0Probe[Id];

                    d->Tx0Probe[Id] = 0;
                    if (Tag == KW_PROBE_N + 1u) {
                        d->Probe8023Free[(Hdr >> 28) & 3u]++;
                        d->Probe8023FreeLast = Hdr;
                    } else {
                        ULONG Pk = (Tag - 1u) % KW_PROBE_N;

                        d->ProbeFree[Pk][(Hdr >> 28) & 3u]++;
                        d->ProbeFreeLast[Pk] = Hdr;
                    }
                }

                if ((Id < 128u) && (d->Tx0Is8023[Id] != 0)) {  /* v0.2.27: watch 802.3 HW MAT hardware drop bursts */
                    ULONG St = (Hdr >> 28) & 3u;

                    d->Tx0Is8023[Id] = 0;
                    if (St == 0) {
                        d->Tx8023FreeErrRun = 0;
                    } else {
                        d->Tx8023FreeErr++;
                        d->Tx8023FreeErrRun++;
                    }
                }
            }
        }
    }

    KeReleaseSpinLock (&gTxLock, Irql);
}

/* 802.11 data frame -> 802.3 (only while connected, only from our AP, only FromDS) */
static VOID KwStaRx80211 (KW_DEV *d, const UCHAR *F, ULONG FL, ULONG Dw2)
{
    ULONG        Fc;
    ULONG        Sub;
    ULONG        H;
    const UCHAR *P;
    ULONG        PL;

    d->Rx80211++;
    Fc  = (FL >= 2) ? ((ULONG)F[0] | ((ULONG)F[1] << 8)) : 0;
    if ((d->StaState != KW_STA_CONNECTED) || (FL < 24)) {
        d->RxDrop++;
        d->RxDropWhy[0]++;
        KwFlog (d, 0x10, FL, Fc, d->StaState);
        return;
    }

    Sub = (Fc >> 4) & 0xFu;
    if (((Fc & 0x0300u) != 0x0200u) || ((Sub & 4u) != 0) || (RtlCompareMemory (F + 10, d->Bssid, 6) != 6)) {
        d->RxDrop++;                              /* not FromDS-only, null data, or not from our AP */
        d->RxDropWhy[1]++;
        if ((Sub & 4u) == 0) {
            KwFlog (d, 0x11, FL, Fc, ((ULONG)F[10] << 24) | ((ULONG)F[11] << 16) | ((ULONG)F[14] << 8) | F[15]);
        }

        return;
    }

    d->LastBssRxMs = KwNowMs ();                  /* v0.2.18: data from our AP */
    d->LastTrafMs  = d->LastBssRxMs;
    d->LastRxMs    = d->LastBssRxMs;
    H = 24;
    if ((Sub & 8u) != 0) {
        H += 2;                                   /* QoS control */
        if ((Fc & 0x8000u) != 0) {
            H += 4;                               /* +HTC */
        }
    }

    if (((Fc & 0x4000u) != 0) && (((Dw2 >> 16) & 0x1Fu) != 0)) {
        H += 8;                                   /* hardware-decrypted CCMP: IV stays, MIC is stripped (mt76 convention) */
    }

    if (FL < H + 8) {
        d->RxDrop++;
        d->RxDropWhy[2]++;
        KwFlog (d, 0x12, FL, Fc, H);
        return;
    }

    P  = F + H;
    PL = FL - H;
    if ((H >= 32u) && ((Fc & 0x4000u) != 0) && !((P[0] == 0xAA) && (P[1] == 0xAA) && (P[2] == 0x03)) &&
        (F[H - 8] == 0xAA) && (F[H - 7] == 0xAA) && (F[H - 6] == 0x03) && (F[H - 5] == 0) && (F[H - 4] == 0) &&
        ((F[H - 3] == 0) || (F[H - 3] == 0xF8))) {
        P  = F + H - 8;                           /* the MAC already removed the CCMP header (seen on group frames) */
        PL = FL - H + 8;
        d->RxIvFix++;
    }

    if ((P[0] == 0xAA) && (P[1] == 0xAA) && (P[2] == 0x03) && (P[3] == 0) && (P[4] == 0) && ((P[5] == 0) || (P[5] == 0xF8))) {
        if ((d->RxReorderOn != 0) && (gRxBa != NULL) && ((Sub & 8u) != 0) && ((F[4] & 1u) == 0)) {
            ULONG SeqCtrl = Le16 (F + 22);

            if ((d->RxBaAmsduOn != 0) && (((Fc & 0x0400u) != 0) || ((SeqCtrl & 0x000Fu) != 0))) {
                d->RxBaFrag++;                    /* v0.2.29: fragmented frame -> bypass BA reorder */
            } else {
                ULONG Tid = F[24] & 0x0Fu;
                ULONG Sn  = (SeqCtrl >> 4) & 0xFFFu;

                if ((Tid < KW_RXBA_TIDS) && (gRxBa->Tid[Tid].Active != 0)) {
                    KW_RX_META Meta;

                    Meta.Fc      = Fc;
                    Meta.SeqCtrl = SeqCtrl;
                    Meta.Dw0     = d->LastRxd[0];
                    Meta.Dw1     = d->LastRxd[1];
                    Meta.Dw2     = Dw2;
                    Meta.Dw4     = 0u;
                    KwRxBaInputMeta (d, Tid, Sn, 0u, F + 4, F + 16, P + 6, PL - 6, &Meta);
                    return;
                }
            }
        }

        KwRxqPush (d, F + 4, F + 16, P + 6, PL - 6);   /* DA = addr1, SA = addr3, then EtherType + payload */
    } else {
        d->RxDrop++;
        d->RxDropWhy[3]++;
        KwFlog (d, 0x13, FL, Fc, ((ULONG)P[0] << 24) | ((ULONG)P[1] << 16) | ((ULONG)P[2] << 8) | P[3]);
    }
}

/* management frame for us from the AP: auth / assoc response go to the mailbox, deauth / disassoc end the link */
static VOID KwStaFrame (KW_DEV *d, const UCHAR *F, ULONG FL)
{
    ULONG Sub;

    if ((FL < 24) || (d->StaState == KW_STA_IDLE)) {
        return;
    }

    if ((RtlCompareMemory (F + 10, d->Bssid, 6) != 6) || (RtlCompareMemory (F + 4, d->OwnMac, 6) != 6)) {
        return;
    }

    Sub = ((ULONG)F[0] >> 4) & 0xFu;
    d->RxMgmt++;
    if (((Sub == 0xCu) || (Sub == 0xAu)) && (d->StaState == KW_STA_CONNECTED)) {
        d->DeauthReason = (Sub << 16) | ((FL >= 26u) ? (ULONG)Le16 (F + 24) : 0xFFFFu);   /* v0.2.14 */
        d->DeauthMs     = (ULONG)KwNowMs () - d->ConnT0;
        d->DeauthLog[d->DeauthLogN % 4u] = d->DeauthReason;
        d->DeauthLogN++;
        KwKlog (d, 0x23u, Sub, d->DeauthReason & 0xFFFFu);   /* v0.2.16 */
        d->Deauths++;
        InterlockedExchange (&gLinkLost, (LONG)(0x100u | Sub));
        return;
    }

    if (FL > sizeof (d->Mgmt)) {
        FL = sizeof (d->Mgmt);
    }

    RtlCopyMemory (d->Mgmt, F, FL);
    d->MgmtLen = FL;
    d->MgmtNew = 1;
}

/* every RX packet from RX4..RX6 and every RX7 frame event comes through here */
static VOID KwRxPacket (KW_DEV *d, const UCHAR *B, ULONG Len, ULONG Ring)
{
    ULONG        Dw0;
    ULONG        Dw1;
    ULONG        Dw2;
    ULONG        Pt;
    ULONG        G;
    ULONG        Off;
    ULONG        Tot;
    const UCHAR *F;
    ULONG        FL;
    ULONG        Fc;

    if (Len < 16) {
        d->RxOther++;
        return;
    }

    Dw0 = Le32 (B);
    Dw1 = Le32 (B + 4);
    Dw2 = Le32 (B + 8);
    Pt  = Dw0 >> 27;
    if (Pt == 6) {                                /* TX free-done reports can be shorter than an RXD */
        KwTxFreeRpt (d, B, Len);
        return;
    }

    if ((Pt == 0) && (Len >= 16)) {               /* v0.2.3: TX status to host (TXS_TO_HOST) - raw TXS dwords */
        UCHAR T[8];

        d->RxTxsPt0++;
        RtlCopyMemory (T, B + 8, 8);
        KwTxsRecord (d, 3u, T, 0u);
        return;
    }

    d->LastRxd[0] = Dw0;
    d->LastRxd[1] = Dw1;
    d->LastRxd[2] = Dw2;
    d->LastRxd[3] = Le32 (B + 12);
    if (Len < 32) {
        d->RxOther++;
        return;
    }

    if ((Pt != 2) && !((Pt == 7) && ((Dw0 & 0x10000u) != 0))) {
        d->RxOther++;
        return;
    }

    G   = (Dw1 >> 16) & 0x1Fu;
    Off = 32u + (((G & 8u) != 0) ? 16u : 0u) + (((G & 1u) != 0) ? 16u : 0u) + (((G & 2u) != 0) ? 16u : 0u) +
          (((G & 4u) != 0) ? 16u : 0u) + (((G & 16u) != 0) ? 96u : 0u) + ((Dw2 >> 13) & 7u) * 2u;
    Tot = Dw0 & 0xFFFFu;
    if ((Tot == 0) || (Tot > Len)) {
        Tot = Len;
    }

    d->ParseOff = Off;
    if (Off + 14u > Tot) {
        d->RxOther++;
        KwRxFrame (d, B, Len, Ring);              /* RXD parse disagrees: keep the v0.1 beacon heuristic */
        return;
    }

    F  = B + Off;
    FL = Tot - Off;
    if ((Dw2 & 0x80u) != 0) {                     /* HDR_TRANS: already 802.3 (DA, SA, EtherType, payload) */
        d->RxTrans++;
        if ((d->StaState == KW_STA_CONNECTED) && (FL >= 14)) {
            ULONG AddrType = (Le32 (B + 12) >> 16) & 3u;   /* 0/1 unicast, 2 MC, 3 BC (gen4m nic_rxd_v3_fill_rfb) */

            d->LastBssRxMs = KwNowMs ();          /* v0.2.18: hardware only translates frames of our station record */
            d->LastTrafMs  = d->LastBssRxMs;
            d->LastRxMs    = d->LastBssRxMs;
            if ((d->RxReorderOn != 0) && (gRxBa != NULL) && ((G & 8u) != 0) && (Off >= 48u) &&
                (AddrType < 2u) && ((F[0] & 1u) == 0)) {
                ULONG FcG4    = Le16 (B + 32u);             /* RXD Group 4 +0x00 = Frame Control (gen4m qmHandleRxPackets) */
                ULONG SeqCtrl = Le16 (B + 32u + 8u);        /* RXD Group 4 +0x08 = SeqCtrl (gen4m nicRxFillRFB) */

                if ((d->RxBaAmsduOn != 0) && ((FcG4 & 0xFCu) == 0x08u)) {
                    d->RxBaNonQos++;                        /* Non-QoS Data uses a separate SN counter -> bypass BA reorder */
                } else if ((d->RxBaAmsduOn != 0) && (((FcG4 & 0x0400u) != 0) || ((SeqCtrl & 0x000Fu) != 0))) {
                    d->RxBaFrag++;                          /* v0.2.29: fragmented frame (MoreFrag / FragNum != 0) -> bypass BA */
                } else {
                    ULONG Tid = (B[16] >> 3) & 0x0Fu;       /* RXD DW4[6:3] = TID (gen4m nic_rxd_v3_fill_rfb) */
                    ULONG Pf  = B[16] & 3u;                 /* RXD DW4[1:0] = PF (0 normal, 1 A-MSDU last, 2 middle, 3 first) */
                    ULONG Sn  = (SeqCtrl >> 4) & 0xFFFu;

                    if ((Tid < KW_RXBA_TIDS) && (gRxBa->Tid[Tid].Active != 0)) {
                        KW_RX_META Meta;

                        Meta.Fc      = FcG4;
                        Meta.SeqCtrl = SeqCtrl;
                        Meta.Dw0     = Dw0;
                        Meta.Dw1     = Dw1;
                        Meta.Dw2     = Dw2;
                        Meta.Dw4     = Le32 (B + 16u);
                        KwRxBaInputMeta (d, Tid, Sn, Pf, F, F + 6, F + 12, FL - 12, &Meta);
                        return;
                    }
                }
            }

            KwRxqPush (d, F, F + 6, F + 12, FL - 12);
        } else {
            d->RxDrop++;
        }

        return;
    }

    if ((FL >= 20u) && (F[0] == 0x84u) && (d->StaState == KW_STA_CONNECTED) &&
        (RtlCompareMemory (F + 4, d->OwnMac, 6) == 6) && (RtlCompareMemory (F + 10, d->Bssid, 6) == 6)) {
        ULONG BarTid = (Le16 (F + 16) >> 12) & 0xFu;
        ULONG BarSsn = (Le16 (F + 18) >> 4) & 0xFFFu;

        d->LastBssRxMs = KwNowMs ();
        if ((d->RxReorderOn != 0) && (gRxBa != NULL) && (BarTid < KW_RXBA_TIDS) && (gRxBa->Tid[BarTid].Active != 0)) {
            d->RxBaBar++;
            KwRxBaAdvanceTo (d, BarTid, BarSsn, FALSE);
        }

        return;
    }

    if (FL < 24) {
        d->RxOther++;
        KwRxFrame (d, B, Len, Ring);
        return;
    }

    Fc = (ULONG)F[0] | ((ULONG)F[1] << 8);
    if (((Fc >> 2) & 3u) == 0) {                  /* management */
        if ((((Fc >> 4) & 0xFu) == 8u) || (((Fc >> 4) & 0xFu) == 5u)) {
            KwRxFrame (d, B, Len, Ring);          /* beacon / probe response -> AP table (unchanged v0.1 path) */
        } else {
            if (d->StaState != KW_STA_IDLE) {     /* v0.2.3: whatever arrives while connecting, addressed to us or not */
                d->RxMgmtAny++;
                d->RxMgmtSub |= 1u << ((Fc >> 4) & 0xFu);
                RtlCopyMemory (d->MgmtLastHdr, F, 24);
            }

            KwStaFrame (d, F, FL);
            KwRxFrame (d, B, Len, Ring);          /* harmless if the parse was right; finds beacons if it was not */
        }

        return;
    }

    if ((((Fc >> 2) & 3u) == 2u) && (d->StaState == KW_STA_CONNECTED)) {
        KwStaRx80211 (d, F, FL, Dw2);
        return;
    }

    /* not connected, control frame, or the RXD parse is off: the v0.1 heuristic still finds beacons */
    d->RxOther++;
    KwRxFrame (d, B, Len, Ring);
}

/* ---- TX ---------------------------------------------------------------- */

#define KW_TXF_PROTECT      1u                     /* v0.2.11: TXD DW3 PROTECT (the frame already has FC protected set) */
#define KW_TXF_NOFIX        2u                     /* v0.2.11: no fixed rate */
#define KW_TXF_SHORT        4u                     /* v0.2.13: data - lifetime 8 x 64 TU (~0.5 s), 7 tries, so a frame
                                                      never holds the MCU queue for seconds */
#define KW_TXF_BYPASS       8u                     /* v0.2.21: TXD DW5 bit 13 | 14 BYPASS_RX/TX_BASED_TX_BLOCKING */
#define KW_TXF_ALTX15       16u                    /* v0.2.25: Q_IDX = 0x10 (ALTX0) on TX15 MCU port (gen4m authComposeAuthFrame) */
#define KW_TXF_FORCERTS     32u                    /* v0.2.25: TXD DW2 bit 12 FORCE_RTS (gen4m nicTxSetForceRts) */
#define KW_TXF_SWSN         64u                    /* v0.2.25: TXD DW3 bit 31 SN_VLD | (sw_sn << 16) (gen4m MSDU_OPT_SW_SN) */
#define KW_TXF_FIX2T        128u                   /* v0.2.25: fixed rate index 8 (6M OFDM 2T CDD) instead of 1 (1T) */

/* v0.2.25: whether a TX0 mode-2 data frame should request TXS_TO_MCU (shared by Direct TX0 and KwDataService) */
static ULONG KwTx0WantTxs (KW_DEV *d, ULONG n, ULONG IsEap, ULONG Now)
{
    if ((d->DataModeOk != 3u) || (d->DataAck[2] < 16u) || (d->NakRun != 0) || (IsEap != 0) ||
        ((d->WinAck == 0) && !((d->Tx0Stage == 1u) && (d->Tx0Stage1Ack >= 16u)))) {
        return 1u;
    }

    if (d->Tx0TxsEvery == 1u) {
        return 1u;
    }

    if (d->Tx0TxsEvery > 1u) {
        return ((n % d->Tx0TxsEvery) == 0) ? 1u : 0u;
    }

    if (d->Tx0TxsMs != 0) {
        return ((d->DataInFlight[2] == 0) && ((Now - d->LastTx0TxsReqMs) >= d->Tx0TxsMs)) ? 1u : 0u;
    }

    return 0u;
}

/* v0.2.24: wrap 802.3 Fr[Len] into 802.11 protected Data (26 B QoS when StaQos != 0, else 24 B) + LLC/SNAP */
static ULONG KwBuildData80211 (KW_DEV *d, const UCHAR *Fr, ULONG Len, UCHAR *Out)
{
    ULONG HLen = (d->StaQos != 0) ? 26u : 24u;

    RtlZeroMemory (Out, HLen + 6u);
    Out[0] = (d->StaQos != 0) ? 0x88u : 0x08u;    /* QoS Data : Data */
    Out[1] = 0x41u;                               /* ToDS | protected: the MAC inserts the CCMP header */
    RtlCopyMemory (Out + 4, d->Bssid, 6);         /* A1 BSSID */
    RtlCopyMemory (Out + 10, Fr + 6, 6);          /* A2 SA */
    RtlCopyMemory (Out + 16, Fr, 6);              /* A3 DA */
    /* bytes 24..25 = QoS Control 0x0000 (TID 0 Best Effort, Normal Ack -> A-MPDU) when StaQos != 0 */
    Out[HLen + 0u] = 0xAAu;
    Out[HLen + 1u] = 0xAAu;
    Out[HLen + 2u] = 0x03u;
    RtlCopyMemory (Out + HLen + 6u, Fr + 12, Len - 12u);
    return HLen + 6u + (Len - 12u);
}

/* v0.2.28: cached TX0 DIDX ring space check (caller holds gTxLock); only reads uncached BAR0 when cache says full */
static BOOLEAN KwTx0HasSpaceLocked (KW_DEV *d, ULONG Slot, ULONG Next, ULONGLONG Now)
{
    if ((d->TxBatchOn == 0) || (d->Tx0DidxValid == 0) || (Next == d->Tx0DidxCache)) {
        d->Tx0DidxCache = KwRd (d, KW_TXR (0) + 12) % d->Tx0N;
        d->Tx0DidxValid = 1u;
    }

    if (Next == d->Tx0DidxCache) {
        return FALSE;
    }

    if ((d->Tx0Busy[Slot] != 0) && (d->Tx0Free[Slot] == 0) && (((ULONG)Now - (d->Tx0Busy[Slot] & ~1u)) < 50u)) {
        return FALSE;
    }

    return TRUE;
}

/* v0.2.32: mark TX0 slot busy under gTxLock and maintain exact Tx0InFlight count */
static VOID KwTx0MarkBusyLocked (KW_DEV *d, ULONG Slot, ULONGLONG Now)
{
    if (d->Tx0Busy[Slot] == 0) {
        d->Tx0InFlight++;
    }

    d->Tx0Busy[Slot] = (ULONG)Now | 1u;
    d->Tx0Free[Slot] = 0;
}

/* v0.2.27/28: Native 802.3 HW MAT TX0 emitter (CONNAC3 nic_txd_v3_compose: HDR_FORMAT=0, DIS_MAT=0,
   DW0 EtOff=14 Q_IDX=Tx0Q, DW1 WIDX|TGID|E_TYPE, DW2 0x28|RemTm, DW3 TxLim|PROTECT, DW6 DAS|MSDU_COUNT=1|VTA).
   Caller holds gTxLock. When DeferDoorbell is TRUE, caller MUST flush KW_TXR(0)+8 before releasing gTxLock. */
static BOOLEAN KwTx0Send8023Locked (KW_DEV *d, const UCHAR *Fr, ULONG Len, ULONG Pid, ULONG FixRate, ULONG ProbeTag,
                                    BOOLEAN DeferDoorbell)
{
    UCHAR     H[64];
    ULONG     Slot;
    ULONG     Next;
    ULONG     BufOff;
    ULONG     Phys;
    ULONG     Et;
    ULONG     HwBand;
    ULONG     FixIdx;
    ULONG     QIdx;
    ULONG     TxLim;
    ULONG     RemTm;
    ULONG     Dw2;
    ULONG     Dw3;
    ULONG     Dw5;
    ULONG     Dw6;
    ULONG     Dw7;
    ULONG     UseHwAmsdu;
    ULONGLONG Now;

    if ((d->KwhVer != KWH_VERSION2) || (d->Tx0N == 0) || (Len < 14u) || (Len > 1514u) || (Len + 64u > d->Tx0Stride)) {
        return FALSE;
    }

    Slot = d->Tx0Idx;
    Next = (Slot + 1u) % d->Tx0N;
    Now  = KwNowMs ();
    if (!KwTx0HasSpaceLocked (d, Slot, Next, Now)) {
        return FALSE;
    }

    Et         = ((ULONG)Fr[12] << 8) | Fr[13];
    HwBand     = (d->TxdFix != 0) ? ((ULONG)d->HwBandIdx & 3u) : 0u;
    FixIdx     = (d->ApBand == 2u) ? 1u : 0u;
    QIdx       = (d->Tx0Q == 4u) ? 1u : ((d->Tx0Q == 3u) ? 0u : 0x10u);
    TxLim      = (d->Tx0Retry != 0) ? (d->Tx0Retry & 31u) : 7u;
    RemTm      = (d->Tx0Retry != 0) ? 0u : 8u;
    UseHwAmsdu = ((d->TxAmsduOn != 0) && ((d->TxBaMap & 1u) != 0) && (Pid == 0) &&
                  (FixRate == 0) && (ProbeTag == 0) && ((Fr[0] & 1u) == 0)) ? 1u : 0u;
    Dw2        = ((d->StaQos != 0) ? 0x28u : 0x20u) | (RemTm << 16);
    Dw3        = (TxLim << 11) | 2u | ((UseHwAmsdu != 0) ? (1u << 5) : 0u);
                                                  /* PROTECT | [v0.2.29 HW_AMSDU_CAP (gen4m nic_txd_v3_set_hw_amsdu_template)] */
    Dw5    = ((Pid != 0) ? (Pid | (1u << 9)) : 0u) |
             (((d->Tx0Flags & KW_TXF_BYPASS) != 0) ? ((1u << 13) | (1u << 14)) : 0u);
    Dw6    = (1u << 2) | (1u << 10) | ((FixRate != 0) ? ((1u << 25) | (FixIdx << 16)) : (1u << 28));
                                                  /* DAS | MSDU_count=1 | VTA (or BW20+FixIdx); DIS_MAT=0 for HW MAT */
    Dw7    = (FixRate != 0) ? (1u << 13) : 0u;    /* gen4m nic_txd_v3_compose: DW7[13] when FixRate on data */
    BufOff = d->Tx0Buf + Slot * d->Tx0Stride;
    Phys   = (ULONG)d->DmaPhys + BufOff;
    RtlZeroMemory (H, sizeof (H));
    Put32 (H + 0, (32u + Len) | (14u << 16) | (0u << 23) | (QIdx << 25));
    Put32 (H + 4, KW_WIDX_AP | (HwBand << 12) | (0u << 14) | ((Et >= 0x600u) ? (1u << 20) : 0u) |
                  ((FixRate != 0) ? (1u << 31) : 0u));
    Put32 (H + 8, Dw2);
    Put32 (H + 12, Dw3);
    Put32 (H + 20, Dw5);
    Put32 (H + 24, Dw6);
    Put32 (H + 28, Dw7);
    Put16 (H + 32, Slot | 0x8000u);
    Put32 (H + 40, Phys + 64u);
    Put16 (H + 44, Len | 0x8000u);
    KwDmaCopyOut (d, BufOff, H, 64);
    KwDmaCopyOut (d, BufOff + 64u, Fr, Len);
    KwDmaWr32 (d, d->Tx0Off + Slot * 16u + 0, Phys);
    KwDmaWr32 (d, d->Tx0Off + Slot * 16u + 4, (64u << 16) | DESC_LS0);
    KwDmaWr32 (d, d->Tx0Off + Slot * 16u + 8, 0);
    KwDmaWr32 (d, d->Tx0Off + Slot * 16u + 12, 0);
    if (!DeferDoorbell) {
        KwBarrier ();
        KwWr (d, KW_TXR (0) + 8, Next);
        d->TxBatchDoorbells++;
    }

    KwTx0MarkBusyLocked (d, Slot, Now);
    d->Tx0Idx = Next;
    if (UseHwAmsdu != 0) {
        d->TxAmsduSent++;
    }
    if (Slot < 128u) {
        d->Tx0IsEapol[Slot] = 0;
        d->Tx0Probe[Slot]   = (UCHAR)ProbeTag;
        d->Tx0Is8023[Slot]  = (ProbeTag == 0) ? 1u : 0u;
    }

    return TRUE;
}

/* one 802.3 frame on TX0: TXD 32 + append 32 (MSDU id = slot, pointer to the frame) + frame; caller holds gTxLock */
static BOOLEAN KwTx8023 (KW_DEV *d, const UCHAR *Fr, ULONG Len, BOOLEAN DeferDoorbell, BOOLEAN *PendingDb)
{
    UCHAR      H[64];
    ULONG      Slot;
    ULONG      Next;
    ULONG      BufOff;
    ULONG      Phys;
    ULONG      Widx;
    ULONG      Dw3;
    ULONG      Et;
    ULONGLONG  Now;

    if ((d->StaState != KW_STA_CONNECTED) || (d->KwhVer != KWH_VERSION2) || (Len < 14) || (Len + 64u > d->Tx0Stride) ||
        (Len > 1514u)) {                          /* MTU 1500 + Ethernet header */
        d->TxDrop++;
        if (Len >= 14) {
            KwFlog (d, 4u, Len, (((ULONG)Fr[12] << 8) | Fr[13]) << 16, d->StaState);   /* 4 tx refused */
        }

        return FALSE;
    }

    Et = ((ULONG)Fr[12] << 8) | Fr[13];
    if ((Et == 0x888Eu) && !((d->PtkSet != 0) && (d->GtkSet != 0))) {
        ULONG Mode = d->EapolTxMode;
        ULONG Extra;
        ULONG Info;

        if (Mode >= 3u) {                         /* rotate 1, 2, 0 until one path is acked, then stay on it */
            static const UCHAR Rot[3] = { 1, 2, 0 };

            Mode = (d->EapolModeOk != 0) ? (d->EapolModeOk - 1u) : Rot[d->EapolSeq % 3u];
        }

        if ((Mode != 0) && (Len - 14u + 32u <= sizeof (gEapolBuf))) {   /* v0.2.7: 802.11 path, sent by the worker */
            UCHAR *F = gEapolBuf;

            RtlZeroMemory (F, 32);
            F[0] = 0x08;                          /* data */
            F[1] = 0x01;                          /* ToDS */
            RtlCopyMemory (F + 4, d->Bssid, 6);   /* A1 BSSID */
            RtlCopyMemory (F + 10, Fr + 6, 6);    /* A2 SA */
            RtlCopyMemory (F + 16, Fr, 6);        /* A3 DA */
            F[24] = 0xAA;
            F[25] = 0xAA;
            F[26] = 0x03;
            RtlCopyMemory (F + 30, Fr + 12, Len - 12u);   /* EtherType + body */
            if (gEapolPend != 0) {
                d->EapolPendDrop++;
            }

            gEapolLen  = Len - 14u + 32u;
            gEapolMode = Mode;
            InterlockedExchange (&gEapolPend, 1);
            Info = KwEtInfo (Fr + 12, Len - 12u, &Extra);
            d->TxEapol++;
            KwFlog (d, 6u, gEapolLen, Info, Extra);   /* 6 = EAPOL queued for the 802.11 path */
            return TRUE;
        }

        d->EapolSeq++;                            /* mode 0 keeps the rotation going */
        d->EapolSent[0]++;
    }

    if ((d->PtkSet != 0) && (d->GtkSet != 0)) {   /* v0.2.11: keys in -> data on the 802.11 path unless mode 0 */
        ULONG Mode = KwDataMode (d);

        if (Mode != 0) {
            ULONG  HLen    = (d->StaQos != 0) ? 26u : 24u;
            ULONG  FL      = Len - 14u + HLen + 8u;
            ULONG  Use8023 = ((d->Tx8023Active != 0) && (d->TxdFix != 0) && (d->Tx0Stage == 1u) && (Mode == 2u) &&
                              (d->DataModeOk == 3u) && (Et != 0x888Eu)) ? 1u : 0u;
            UCHAR *F;
            ULONG  Extra;
            ULONG  Info;

            if (FL > KW_DQ_MAX) {
                d->DataQDrop++;
                d->TxDrop++;
                return FALSE;
            }

            /* v0.2.24/25/27: Direct TX0 fast-path - write proven steady TX0 data directly onto TX0 under gTxLock,
               using native 802.3 HW MAT when proven (Tx8023Active) else 802.11 QoS. Sampled TXS frames, EAPOL,
               non-empty gDq, or a momentarily full TX0 ring fall through to gDq seamlessly to preserve FIFO order. */
            if ((d->Tx0Direct != 0) && (Mode == 2u) && (d->DataModeOk == 3u) && (d->DataAck[2] >= 16u) &&
                ((d->WinAck != 0) || ((d->Tx0Stage == 1u) && (d->Tx0Stage1Ack >= 16u))) &&
                (d->NakRun == 0) && (Et != 0x888Eu) && (d->KwhVer == KWH_VERSION2) &&
                (d->Tx0N != 0) && (FL + 64u <= d->Tx0Stride)) {
                ULONG n       = d->DataSent[2];
                ULONG Now32   = (ULONG)KwNowMs ();
                ULONG WantTxs = KwTx0WantTxs (d, n, 0u, Now32);

                if ((gDqHead == gDqTail) && (WantTxs == 0)) {
                    if (Use8023 != 0) {
                        if (KwTx0Send8023Locked (d, Fr, Len, 0u, 0u, 0u, DeferDoorbell)) {
                            if (DeferDoorbell && (PendingDb != NULL)) {
                                *PendingDb = TRUE;
                            }

                            if ((Fr[0] & 1u) != 0) {
                                d->TxBmc++;
                            }

                            d->DataSent[2]++;
                            d->TxData++;
                            d->Tx0DirectSent++;
                            d->Tx8023Sent++;
                            d->LastTrafMs = KwNowMs ();
                            if (d->Tx8023Sent <= 4u) {
                                Info = KwEtInfo (Fr + 12, Len - 12u, &Extra);
                                KwFlog (d, 9u, Len, Info, Extra);   /* 9 = native 802.3 HW MAT sent directly on TX0 */
                            }

                            return TRUE;
                        } else {
                            d->Tx0RingFull++;
                        }
                    } else {
                        Slot = d->Tx0Idx;
                        Next = (Slot + 1u) % d->Tx0N;
                        Now  = KwNowMs ();
                        if (KwTx0HasSpaceLocked (d, Slot, Next, Now)) {
                            ULONG FixRate  = (d->Tx0Stage != 1u) ? 1u : 0u;
                            ULONG FixIdx   = (d->ApBand == 2u) ? 1u : 0u;
                            ULONG HwBand   = (d->TxdFix != 0) ? ((ULONG)d->HwBandIdx & 3u) : 0u;
                            ULONG HdrWords = HLen >> 1;
                            ULONG EtOff    = (d->TxdFix != 0) ? ((d->StaQos != 0) ? 24u : 23u) : 0u;
                            ULONG QIdx     = (d->Tx0Q == 4u) ? 1u : ((d->Tx0Q == 3u) ? 0u : 0x10u);
                            ULONG TxLim    = (d->Tx0Retry != 0) ? (d->Tx0Retry & 31u) : 7u;
                            ULONG RemTm    = (d->Tx0Retry != 0) ? 0u : 8u;
                            ULONG Dw2      = ((d->StaQos != 0) ? 0x28u : 0x20u) | (RemTm << 16);
                            ULONG Dw5      = ((d->Tx0Flags & KW_TXF_BYPASS) != 0) ? ((1u << 13) | (1u << 14)) : 0u;
                            ULONG Dw6      = (d->TxdFix != 0)
                                             ? ((1u << 2) | (1u << 3) | (1u << 10) |
                                                ((FixRate != 0) ? ((1u << 25) | (FixIdx << 16)) : (1u << 28)))
                                             : ((1u << 3) | (1u << 4));

                            FL     = KwBuildData80211 (d, Fr, Len, gDirectBuf);
                            BufOff = d->Tx0Buf + Slot * d->Tx0Stride;
                            Phys   = (ULONG)d->DmaPhys + BufOff;
                            RtlZeroMemory (H, sizeof (H));
                            Put32 (H + 0, (32u + FL) | (EtOff << 16) | (0u << 23) | (QIdx << 25));
                            Put32 (H + 4, KW_WIDX_AP | (HwBand << 12) | (2u << 14) | (HdrWords << 16) | ((FixRate != 0) ? (1u << 31) : 0u));
                            Put32 (H + 8, Dw2);
                            Put32 (H + 12, (TxLim << 11) | 2u);
                            Put32 (H + 20, Dw5);
                            Put32 (H + 24, Dw6);
                            Put16 (H + 32, Slot | 0x8000u);
                            Put32 (H + 40, Phys + 64u);
                            Put16 (H + 44, FL | 0x8000u);
                            KwDmaCopyOut (d, BufOff, H, 64);
                            KwDmaCopyOut (d, BufOff + 64u, gDirectBuf, FL);
                            KwDmaWr32 (d, d->Tx0Off + Slot * 16u + 0, Phys);
                            KwDmaWr32 (d, d->Tx0Off + Slot * 16u + 4, (64u << 16) | DESC_LS0);
                            KwDmaWr32 (d, d->Tx0Off + Slot * 16u + 8, 0);
                            KwDmaWr32 (d, d->Tx0Off + Slot * 16u + 12, 0);
                            if (DeferDoorbell && (PendingDb != NULL)) {
                                *PendingDb = TRUE;
                            } else {
                                KwBarrier ();
                                KwWr (d, KW_TXR (0) + 8, Next);
                                d->TxBatchDoorbells++;
                            }

                            KwTx0MarkBusyLocked (d, Slot, Now);
                            d->Tx0Idx = Next;
                            if (Slot < 128u) {
                                d->Tx0IsEapol[Slot] = 0;
                                d->Tx0Probe[Slot]   = 0;
                                d->Tx0Is8023[Slot]  = 0;
                            }

                            if ((Fr[0] & 1u) != 0) {
                                d->TxBmc++;
                            }

                            d->DataSent[2]++;
                            d->TxData++;
                            d->Tx0DirectSent++;
                            d->LastTrafMs = Now;
                            if (d->Tx0DirectSent <= 4u) {
                                Info = KwEtInfo (Fr + 12, Len - 12u, &Extra);
                                KwFlog (d, 8u, FL, Info, Extra);   /* 8 = data sent directly on TX0 */
                            }

                            return TRUE;
                        } else {
                            d->Tx0RingFull++;
                        }
                    }
                }

                d->Tx0DirectFallback++;
            }

            if (gDqHead - gDqTail >= KW_DQ_N) {
                d->DataQDrop++;
                d->TxDrop++;
                return FALSE;
            }

            F = gDq[gDqHead % KW_DQ_N];
            if (Use8023 != 0) {
                RtlCopyMemory (F, Fr, Len);
                FL = Len;
                gDqFmt[gDqHead % KW_DQ_N] = 1u;   /* v0.2.27: native 802.3 frame for HW MAT on worker */
            } else {
                FL = KwBuildData80211 (d, Fr, Len, F);
                gDqFmt[gDqHead % KW_DQ_N] = 0u;
            }
            gDqLen[gDqHead % KW_DQ_N]  = (USHORT)FL;
            gDqMode[gDqHead % KW_DQ_N] = (UCHAR)Mode;
            gDqHead++;
            d->LastTrafMs = KwNowMs ();
            if ((Fr[0] & 1u) != 0) {
                d->TxBmc++;
            }

            if (Et == 0x888Eu) {
                d->TxEapol++;
            }

            Info = KwEtInfo (Fr + 12, Len - 12u, &Extra);
            KwFlog (d, 7u, FL, Info, Extra);       /* 7 = data queued for the 802.11 path */
            return TRUE;
        }
    }

    Slot = d->Tx0Idx;
    Next = (Slot + 1u) % d->Tx0N;
    Now  = KwNowMs ();
    if (!KwTx0HasSpaceLocked (d, Slot, Next, Now)) {
        d->TxDrop++;                              /* ring full or MAC still reading this buffer */
        return FALSE;
    }

    Widx   = KW_WIDX_AP;                          /* v0.2.2: an infrastructure STA sends broadcast too as a unicast ToDS frame
                                                     to the AP (pairwise key, acked) - gen4m qmDetermineStaRecIndex */
    Dw3    = (30u << 11);
    if ((Fr[0] & 1u) != 0) {
        d->TxBmc++;
    }

    {
        ULONG Extra;
        ULONG Info = KwEtInfo (Fr + 12, Len - 12u, &Extra);

        if (Et == 0x888Eu) {
            d->TxEapol++;
        }

        if ((Et == 0x888Eu) || (d->TxData < 4u)) {
            KwFlog (d, 3u, Len, Info, Extra);     /* 3 tx */
        }
    }

    if ((d->PtkSet != 0) && ((Et != 0x888Eu) || (d->GtkSet != 0))) {
        Dw3 |= (1u << 1);                         /* PROTECTED: EAPOL stays clear until both keys are in (4-way M2/M4) */
    }

    BufOff = d->Tx0Buf + Slot * d->Tx0Stride;
    Phys   = (ULONG)d->DmaPhys + BufOff;
    RtlZeroMemory (H, sizeof (H));
    {
        ULONG FixEap = ((Et == 0x888Eu) && (d->EapolRate != 0)) ? 1u : 0u;
        ULONG FixIdx = (d->ApBand == 2u) ? 1u : 0u;   /* v0.2.24: 1 = 6M OFDM on 5 GHz, 0 = 1M CCK on 2.4 GHz */
        ULONG HwBand = (d->TxdFix != 0) ? ((ULONG)d->HwBandIdx & 3u) : 0u;
        ULONG EtOff  = (d->TxdFix != 0) ? 14u : 6u;   /* v0.2.22: gen4m nic_txd_v3_compose = (PseHdr 16 + 12) / 2 = 14 words */
        ULONG Dw2    = (2u << 4) | ((d->StaQos != 0) ? 8u : 0u) | (((d->TxdFix != 0) && (d->Tx0Retry == 0)) ? (30u << 16) : 0u);
        ULONG Dw6    = (d->TxdFix != 0)
                       ? ((1u << 2) | (1u << 10) | (d->Dw6Extra & 0xCu) |
                          ((FixEap != 0) ? ((1u << 25) | (FixIdx << 16)) : (1u << 28)))
                       : ((1u << 4) | (d->Dw6Extra & 0xCu));

        Put32 (H + 0, (32u + Len) | (EtOff << 16) | (0u << 23) | (1u << 25));   /* bytes | EtherType offset | PKT_FT TXD | Q AC1(BE) */
        Put32 (H + 4, Widx | (HwBand << 12) | (0u << 14) | ((Et >= 0x600u) ? (1u << 20) : 0u) | ((FixEap != 0) ? (1u << 31) : 0u));
                                                      /* wlan idx | TGID | HDR non-802.11 | Ethernet II [| fixed rate] */
        Put32 (H + 8, Dw2);                           /* type data, subtype data/QoS [| lifetime 30] */
        Put32 (H + 12, Dw3);
        Put32 (H + 24, Dw6);                          /* v0.2.22: DAS | MSDU_count 1 [15:10] | BW20+FixIdx or VTA */
        if (Et == 0x888Eu) {                          /* v0.2.6: lowest basic rate + TX status so we see the ACK */
            Put32 (H + 20, (0x60u | (0u << 3) | (d->EapolSent[0] & 7u)) | (1u << 9));   /* PID 0x60|mode 0|n | TXS_TO_MCU */
        }
    }

    d->Tx0IsEapol[Slot & 127u] = (UCHAR)(Et == 0x888Eu);
    d->Tx0Probe[Slot & 127u]   = 0;               /* v0.2.22: clear any stale probe tag on slot reuse */
    d->Tx0Is8023[Slot & 127u]  = 0;               /* v0.2.27 */
    Put16 (H + 32, Slot | 0x8000u);               /* append: MSDU id 0 = slot | valid */
    Put32 (H + 40, Phys + 64u);                   /* ptr0 = frame */
    Put16 (H + 44, Len | 0x8000u);                /* len0 | ML */
    KwDmaCopyOut (d, BufOff, H, 64);
    KwDmaCopyOut (d, BufOff + 64u, Fr, Len);
    KwDmaWr32 (d, d->Tx0Off + Slot * 16u + 0, Phys);
    KwDmaWr32 (d, d->Tx0Off + Slot * 16u + 4, (64u << 16) | DESC_LS0);
    KwDmaWr32 (d, d->Tx0Off + Slot * 16u + 8, 0);
    KwDmaWr32 (d, d->Tx0Off + Slot * 16u + 12, 0);
    if (DeferDoorbell && (PendingDb != NULL)) {
        *PendingDb = TRUE;
    } else {
        KwBarrier ();
        KwWr (d, KW_TXR (0) + 8, Next);
        d->TxBatchDoorbells++;
    }

    KwTx0MarkBusyLocked (d, Slot, Now);
    d->Tx0Idx = Next;
    d->TxData++;
    return TRUE;
}

/* raw packet (TXD + 802.11 frame) on TX15 */
static BOOLEAN KwTx15 (KW_DEV *d, const UCHAR *Pkt, ULONG Len)
{
    ULONG BufOff;
    ULONG DescOff;
    ULONG Next;
    ULONG t;

    if ((Len == 0) || (Len > L_TXBUF_STRIDE)) {
        return FALSE;
    }

    BufOff  = L_OFF_TXBUF + d->CmdIdx * L_TXBUF_STRIDE;
    DescOff = L_OFF_TXCMD + d->CmdIdx * 16u;
    KwDmaCopyOut (d, BufOff, Pkt, Len);
    KwDmaWr32 (d, DescOff + 0, (ULONG)(d->DmaPhys + BufOff));
    KwDmaWr32 (d, DescOff + 4, (Len << 16) | DESC_LS0);
    KwDmaWr32 (d, DescOff + 8, 0);
    KwDmaWr32 (d, DescOff + 12, 0);
    KwBarrier ();
    Next = (d->CmdIdx + 1) % L_NCMD;
    KwWr (d, KW_TXR (RING_CMD) + 8, Next);
    d->CmdIdx = Next;
    for (t = 0; t < 200; t++) {
        if (KwRd (d, KW_TXR (RING_CMD) + 12) == Next) {
            return TRUE;
        }

        KwEvtPump (d);                            /* v0.2.14 */
        KwSleepMs (1);
    }

    d->CmdStuck++;
    KwKlog (d, 0x2Au, Len, d->TxData);            /* v0.2.19: a frame TX15 did not take within 200 ms */
    if (d->StuckFirstMs == 0) {                   /* v0.2.14: frames on TX15 count as well */
        d->StuckFirstMs = ((ULONG)KwNowMs () - d->ConnT0) | 1u;
        d->StuckSta     = ((ULONG)d->StaState << 16) | (d->TxData & 0xFFFFu) | 0x80000000u;
        if (d->StaState != KW_STA_IDLE) {
            KwKlogSnap ();
        }
    }

    return FALSE;
}

/* management frame (802.11 header 24 B + body): original MCU-port TXD: PKT_FT 2, Q_IDX 1, HDR_FORMAT 2, DIS_MAT */
/* v0.2.3: one management frame on TX0 (cut-through, TXD 32 + append 32 + frame), queue ALTX0 0x10 like mt76 mt7996 */
static BOOLEAN KwTx0Mgmt (KW_DEV *d, const UCHAR *Txd, const UCHAR *F, ULONG FL)
{
    UCHAR     H[64];
    ULONG     Slot;
    ULONG     Next;
    ULONG     BufOff;
    ULONG     Phys;
    KIRQL     Irql;
    BOOLEAN   Ok = FALSE;
    ULONGLONG Now;

    if ((d->KwhVer != KWH_VERSION2) || (d->Tx0N == 0) || (FL + 64u > d->Tx0Stride)) {
        return FALSE;
    }

    KeAcquireSpinLock (&gTxLock, &Irql);
    Slot = d->Tx0Idx;
    Next = (Slot + 1u) % d->Tx0N;
    Now  = KwNowMs ();
    if (KwTx0HasSpaceLocked (d, Slot, Next, Now)) {
        BufOff = d->Tx0Buf + Slot * d->Tx0Stride;
        Phys   = (ULONG)d->DmaPhys + BufOff;
        RtlCopyMemory (H, Txd, 32);
        RtlZeroMemory (H + 32, 32);
        Put16 (H + 32, Slot | 0x8000u);           /* append: MSDU id = slot | valid */
        Put32 (H + 40, Phys + 64u);               /* ptr0 = 802.11 frame */
        Put16 (H + 44, FL | 0x8000u);             /* len0 | ML */
        KwDmaCopyOut (d, BufOff, H, 64);
        KwDmaCopyOut (d, BufOff + 64u, F, FL);
        KwDmaWr32 (d, d->Tx0Off + Slot * 16u + 0, Phys);
        KwDmaWr32 (d, d->Tx0Off + Slot * 16u + 4, (64u << 16) | DESC_LS0);
        KwDmaWr32 (d, d->Tx0Off + Slot * 16u + 8, 0);
        KwDmaWr32 (d, d->Tx0Off + Slot * 16u + 12, 0);
        KwBarrier ();
        KwWr (d, KW_TXR (0) + 8, Next);
        KwTx0MarkBusyLocked (d, Slot, Now);
        d->Tx0Idx = Next;
        if (Slot < 128u) {
            d->Tx0IsEapol[Slot] = 0;              /* v0.2.22: clear any stale 802.3 EAPOL tag on slot reuse */
            d->Tx0Probe[Slot]   = (UCHAR)d->Tx0NextProbe;   /* v0.2.20 */
            d->Tx0Is8023[Slot]  = 0;              /* v0.2.27 */
        }

        Ok               = TRUE;
    }

    KeReleaseSpinLock (&gTxLock, Irql);
    return Ok;
}

/* management frame (802.11 header 24 B + body). v0.2.2 got no auth answer at all, so v0.2.3 has three paths:
   0  gen4m connac3 (nic_txd_v3 + halWpdmaWriteCmd): TX15, PKT_FT 2, Q_IDX 0 (MCU_Q0), 802.11 header, fixed rate idx 0
   1  v0.2.2: TX15, PKT_FT 2, Q_IDX 1, no fixed rate
   2  mt76 mt7996: TX0 data ring, PKT_FT 0 (cut-through), Q_IDX 0x10 (ALTX0), fixed rate idx 0
   every path asks for a TX status (PID + TXS_TO_MCU) so the firmware reports whether the frame went out / was acked */
/* v0.2.7: any 802.11 frame (24 B or 26 B QoS header) on mgmt path Mode 0/1/2/3 with the given PID; worker thread only */
static BOOLEAN KwTx80211PidF (KW_DEV *d, const UCHAR *F, ULONG FL, ULONG Mode, ULONG Pid, ULONG Flags)
{
    static UCHAR P[32 + 1600];
    ULONG        Fc;
    ULONG        IsData;
    ULONG        IsQosData;
    ULONG        HdrWords;
    ULONG        FixRate;
    ULONG        FixIdx;
    ULONG        HwBand;
    ULONG        EtOff;
    ULONG        QIdx;
    ULONG        Dw2;
    ULONG        Dw3;
    ULONG        Dw6;
    ULONG        SwSn = 0;

    if ((FL > 1600u) || (FL < 24u) || (Mode > 4u)) {
        return FALSE;
    }

    Fc        = (ULONG)F[0] | ((ULONG)F[1] << 8);
    IsData    = (((Fc >> 2) & 3u) == 2u) ? 1u : 0u;
    IsQosData = ((IsData != 0) && ((Fc & 0x0080u) != 0) && (FL >= 26u)) ? 1u : 0u;
    HdrWords  = (IsQosData != 0) ? 13u : 12u;     /* v0.2.24: 26 B QoS Data -> 13 half-words (gen4m nic_txd_v3_compose) */
    FixRate   = ((Mode != 1u) && ((Flags & KW_TXF_NOFIX) == 0)) ? 1u : 0u;
    FixIdx    = ((Flags & KW_TXF_FIX2T) != 0) ? 8u : ((d->ApBand == 2u) ? 1u : 0u);
                                                  /* v0.2.25: 8 = 6M OFDM 2T CDD, 1 = 6M OFDM 1T on 5 GHz, 0 = 1M CCK on 2.4 GHz */
    HwBand    = (d->TxdFix != 0) ? ((ULONG)d->HwBandIdx & 3u) : 0u;   /* v0.2.24: DBDC TGID in DW1[13:12] */
    EtOff     = (d->TxdFix != 0)
                ? (((IsData != 0) && (FL >= ((IsQosData != 0) ? 34u : 32u))) ? ((IsQosData != 0) ? 24u : 23u) : 20u)
                : 0u;
    QIdx      = ((Mode == 0u) && ((Flags & KW_TXF_ALTX15) != 0)) ? 0x10u
                : (Mode == 0u) ? 0u : (Mode == 1u) ? 1u : (Mode == 2u) ? 0x10u : (Mode == 3u) ? 0u : 1u;
    {
        ULONG RemTm;
        ULONG TxLim;

        if ((Flags & KW_TXF_SHORT) != 0) {
            if ((Mode >= 2u) && (d->Tx0Retry != 0)) {
                RemTm = 0u;                       /* v0.2.26: gen4m TC0..3 remTxTimeMs=0, txCntLimit=30 on TX0 */
                TxLim = d->Tx0Retry & 31u;
            } else {
                RemTm = 8u;                       /* TX15 MCU (or SwTx0Retry=0): 512 ms / 7 tries */
                TxLim = 7u;
            }
        } else {
            RemTm = 30u;
            TxLim = 30u;
        }

        Dw2 = ((Fc >> 4) & 0xFu) | (((Fc >> 2) & 3u) << 4) | (RemTm << 16) |
              (((Flags & KW_TXF_FORCERTS) != 0) ? (1u << 12) : 0u);
        Dw3 = (TxLim << 11) | (((Flags & KW_TXF_PROTECT) != 0) ? 2u : 0u);
    }
    if ((Flags & KW_TXF_SWSN) != 0) {
        SwSn = (++d->MgmtSwSn) & 0xFFFu;
        Dw3 |= (1u << 31) | (SwSn << 16);         /* v0.2.25: SN_VLD | SW_SN (gen4m MSDU_OPT_SW_SN) */
    }
    Dw6       = (d->TxdFix != 0)
                ? ((1u << 2) | (1u << 3) | ((IsData != 0) ? (1u << 10) : 0u) |
                   ((FixRate != 0) ? ((1u << 25) | (FixIdx << 16)) : (1u << 28)))
                : ((1u << 3) | (1u << 4));        /* v0.2.22/24: CONNAC3 DW6 = DAS | DIS_MAT | MSDU_count | BW20+FixIdx or VTA */
    RtlZeroMemory (P, 32);
    /* mode 0 TX15 MCU Q0 (or ALTX0 0x10 with KW_TXF_ALTX15), 1 TX15 Q1, 2 TX0 ALTX0 (Q 0x10), 3 TX0 AC0 (Q 0) */
    Put32 (P + 0, (32u + FL) | (EtOff << 16) | ((Mode >= 2u) ? 0u : (2u << 23)) | (QIdx << 25));
    Put32 (P + 4, KW_WIDX_AP | (HwBand << 12) | (2u << 14) | (HdrWords << 16) | ((FixRate != 0) ? (1u << 31) : 0u));
                                                  /* TGID | 802.11 normal | 12/13 words [| fixed rate] */
    Put32 (P + 8, Dw2);                           /* subtype | type | [FORCE_RTS] | lifetime 30 (data: 8) x 64 TU */
    Put32 (P + 12, Dw3);                          /* 30 tries (data: 7) [| PROTECT] [| SN_VLD | SW_SN] */
    Put32 (P + 20, ((Pid != 0) ? (Pid | (1u << 9)) : 0u) |
                   (((Flags & KW_TXF_BYPASS) != 0) ? ((1u << 13) | (1u << 14)) : 0u));
                                                  /* [PID | TXS_TO_MCU (0 on steady TX0 data)] [| v0.2.21 bypass TX blocking] */
    Put32 (P + 24, Dw6);
    if (Mode >= 2u) {
        if ((Flags & KW_TXF_SWSN) != 0) {
            RtlCopyMemory (P + 32, F, FL);
            Put16 (P + 32 + 22, (USHORT)(SwSn << 4));
            return KwTx0Mgmt (d, P, P + 32, FL);
        }

        return KwTx0Mgmt (d, P, F, FL);
    }

    RtlCopyMemory (P + 32, F, FL);
    if ((Flags & KW_TXF_SWSN) != 0) {
        Put16 (P + 32 + 22, (USHORT)(SwSn << 4));
    }

    return KwTx15 (d, P, 32u + FL);
}

/* v0.2.20: one TX0 probe every 5 s while connected with keys (see KW_DEV ProbeOn).
   v0.2.21: 6 kinds - 0 null ALTX0, 1 null AC0, 2 prot ALTX0, 3 prot AC0, 4 mgmt action ALTX0, 5 null ALTX0 + bypass */
static VOID KwAltProbe (KW_DEV *d)
{
    UCHAR   F[24 + 8 + 16];
    ULONG   k, FL, i, Mode, Pid, Fl;
    BOOLEAN Ok;

    if ((d->ProbeOn == 0) || (d->StaState != KW_STA_CONNECTED) || (d->PtkSet == 0) || (d->KwhVer != KWH_VERSION2) ||
        (KwNowMs () - d->ProbeMs < 5000u)) {
        return;
    }

    if ((d->ProbeOn >= 2u) && (d->DataModeOk == 3u) && (d->DataAck[2] >= 16u)) {
        ULONGLONG NowMs = KwNowMs ();

        if (((d->LastTrafMs != 0) && ((NowMs <= d->LastTrafMs) || (NowMs - d->LastTrafMs < 2000u))) ||
            ((d->LastRxMs != 0) && ((NowMs <= d->LastRxMs) || (NowMs - d->LastRxMs < 2000u)))) {
            return;                               /* v0.2.32: defer 1 Mbps CCK probes during active traffic once TX0 is proven */
        }
    }

    d->ProbeMs = KwNowMs ();
    k = d->ProbeSeq % KW_PROBE_N;
    RtlZeroMemory (F, sizeof (F));
    F[0] = ((k == 2u) || (k == 3u)) ? 0x08u : (k == 4u) ? 0xD0u : 0x48u;   /* data / action / Null data */
    F[1] = ((k == 2u) || (k == 3u)) ? 0x41u : (k == 4u) ? 0x00u : 0x01u;   /* ToDS [| protected] / none */
    RtlCopyMemory (F + 4, d->Bssid, 6);
    RtlCopyMemory (F + 10, d->OwnMac, 6);
    RtlCopyMemory (F + 16, d->Bssid, 6);
    Put16 (F + 22, (USHORT)((d->ProbeSeq & 0xFFFu) << 4));
    FL = 24;
    if ((k == 2u) || (k == 3u)) {
        F[24] = 0xAA; F[25] = 0xAA; F[26] = 0x03;  /* LLC/SNAP + EtherType 88B5 + 16 bytes */
        F[30] = 0x88; F[31] = 0xB5;
        for (i = 0; i < 16u; i++) {
            F[32 + i] = (UCHAR)(0xC0u + i);
        }

        FL = 48;
    } else if (k == 4u) {
        F[24] = 127;                               /* vendor-specific action, MediaTek OUI 00:0C:E7, 4 bytes - ignored by APs */
        F[25] = 0x00; F[26] = 0x0C; F[27] = 0xE7;
        F[28] = 0x4B; F[29] = 0x57; F[30] = 0x00; F[31] = (UCHAR)(d->ProbeSeq & 0xFFu);
        FL = 32;
    }

    Mode = ((k == 1u) || (k == 3u)) ? 3u : 2u;
    /* v0.2.22: MT6653 valid host TXS PID range is 0x01..0x7F (gen4m TXS_PID_MIN/MAX = {1,0x20}..{0x1F,0x7F});
       v0.2.21 used 0xA0..0xCF which firmware never forwarded back for TX0 probes (ProbeMgmtAltx got stat 0 with no TXS).
       Map the 6 probe kinds into 0x20..0x37 (4 sequence values each). */
    Pid  = 0x20u | (k << 2) | ((d->ProbeSeq / KW_PROBE_N) & 3u);
    Fl   = ((k == 2u) || (k == 3u)) ? KW_TXF_PROTECT : (k == 5u) ? KW_TXF_BYPASS : 0u;
    d->Tx0NextProbe = k + 1u;
    Ok = KwTx80211PidF (d, F, FL, Mode, Pid, Fl);
    d->Tx0NextProbe = 0;
    if (Ok) {
        d->ProbeTx[k]++;
    } else {
        d->ProbeSendFail[k]++;
    }

    KwKlog (d, 0x42u, k, Ok ? 1u : 0u);
    d->ProbeSeq++;
}

/* v0.2.27: safe native 802.3 HW MAT probe (HDR_FORMAT=0, DIS_MAT=0, Q_IDX=Tx0Q, Et=0x88B5, PID 0x38..0x3B).
   Runs every 2 s while connected with keys (up to 6 tries) until 2 TXS status 0 ACKs prove HW MAT works. */
static VOID KwProbe8023 (KW_DEV *d)
{
    UCHAR   F[60];
    ULONG   i;
    ULONG   Pid;
    ULONG   FixRate;
    KIRQL   Irql;
    BOOLEAN Ok;

    if ((d->Tx8023On == 0) || (d->StaState != KW_STA_CONNECTED) || (d->PtkSet == 0) || (d->GtkSet == 0) ||
        (d->KwhVer != KWH_VERSION2) || (d->Tx0N == 0) || (d->TxdFix == 0) ||
        (d->Tx8023Active != 0) || (d->Tx8023Blocked != 0) || (d->Probe8023ConnSent >= 6u) ||
        (KwNowMs () - d->Probe8023Ms < 2000u)) {
        return;
    }

    d->Probe8023Ms = KwNowMs ();
    RtlCopyMemory (F + 0, d->Bssid, 6);
    RtlCopyMemory (F + 6, d->OwnMac, 6);
    F[12] = 0x88u;                                /* IEEE 802.1 Local Experimental EtherType (dropped by AP/router) */
    F[13] = 0xB5u;
    for (i = 0; i < 46u; i++) {
        F[14u + i] = (UCHAR)(0xE0u + (i & 0x1Fu));
    }

    Pid     = 0x38u | (d->Probe8023Sent & 3u);
    FixRate = (d->Tx0Stage != 1u) ? 1u : 0u;
    KeAcquireSpinLock (&gTxLock, &Irql);
    Ok = KwTx0Send8023Locked (d, F, sizeof (F), Pid, FixRate, KW_PROBE_N + 1u, FALSE);
    KeReleaseSpinLock (&gTxLock, Irql);
    if (Ok) {
        d->Probe8023Sent++;
        d->Probe8023ConnSent++;
    } else {
        d->Probe8023Fail++;
    }

    KwKlog (d, 0x46u, Pid, Ok ? 1u : 0u);
}

/* v0.2.21: the probe kind of a TX status PID, or KW_PROBE_N (v0.2.22: 0x20..0x37) */
static ULONG KwProbeKind (ULONG Pid)
{
    if ((Pid >= 0x20u) && (Pid < 0x20u + KW_PROBE_N * 4u)) {
        return (Pid - 0x20u) >> 2;
    }

    return KW_PROBE_N;
}

/* v0.2.21: start a fresh health window for TX0 data */
static VOID KwTx0WinReset (KW_DEV *d)
{
    ULONG Now = (ULONG)KwNowMs ();

    d->WinT0    = Now;
    d->NakRunT0 = Now;
    d->WinSent  = 0;
    d->WinAck   = 0;
    d->WinNak   = 0;
    d->NakRun   = 0;
    d->WinLost0 = d->DataTxsLost;
}

/* v0.2.21: a data-kind probe (0 1 2 3 5) got its second TX status ok -> move data to TX0 */
static VOID KwTx0Promote (KW_DEV *d, ULONG Pk)
{
    if ((d->PromoteOn == 0) || (d->Tx0Blocked != 0) || (d->DataTxMode != 3u) || (d->DataModeOk == 3u) || (Pk == 4u) ||
        (Pk >= KW_PROBE_N) || (d->ProbeTxs[Pk][0] < 2u)) {
        return;
    }

    d->Tx0Q        = ((Pk == 1u) || (Pk == 3u)) ? ((d->Tx0Q == 3u) ? 3u : 4u) : 2u;
    d->Tx0Flags    = (Pk == 5u) ? KW_TXF_BYPASS : 0u;
    d->Tx0Stage    = (d->Tx0AutoRate != 0) ? 1u : 2u;   /* a fresh chance for auto rate on the proven queue */
    d->Tx0PromKind = Pk;
    d->Tx0Promotes++;
    d->DataModeOk  = 3u;
    KwTx0WinReset (d);
    KwKlog (d, 0x43u, Pk, (d->Tx0Q << 8) | d->Tx0Stage);
}

/* v0.2.21 / v0.2.23: TX0 data health; called by the worker.
   Why bits: 1 naks, 2 no ack in time, 4 lost statuses, 8 nak run.
   v0.2.23: require a >= 500 ms grace period after a stage change so in-flight frames from Stage 1 cannot trip Stage 2
   32 ms later, require sustained failure (>= 3 s continuous NAKs) once TX0 is proven (DataAck[2] >= 16), never demote
   a proven TX0 path back to TX15 MCU (unless SwTx0Demote = 1), and auto-recover Stage 2 -> Stage 1 after 15 s healthy
   if Stage 1 previously worked (Tx0Stage1Ack >= 16). */
static VOID KwTx0Health (KW_DEV *d)
{
    ULONG Now    = (ULONG)KwNowMs ();
    ULONG Proven = (d->DataAck[2] >= 16u) ? 1u : 0u;
    ULONG Why    = 0;

    if (d->DataModeOk != 3u) {
        return;
    }

    if ((d->Tx0Stage == 2u) && (d->Tx0AutoRate != 0) && (d->Tx0Stage1Ack >= 16u) &&
        (d->WinAck >= 16u) && (d->NakRun == 0) && ((Now - d->WinT0) >= 15000u)) {
        d->Tx0Stage = 1u;
        d->Tx0StageUps++;
        KwTx0WinReset (d);
        KwKlog (d, 0x44u, 3u, d->Tx0StageUps);
        return;
    }

    if (Proven == 0) {
        if (d->WinAck == 0) {
            if ((d->WinNak >= 8u) && ((Now - d->WinT0) >= 500u)) {
                Why |= 1u;
            }

            if ((d->WinSent >= 24u) && ((Now - d->WinT0) > 1500u)) {
                Why |= 2u;
            }

            if (((d->DataTxsLost - d->WinLost0) >= 16u) && ((Now - d->WinT0) >= 500u)) {
                Why |= 4u;
            }
        }

        if ((d->NakRun >= 32u) && ((Now - d->NakRunT0) >= 1500u)) {
            Why |= 8u;
        }
    } else {
        if ((d->NakRun >= 32u) && ((Now - d->NakRunT0) >= 3000u)) {
            Why |= 8u;
        }

        if ((d->WinAck == 0) && (d->WinNak >= 16u) && ((Now - d->WinT0) >= 3000u)) {
            Why |= 1u;
        }
        /* v0.2.25: do not trigger Why |= 2 (no TXS ACK) on proven TX0 - TX A-MPDU suppresses TXS_TO_MCU */
    }

    if ((d->Tx8023Active != 0) && (d->Tx8023FreeErrRun >= 16u)) {
        Why |= 16u;                               /* v0.2.27: sustained HW free-done drops on native 802.3 HW MAT */
    }

    if (Why == 0) {
        return;
    }

    d->Tx0LastWhy = Why;
    if (d->Tx8023Active != 0) {                   /* v0.2.27: demote 802.3 HW MAT -> proven 802.11 QoS before Stage 2 */
        d->Tx8023Active     = 0;
        d->Tx8023Blocked    = 1u;
        d->Tx8023Demotes++;
        d->Tx8023FreeErrRun = 0;
        KwTx0WinReset (d);
        KwKlog (d, 0x49u, Why, d->Tx8023Sent);
        return;
    }

    if (d->Tx0Stage == 1u) {
        d->Tx0Stage = 2u;                         /* auto rate failed: same queue, fixed lowest rate */
        d->Tx0StageDowns++;
        KwTx0WinReset (d);
        KwKlog (d, 0x44u, 1u, Why);
        return;
    }

    if ((Proven != 0) && (d->Tx0DemoteOn == 0)) {
        KwTx0WinReset (d);                        /* v0.2.23: never dump proven TX0 traffic back onto TX15 MCU */
        return;
    }

    d->DataModeOk = 2u;                           /* back to the MCU path (only unproven TX0, or SwTx0Demote=1) */
    d->Tx0Blocked = 1u;
    d->Tx0Demotes++;
    KwKlog (d, 0x44u, 2u, Why);
}

static BOOLEAN KwTx80211Pid (KW_DEV *d, const UCHAR *F, ULONG FL, ULONG Mode, ULONG Pid)
{
    return KwTx80211PidF (d, F, FL, Mode, Pid, 0);
}

/* v0.2.11: which data mode is in use now */
static ULONG KwDataMode (KW_DEV *d)
{
    static const UCHAR Rot[3] = { 2, 1, 0 };      /* v0.2.12: ALTX0 (TX0 ring, no MCU quota) first */

    if (d->DataTxMode < 3u) {
        return d->DataTxMode;
    }

    if (d->DataModeOk != 0) {
        return d->DataModeOk - 1u;
    }

    return Rot[(d->DataCur < 3u) ? d->DataCur : 2u];
}

/* v0.2.11: worker - send the queued data frames; auto mode moves on when a mode gets no TX status 0 */
static VOID KwDataService (KW_DEV *d)
{
    static UCHAR F[KW_DQ_MAX];
    ULONG        FL;
    ULONG        Mode;
    ULONG        n;
    ULONG        Budget;
    ULONG        Now;
    ULONG        Lim;
    ULONG        m;
    KIRQL        Irql;
    BOOLEAN      Ok;
    BOOLEAN      SvcPendingDb = FALSE;            /* v0.2.31: batch TX0 doorbells across gDq 802.3 drain */

    Now = (ULONG)KwNowMs ();
    for (m = 1; m < 3u; m++) {                    /* a status that never comes must not block a path forever */
        if ((d->DataInFlight[m] != 0) && (Now - d->DataLastTxsMs[m] > 500u)) {
            d->DataTxsLost += d->DataInFlight[m];
            d->DataInFlight[m] = 0;
        }
    }

    for (Budget = 0; Budget < KW_DQ_N; Budget++) {
        ULONG IsEap;
        ULONG WantTxs;
        ULONG Pid;
        UCHAR Fmt;

        Mode = KwDataMode (d);                    /* the path in use NOW (auto may have moved on since queueing) */
        if (Mode == 1u) {
            Lim = d->McuInflightMax;
            if (d->DataInFlight[1] >= Lim) {
                break;                            /* MCU queue quota: wait for TX status; frames stay queued */
            }
        } else if ((Mode == 2u) && !((d->DataModeOk == 3u) && (d->DataAck[2] >= 16u))) {
            if (d->DataInFlight[2] >= 16u) {
                break;                            /* unproven TX0: wait for initial TXS proofs; proven TX0 uses HW ring flow control */
            }
        }

        KeAcquireSpinLock (&gTxLock, &Irql);
        if (gDqTail == gDqHead) {
            KeReleaseSpinLock (&gTxLock, Irql);
            break;
        }

        if ((Mode == 2u) && (d->DataModeOk == 3u) && (d->KwhVer == KWH_VERSION2) && (d->Tx0N != 0)) {
            ULONG     Slot  = d->Tx0Idx;
            ULONG     Next  = (Slot + 1u) % d->Tx0N;
            ULONGLONG Now64 = KwNowMs ();

            if (!KwTx0HasSpaceLocked (d, Slot, Next, Now64)) {
                KeReleaseSpinLock (&gTxLock, Irql);
                break;                            /* v0.2.23/28: TX0 ring momentarily full - keep frames queued in gDq */
            }
        }

        FL  = gDqLen[gDqTail % KW_DQ_N];
        Fmt = gDqFmt[gDqTail % KW_DQ_N];
        RtlCopyMemory (F, gDq[gDqTail % KW_DQ_N], FL);
        gDqTail++;
        if ((d->StaState == KW_STA_CONNECTED) && (Mode >= 1u) && (Mode <= 2u)) {
            n = d->DataSent[Mode]++;              /* v0.2.24: increment under gTxLock so Direct TX0 and worker never race */
        } else {
            n = 0;
        }
        KeReleaseSpinLock (&gTxLock, Irql);
        if ((d->StaState != KW_STA_CONNECTED) || (Mode < 1u) || (Mode > 2u)) {
            d->DataQDrop++;
            continue;
        }

        if (n == 0) {
            d->DataModeT0 = Now;
        }

        if (Fmt == 1u) {
            IsEap = ((FL >= 14u) && (F[12] == 0x88u) && (F[13] == 0x8Eu)) ? 1u : 0u;
        } else {
            ULONG EtPos = ((F[0] & 0x80u) != 0) ? 32u : 30u;   /* v0.2.24: QoS 26 B + LLC 6 B = 32, else 30 */

            IsEap = ((FL >= EtPos + 2u) && (F[EtPos] == 0x88u) && (F[EtPos + 1u] == 0x8Eu)) ? 1u : 0u;
        }
        WantTxs = (Mode == 2u) ? KwTx0WantTxs (d, n, IsEap, Now) : 1u;

        if (WantTxs != 0) {
            if (d->DataInFlight[Mode] == 0) {
                d->DataLastTxsMs[Mode] = Now;     /* timeout counts from the first frame in flight */
            }

            if (Mode == 2u) {
                d->LastTx0TxsReqMs = Now;
            }

            d->DataInFlight[Mode]++;              /* v0.2.14: count it BEFORE the send - the TX status can now arrive
                                                     (event pump) while KwTx15 still waits for the DMA index */
            /* v0.2.22: data PID 0x08 + mode*8 + (n&7) (0x08..0x1F, inside gen4m OS data TXS range 0x01..0x1F) */
            Pid = (0x08u + (Mode << 3)) | (n & 7u);
        } else {
            Pid = 0u;                             /* v0.2.23: steady TX0 data -> DW5=0 (no TXS_TO_MCU), matching gen4m */
        }

        if ((Fmt == 1u) && (Mode == 2u) && (d->Tx8023Active != 0) && (d->TxdFix != 0) && (d->Tx0Stage == 1u) && (IsEap == 0)) {
            BOOLEAN Defer = (d->TxBatchOn != 0) ? TRUE : FALSE;

            if (WantTxs != 0) {
                d->WinSent++;
                d->DataTxsReq++;
            }

            KeAcquireSpinLock (&gTxLock, &Irql);
            Ok = KwTx0Send8023Locked (d, F, FL, Pid, 0u, 0u, Defer);
            if (Ok && Defer) {
                SvcPendingDb = TRUE;
            }
            KeReleaseSpinLock (&gTxLock, Irql);
            if (Ok) {
                d->Tx8023Sent++;
            }
        } else {                                  /* v0.2.21: mode 2 = TX0 with the promoted queue / flags / rate stage */
            static UCHAR F11[KW_DQ_MAX];
            const UCHAR *SendF  = F;
            ULONG        SendFL = FL;
            ULONG        Fl     = KW_TXF_PROTECT | KW_TXF_SHORT;
            ULONG        Pm     = (Mode == 1u) ? 0u : ((d->Tx0Q == 4u) ? 4u : ((d->Tx0Q == 3u) ? 3u : 2u));

            if (SvcPendingDb) {
                KeAcquireSpinLock (&gTxLock, &Irql);
                KwBarrier ();
                KwWr (d, KW_TXR (0) + 8, d->Tx0Idx);
                d->TxBatchDoorbells++;
                KeReleaseSpinLock (&gTxLock, Irql);
                SvcPendingDb = FALSE;
            }

            if (Fmt == 1u) {                      /* v0.2.27: 802.3 demoted while queued -> seamlessly wrap as 802.11 */
                SendFL = KwBuildData80211 (d, F, FL, F11);
                SendF  = F11;
            }

            if (Mode == 2u) {
                Fl |= d->Tx0Flags;
                Fl |= (d->Tx0Stage == 1u) ? KW_TXF_NOFIX : 0u;   /* stage 1 auto rate, else fixed lowest */
                if (WantTxs != 0) {
                    d->WinSent++;
                    d->DataTxsReq++;
                }
            } else {
                Fl |= (d->DataFixRate == 0) ? KW_TXF_NOFIX : 0u;
            }

            Ok = KwTx80211PidF (d, SendF, SendFL, Pm, Pid, Fl);
        }

        if (!Ok) {
            if ((WantTxs != 0) && (d->DataInFlight[Mode] != 0)) {
                d->DataInFlight[Mode]--;
            }

            d->DataSendFail++;
            d->TxDrop++;
            if ((d->DataTxMode >= 3u) && (d->DataModeOk != Mode + 1u)) {
                d->DataBad |= 1u << Mode;         /* auto: a path whose ring does not take frames is not used again */
            }

            if (Mode == 1u) {
                break;                            /* never keep hammering the command ring */
            }
        } else {
            d->TxData++;
            d->LastTrafMs = KwNowMs ();
        }
    }

    if (SvcPendingDb) {                           /* v0.2.31: single batched TX0 doorbell for drained gDq 802.3 burst */
        KeAcquireSpinLock (&gTxLock, &Irql);
        KwBarrier ();
        KwWr (d, KW_TXR (0) + 8, d->Tx0Idx);
        d->TxBatchDoorbells++;
        KeReleaseSpinLock (&gTxLock, Irql);
    }

    KwTx0Health (d);                              /* v0.2.21 */

    /* auto: give a mode up when 8 TX statuses came back and none was 0, or when 16 frames got no status 0 in 1 s.
       (TX status lags the sends - never decide on the send count alone, or a good mode is dropped by a burst) */
    if ((d->DataTxMode >= 3u) && (d->DataModeOk == 0) && (d->DataCur < 2u)) {
        Mode = KwDataMode (d);
        if (((d->DataBad >> Mode) & 1u) ||
            ((d->DataAck[Mode] == 0) &&
             ((d->DataNak[Mode] >= 8u) ||
              ((d->DataSent[Mode] >= 16u) && ((ULONG)KwNowMs () - d->DataModeT0 > 1000u))))) {
            d->DataCur++;
            d->DataModeT0 = (ULONG)KwNowMs ();
        }
    }
}

/* v0.2.13: before connect / disconnect / scan commands, let the data frames already handed to the MCU / ALTX0 finish
   (up to 400 ms, events are processed meanwhile so their TX status can come back). New data is not sent meanwhile:
   KwDataService only runs from the main loop. */
static VOID KwDataQuiesce (KW_DEV *d)
{
    ULONGLONG T0 = KwNowMs ();

    while ((d->DataInFlight[1] + d->DataInFlight[2]) != 0) {
        if (KwNowMs () - T0 >= 800u) {            /* v0.2.14: 800 (data lifetime is ~0.5 s) */
            d->QuiesceLeft = d->DataInFlight[1] + d->DataInFlight[2];
            d->DataTxsLost += d->QuiesceLeft;
            d->DataInFlight[1] = 0;
            d->DataInFlight[2] = 0;
            break;
        }

        while (KwEvtPoll (d)) {
            if (KwEvtIsFrame (d)) {
                KwHandleFrameEvt (d);
            } else if (!KwStaEvent (d)) {
                d->OtherEvents++;
            }
        }

        KwSleepMs (1);
    }

    d->QuiesceMs = (ULONG)(KwNowMs () - T0);
}

static BOOLEAN KwStaMgmtTxModeF (KW_DEV *d, const UCHAR *F, ULONG FL, ULONG Mode, ULONG Try, ULONG Flags)
{
    ULONG   Pid;
    BOOLEAN Ok;

    if ((FL > 1024u) || (FL < 24u) || (Mode > 2u)) {
        return FALSE;
    }

    Pid = 0x40u | (Mode << 3) | (Try & 7u);       /* PID tells the TX status which path / try it belongs to */
    d->MgmtLastPid = Pid;
    Ok  = KwTx80211PidF (d, F, FL, Mode, Pid, Flags);
    d->MgmtTxCnt[Mode]++;
    if (!Ok) {
        d->MgmtTxFail[Mode]++;
    }

    return Ok;
}

static BOOLEAN KwStaMgmtTxMode (KW_DEV *d, const UCHAR *F, ULONG FL, ULONG Mode, ULONG Try)
{
    return KwStaMgmtTxModeF (d, F, FL, Mode, Try, 0);
}

/* v0.2.7: EAPOL frame queued by KwTx8023 -> send it from the worker on the 802.11 path (EAPOL mode 1 = mgmt path 0, 2 = path 2) */
static VOID KwEapolService (KW_DEV *d)
{
    static UCHAR F[1600];
    ULONG        FL;
    ULONG        Mode;
    ULONG        n;
    KIRQL        Irql;

    if (gEapolPend == 0) {
        return;
    }

    KeAcquireSpinLock (&gTxLock, &Irql);
    FL   = gEapolLen;
    Mode = gEapolMode;
    RtlCopyMemory (F, gEapolBuf, FL);
    InterlockedExchange (&gEapolPend, 0);
    KeReleaseSpinLock (&gTxLock, Irql);
    if ((d->StaState != KW_STA_CONNECTED) || (Mode < 1u) || (Mode > 2u)) {
        return;
    }

    n = d->EapolSent[Mode]++;
    d->EapolSeq++;
    if (!KwTx80211Pid (d, F, FL, (Mode == 1u) ? 0u : 2u, 0x60u | (Mode << 3) | (n & 7u))) {
        d->EapolNak[Mode]++;
        d->TxDrop++;
    } else {
        d->TxData++;
    }
}

static BOOLEAN KwStaMgmtTx (KW_DEV *d, const UCHAR *F, ULONG FL)
{
    return KwStaMgmtTxModeF (d, F, FL, d->MgmtModeCur % 3u, 0, d->MgmtFlagsCur);
}

/* TX status: Src 1 legacy EVENT_ID_TX_DONE, 2 UNI STATUS_TO_HOST/TX_DONE, 3 RX packet type 0 (raw).
   v0.2.30/31: when Src==2 && TLen>=28 (gen4m nicUniEventStatusToHost -> EVENT_TX_DONE_T), capture
   T[12]=ucBw, T[13]=i1TxPwr (signed 7-bit 0.5 dBm), T[16..19]=u4TxDelay us (T[20..23]=TSF), T[24]=flags (AMPDU|EBF|IBF|PS). */
static VOID KwTxsRecord (KW_DEV *d, ULONG Src, const UCHAR *T, ULONG TLen)
{
    ULONG k   = d->TxsN % 16u;
    ULONG Ext = 0;

    if ((Src == 2u) && (TLen >= 28u)) {
        ULONG Dly = Le32 (T + 16u);

        if (Dly > 0x7FFFu) {
            Dly = 0x7FFFu;
        }

        Ext = 0x80000000u | (Dly << 16) | (((ULONG)T[24] & 0xFu) << 12) |
              (((ULONG)T[12] & 0xFu) << 8) | ((ULONG)T[13] & 0xFFu);
    }

    if ((d->Conn5gAuthActive != 0) && (T[0] >= 0x40u) && (T[0] <= 0x5Fu)) {   /* v0.2.25: capture per-try 5 GHz Auth TXS */
        ULONG TryIdx = T[0] & 7u;

        if (TryIdx < 6u) {
            d->Conn5gTxs[TryIdx] = ((ULONG)T[1] << 24) | ((ULONG)T[5] << 16) |
                                   (((ULONG)T[6] | ((ULONG)T[7] << 8)) & 0xFFFu);
        }

        if (Ext != 0) {
            d->Conn5gTxsPwr = Ext;
        }
    }

    if ((T[0] >= 0x08u) && (T[0] <= 0x1Fu)) {     /* v0.2.22: data frame, PID 0x08 + mode*8 + n (inside gen4m 0x01..0x1F) */
        ULONG M = ((T[0] - 0x08u) >> 3) & 3u;

        d->DataLastSt  = ((ULONG)T[1] << 8) | T[5];
        d->LastTxsRate = ((ULONG)T[6] | ((ULONG)T[7] << 8)) & 0xFFFu;   /* v0.2.24: observe actual HW RA rate code */
        if (Ext != 0) {
            d->LastTxsExt = Ext;                  /* v0.2.30: observe live HW TX power / BW / AMPDU / TxDelay */
        }
        if (M < 3u) {
            if (d->DataInFlight[M] != 0) {        /* v0.2.12 flow control */
                d->DataInFlight[M]--;
            }

            d->DataLastTxsMs[M] = (ULONG)KwNowMs ();
            if (T[1] == 0) {
                d->DataAck[M]++;
                if (d->DataModeOk == 0) {
                    d->DataModeOk = M + 1u;
                    if (M == 2u) {
                        KwTx0WinReset (d);        /* v0.2.21: rotation picked TX0 - watch it like a promotion */
                    }
                }

                if ((M == 2u) && (d->DataModeOk == 3u)) {
                    d->WinAck++;
                    d->NakRun = 0;
                    if (d->Tx0Stage == 1u) {
                        d->Tx0Stage1Ack++;
                    }
                }
            } else {
                d->DataNak[M]++;
                if ((M == 2u) && (d->DataModeOk == 3u)) {
                    if (d->NakRun == 0) {
                        d->NakRunT0 = (ULONG)KwNowMs ();
                    }

                    d->WinNak++;
                    d->NakRun++;
                }
            }
        }
    }

    if (KwProbeKind (T[0]) < KW_PROBE_N) {        /* v0.2.20: TX0 probe; v0.2.21: 6 kinds */
        ULONG Pk = KwProbeKind (T[0]);

        d->ProbeTxs[Pk][(T[1] < 7u) ? T[1] : 7u]++;
        d->ProbeTxsLast[Pk] = ((ULONG)T[0] << 16) | ((ULONG)T[1] << 8) | T[5];
        KwKlog (d, 0x41u, T[0], ((ULONG)T[1] << 8) | T[5]);
        if (T[1] == 0) {
            KwTx0Promote (d, Pk);                 /* v0.2.21 */
        }
    }

    if ((T[0] >= 0x38u) && (T[0] <= 0x3Bu)) {     /* v0.2.27: native 802.3 HW MAT probe TXS */
        d->Probe8023Txs[(T[1] < 7u) ? T[1] : 7u]++;
        d->Probe8023TxsLast = ((ULONG)T[0] << 16) | ((ULONG)T[1] << 8) | T[5];
        KwKlog (d, 0x47u, T[0], ((ULONG)T[1] << 8) | T[5]);
        if (T[1] == 0) {
            d->Probe8023ConnOk++;
            if ((d->Tx8023On != 0) && (d->Tx8023Blocked == 0) && (d->Tx8023Active == 0) &&
                (d->Probe8023ConnOk >= 2u)) {
                d->Tx8023Active     = 1u;
                d->Tx8023FreeErrRun = 0;
                KwTx0WinReset (d);
                KwKlog (d, 0x48u, d->Tx0Q, d->Probe8023ConnOk);
            }
        }
    }

    if ((T[0] >= 0x60u) && (T[0] <= 0x7Fu)) {     /* v0.2.6: EAPOL data frame; v0.2.7: PID 0x60 | mode << 3 | n */
        ULONG M = (T[0] >> 3) & 3u;

        d->EapolTxs[(T[1] < 7u) ? T[1] : 7u]++;
        KwKlog (d, 0x25u, T[0], ((ULONG)T[1] << 8) | T[5]);   /* v0.2.16 */
        d->EapolLastSt = ((ULONG)T[1] << 8) | T[5];
        if (M < 3u) {
            if (T[1] == 0) {
                d->EapolAck[M]++;
                d->EapolModeOk = M + 1u;
            } else {
                d->EapolNak[M]++;
            }
        }
    }

    d->Txs[k][0] = (Src << 28) | ((ULONG)T[0] << 16) | ((ULONG)T[1] << 8) | T[5];   /* pid, status, tx count */
    d->Txs[k][1] = ((ULONG)T[4] << 24) | (((ULONG)T[2] | ((ULONG)T[3] << 8)) & 0xFFFu) << 12 |
                   (((ULONG)T[6] | ((ULONG)T[7] << 8)) & 0xFFFu);                  /* widx, SN, rate */
    d->Txs[k][2] = Ext;
    d->TxsN++;
}

/* ---- events ------------------------------------------------------------ */

/* UNI events the station logic consumes: 0x27 CNM (grant/MBMC/NSS), 0x2C BA offload, 0x62 FW drop SSN,
   0x61 delay BAR, 0x12 ADD_KEY_DONE, 0x0F/0x2D TXS, 0x0C beacon timeout */
static BOOLEAN KwStaEvent (KW_DEV *d)
{
    UCHAR Eid = d->Evt[36];

    if ((Eid == 0x27) && (d->EvtLen >= 52u)) {    /* v0.2.25: loop all CNM TLVs (Tag 0 GRANT, Tag 4 MBMC, Tag 6 NSS) */
        ULONG o = 48u;

        while (o + 4u <= d->EvtLen) {
            ULONG Tag  = Le16 (d->Evt + o);
            ULONG TLen = Le16 (d->Evt + o + 2u);

            if ((TLen < 4u) || (o + TLen > d->EvtLen)) {
                break;
            }

            if ((Tag == 0) && (TLen >= 8u)) {
                d->Grant = 0x100u | d->Evt[o + 6u];   /* tag 0 GRANT: bss +4, token +5, status +6 */
                if (TLen >= 20u) {                    /* ch +7, band +9, dbdc +14, interval +16 */
                    d->GrantInfo = ((ULONG)d->Evt[o + 6u] << 24) | ((ULONG)d->Evt[o + 14u] << 16) |
                                   ((ULONG)d->Evt[o + 9u] << 8) | d->Evt[o + 7u];
                    d->GrantMs   = Le32 (d->Evt + o + 16u);
                    if ((d->Evt[o + 6u] == 0) && (d->Evt[o + 14u] < 3u)) {
                        d->HwBandIdx   = d->Evt[o + 14u];
                        d->HwBandValid = 1u;
                    }

                    if ((d->StaState == KW_STA_CONNECTING) && (d->Evt[o + 9u] == 2u)) {
                        d->Conn5gBcn     = 0;     /* v0.2.35: count the AP's beacons from the 5 GHz grant on */
                        d->Conn5gBcnRssi = 0;
                        d->Conn5gBcnAny5 = 0;
                        d->Conn5gBcnOn   = 1u;
                    }
                } else {
                    d->GrantInfo = ((ULONG)d->Evt[o + 6u] << 24) | 0xFFFFFFu;
                    d->GrantMs   = 0;
                }
            } else if ((Tag == 4u) && (TLen >= 16u)) {
                d->MbmcIdx = d->Evt[o + 14u];     /* gen4m nicUniEventChMngrHandleChEvent Tag 4 MBMC idx */
            }

            o += TLen;
        }

        return TRUE;
    }

    if ((Eid == 0x2C) && (d->EvtLen >= 52u)) {    /* v0.2.25: UNI BA_OFFLOAD (gen4m nicUniEventBaOffload) */
        ULONG o = 48u;

        while (o + 4u <= d->EvtLen) {
            ULONG Tag  = Le16 (d->Evt + o);
            ULONG TLen = Le16 (d->Evt + o + 2u);

            if ((TLen < 4u) || (o + TLen > d->EvtLen)) {
                break;
            }

            if ((Tag == 0u) && (TLen >= 14u)) {   /* Tag 0: RX_ADDBA (widx +4, win +6, seqctrl +10, tid +13) */
                ULONG Widx = d->Evt[o + 4u];
                ULONG Win  = Le16 (d->Evt + o + 6u);
                ULONG Ssn  = (Le16 (d->Evt + o + 10u) >> 4) & 0xFFFu;
                ULONG Tid  = d->Evt[o + 13u];

                if ((Widx == KW_WIDX_AP) && (Tid < KW_RXBA_TIDS)) {
                    KwRxBaAdd (d, Tid, Win, Ssn);
                }
            } else if ((Tag == 1u) && (TLen >= 7u)) {   /* Tag 1: RX_DELBA (widx +4, tid +6) */
                ULONG Widx = d->Evt[o + 4u];
                ULONG Tid  = d->Evt[o + 6u];

                if ((Widx == KW_WIDX_AP) && (Tid < KW_RXBA_TIDS)) {
                    KwRxBaDel (d, Tid);
                }
            } else if (Tag == 2u) {               /* Tag 2: TX_ADDBA (widx +4, tid +6, win +8, act +10, tidbm +11) */
                d->RxBaTxAdd++;
                if (TLen >= 12u) {
                    d->TxBaTid = d->Evt[o + 6u];
                    d->TxBaWin = Le16 (d->Evt + o + 8u);
                    d->TxBaAct = d->Evt[o + 10u];
                    d->TxBaMap = d->Evt[o + 11u];
                }
            }

            o += TLen;
        }

        return TRUE;
    }

    if ((Eid == 0x62) && (d->EvtLen >= 52u)) {    /* v0.2.25: UNI FW_DROP_SSN (gen4m nicUniEventFwDropSSN) */
        ULONG o = 48u;

        while (o + 4u <= d->EvtLen) {
            ULONG Tag  = Le16 (d->Evt + o);
            ULONG TLen = Le16 (d->Evt + o + 2u);

            if ((TLen < 4u) || (o + TLen > d->EvtLen)) {
                break;
            }

            if ((Tag == 0u) && (TLen >= 16u)) {
                ULONG Cnt = d->Evt[o + 4u];
                ULONG Max = (TLen - 8u) / 8u;
                ULONG i;

                if (Cnt > 10u) {
                    Cnt = 10u;
                }

                if (Cnt > Max) {
                    Cnt = Max;
                }

                for (i = 0; i < Cnt; i++) {
                    const UCHAR *E   = d->Evt + o + 8u + i * 8u;
                    ULONG        Sn  = Le16 (E) & 0xFFFu;
                    ULONG        Tid = E[2];
                    ULONG        Wi  = E[3];

                    if ((Wi == KW_WIDX_AP) && (Tid < KW_RXBA_TIDS) && (gRxBa != NULL) && (gRxBa->Tid[Tid].Active != 0)) {
                        d->RxBaFwDrop++;
                        KwRxBaAdvanceTo (d, Tid, Sn, TRUE);
                    }
                }
            }

            o += TLen;
        }

        return TRUE;
    }

    if (Eid == 0x61) {                            /* v0.2.25: UNI DELAY_BAR */
        return TRUE;
    }

    if (Eid == 0x04) {                            /* v0.2.32: UNI FW_LOG_2_HOST -> count without polluting EvRing */
        d->FwLogEvts++;
        if (d->Conn5gWin != 0) {
            KwFw5gCapture (d);                    /* v0.2.35 */
        }
        return TRUE;
    }

    if (Eid == 0x28) {                            /* v0.2.35: UNI MBMC {rsv 4} + tag 0 SWITCH_DONE {ok, bss bitmap, u16 bands} */
        d->MbmcEvts++;
        if ((d->EvtLen >= 56u) && (Le16 (d->Evt + 48u) == 0u) && (Le16 (d->Evt + 50u) >= 8u)) {
            d->MbmcLast = (ULONG)d->Evt[52] | ((ULONG)d->Evt[53] << 8) | ((ULONG)Le16 (d->Evt + 54u) << 16);
        } else {
            d->MbmcBadEvts++;
        }

        KwKlog (d, 0x5Au, d->MbmcLast, d->EvtLen);
        return TRUE;
    }

    if ((Eid == 0x29) || (Eid == 0x77)) {         /* v0.2.33/34: benign UNI BSS_IS_ABSENCE / UPDATE_LP + decode TxDelay payload */
        d->LpAbsEvts++;
        if ((Eid == 0x77) && (d->EvtLen >= 72u) && (Le16 (d->Evt + 48u) == 0u)) {
            ULONG Scen  = Le32 (d->Evt + 52u);
            ULONG Delay = d->Evt[64u];
            ULONG Pkt   = Le32 (d->Evt + 68u);

            d->LpLast = ((Scen & 0xFFu) << 24) | ((Delay & 0xFFu) << 16) | (Pkt & 0xFFFFu);
        } else if ((Eid == 0x29) && (d->LpLast == 0) && (d->EvtLen >= 50u)) {
            d->LpLast = (0x29u << 24) | (ULONG)Le16 (d->Evt + 48u);
        }

        return TRUE;
    }

    if (Eid == 0x35) {                            /* v0.2.32: UNI THERMAL_PROTECT (gen4m nicUniEventThermalProtect) */
        ULONG Tag = (d->EvtLen >= 50u) ? (ULONG)Le16 (d->Evt + 48u) : 0xFFu;

        d->ThermalEvts++;
        if (d->EvtLen >= 52u) {
            d->ThermalLast = Le32 (d->Evt + 48u);
        }

        KwEv (d, EV_EID, (0x35u << 8) | (Tag & 0xFFu));
        return TRUE;
    }

    if (Eid == 0x12) {
        d->KeyStatus = 0x100u | d->Evt[44];
        return TRUE;
    }

    if ((Eid == 0x0F) && (d->EvtLen >= 52)) {     /* legacy EVENT_ID_TX_DONE: payload after the 12 B event header */
        KwTxsRecord (d, 1, d->Evt + 44, (d->EvtLen > 44u) ? (d->EvtLen - 44u) : 0u);
        return TRUE;
    }

    if ((Eid == 0x2D) && (d->EvtLen >= 52u)) {    /* UNI STATUS_TO_HOST: loop all tag 0 TX_DONE TLVs (gen4m nicUniEventStatusToHost) */
        ULONG o   = 48u;
        ULONG Cnt = 0;

        while (o + 4u <= d->EvtLen) {
            ULONG Tag  = Le16 (d->Evt + o);
            ULONG TLen = Le16 (d->Evt + o + 2u);

            if ((TLen < 4u) || (o + TLen > d->EvtLen)) {
                break;
            }

            if ((Tag == 0) && (TLen >= 12u)) {
                KwTxsRecord (d, 2, d->Evt + o + 4u, TLen - 4u);
                Cnt++;
            }

            o += TLen;
        }

        if (Cnt > 1u) {
            d->Rx7Multi2d++;
        }

        if (Cnt != 0) {
            return TRUE;
        }
    }

    if (Eid == 0x0C) {
        if (d->StaState == KW_STA_CONNECTED) {
            ULONG     R   = ((d->EvtLen >= 53u) && (Le16 (d->Evt + 48) == 0)) ? d->Evt[52] : 0xFFu;   /* fixed {bss, pad3}, tag 0 {tag, len, reason} */
            ULONGLONG Now = KwNowMs ();
            ULONG     Age = (d->LastBssRxMs == 0) ? 0xFFFFFFFFu :
                            (ULONG)(((Now - d->LastBssRxMs) > 0xFFFFFFFFull) ? 0xFFFFFFFFull : (Now - d->LastBssRxMs));

            d->BcnTo++;
            d->BcnToReason = R;
            d->BcnToReasons |= (R < 31u) ? (1u << R) : 0x80000000u;
            d->BcnToAge = Age;
            if ((d->BcnFilterMs != 0) && (Age < d->BcnFilterMs)) {
                d->BcnToIgnored++;                /* v0.2.18: gen4m policy 1 - the AP is alive */
                KwKlog (d, 0x28u, R, Age);
            } else {
                KwKlog (d, 0x29u, R, Age);
                InterlockedExchange (&gLinkLost, 0x200);   /* beacon lost (0x10C / 0x10A = deauth / disassoc frame) */
            }
        }

        return TRUE;
    }

    return FALSE;
}

/* poll rings until a new management frame of the given subtype arrives (or Ms elapse) */
static BOOLEAN KwStaWaitMgmt (KW_DEV *d, ULONG Sub, ULONG Ms)
{
    ULONGLONG T0 = KwNowMs ();

    while (KwNowMs () - T0 < Ms) {
        if (KwStopping ()) {
            return FALSE;
        }

        KwDataPoll (d);
        while (KwEvtPoll (d)) {
            if (KwEvtIsFrame (d)) {
                KwHandleFrameEvt (d);
            } else if (d->Evt[36] == 0x0B) {
                d->Sleep0B++;
            } else if (!KwStaEvent (d)) {
                d->OtherEvents++;
            }
        }

        if ((d->MgmtNew != 0) && (d->MgmtLen >= 24) && ((((ULONG)d->Mgmt[0] >> 4) & 0xFu) == Sub)) {
            d->MgmtNew = 0;
            return TRUE;
        }

        KwSleepMs (1);
    }

    return FALSE;
}

/* ---- UNI builders ------------------------------------------------------- */

static ULONG KwRateBit (UCHAR R)
{
    switch (R & 0x7Fu) {
    case 2:   return 1u << 0;                     /* 1M */
    case 4:   return 1u << 1;                     /* 2M */
    case 11:  return 1u << 2;                     /* 5.5M */
    case 22:  return 1u << 3;                     /* 11M */
    case 12:  return 1u << 6;                     /* 6M */
    case 18:  return 1u << 7;
    case 24:  return 1u << 8;
    case 36:  return 1u << 9;
    case 48:  return 1u << 10;
    case 72:  return 1u << 11;
    case 96:  return 1u << 12;
    case 108: return 1u << 13;                    /* 54M */
    default:  return 0;
    }
}

/* STAREC for the AP (wlan idx 1): BASIC 20 + STATE 16 + PHY_INFO 12 + RA 16
   [+ v0.2.24: HT_INFO 8 + VHT_INFO 16 + BA_OFFLOAD 16 at STA_STATE_3] [+ HDR_TRANS 8, opt-in].
   v0.2.21: State bits 7:0 = STA state; KW_STAREC_SECURE = update of an existing record to PORT_SECURE (no EXTRA_INFO_NEW,
   so the firmware keeps the record and its keys). BASIC conn_state 2 (PORT_SECURE) at STA_STATE_3 when SwConnState 2. */
#define KW_STAREC_SECURE    0x100u

static ULONG KwStaRec (KW_DEV *d, ULONG State, LONG Rssi)
{
    UCHAR  P[8 + 20 + 16 + 12 + 16 + 8 + 16 + 16 + 8];
    UCHAR *T;
    LONG   Rcpi;
    ULONG  IsState3 = ((State & 0xFFu) == 2u) ? 1u : 0u;
    ULONG  UseHt    = ((IsState3 != 0) && (d->StaHt != 0)) ? 1u : 0u;
    ULONG  UseVht   = ((UseHt != 0) && (d->StaVht != 0)) ? 1u : 0u;
    ULONG  UseBa    = ((UseHt != 0) && (d->StaQos != 0) && (d->BaOffload != 0)) ? 1u : 0u;
    ULONG  BaseLen;
    ULONG  St;

    RtlZeroMemory (P, sizeof (P));
    P[0] = 0;                                     /* BSS 0 */
    P[1] = (UCHAR)KW_WIDX_AP;
    T    = P + 8;
    Put16 (T + 0, 0x00);                          /* BASIC */
    Put16 (T + 2, 20);
    Put32 (T + 4, 0x10002u);                      /* CONNECTION_INFRA_AP */
    T[8] = (UCHAR)((((State & 0xFFu) == 2u) && ((d->ConnStateMode == 2u) || ((State & KW_STAREC_SECURE) != 0))) ? 2u : 1u);
                                                  /* conn_state: 1 CONNECT, v0.2.21: 2 PORT_SECURE (mt76) */
    d->ConnStateSent = T[8];
    T[9] = (IsState3 != 0) ? d->StaQos : 0u;      /* v0.2.24: ucIsQos = 1 when WMM negotiated */
    Put16 (T + 10, d->Aid);
    RtlCopyMemory (T + 12, d->Bssid, 6);
    Put16 (T + 18, ((State & KW_STAREC_SECURE) != 0) ? 1u : 3u);   /* EXTRA_INFO_VER [| EXTRA_INFO_NEW] */
    T   += 20;
    Put16 (T + 0, 0x07);                          /* STATE_CHANGED */
    Put16 (T + 2, 16);
    T[4] = (UCHAR)(State & 0xFFu);                /* STA_STATE_1 = 0, STA_STATE_3 = 2 */
    T   += 16;
    Put16 (T + 0, 0x15);                          /* PHY_INFO */
    Put16 (T + 2, 12);
    Put16 (T + 4, d->BasicRates);
    T[6] = (UCHAR)(((d->ApBand == 2u) ? 0x08u : 0x03u) | ((UseHt != 0) ? 0x10u : 0u) | ((UseVht != 0) ? 0x20u : 0u));
                                                  /* OFDM : HR_DSSS | ERP [| HT 0x10 | VHT 0x20] */
    T[7] = (UseHt != 0) ? d->StaAmpduParam : 0u;  /* ucAmpduParam (gen4m nicUniCmdStaRecTagPhyInfo) */
    T[8] = (UCHAR)(d->RtsPolicy & 3u);            /* v0.2.29: ucRtsPolicy (gen4m default 3 = RTS_POLICY_LEGACY; 0 = v0.2.28 rollback) */
    Rcpi = (Rssi + 110) * 2;
    T[9] = (UCHAR)((Rcpi < 0) ? 0 : ((Rcpi > 220) ? 220 : Rcpi));
    T   += 12;
    Put16 (T + 0, 0x01);                          /* RA */
    Put16 (T + 2, 16);
    Put16 (T + 4, d->OpRates);
    if (UseHt != 0) {
        RtlCopyMemory (T + 6, d->StaHtMcs, 8);    /* aucRxMcsBitmask[8] (gen4m nicUniCmdStaRecTagRA) */
    }
    T   += 16;
    if (UseHt != 0) {
        Put16 (T + 0, 0x09);                      /* STA_REC_HT_INFO (8 B, gen4m nicUniCmdStaRecTagHtInfo) */
        Put16 (T + 2, 8);
        Put16 (T + 4, d->StaHtCap);
        Put16 (T + 6, d->StaHtExtCap);
        T += 8;
    }
    if (UseVht != 0) {
        Put16 (T + 0, 0x0A);                      /* STA_REC_VHT_INFO (16 B, gen4m nicUniCmdStaRecTagVhtInfo) */
        Put16 (T + 2, 16);
        Put32 (T + 4, d->StaVhtCap);
        Put16 (T + 8, d->StaVhtRxMcs);
        Put16 (T + 10, d->StaVhtTxMcs);
        T += 16;
    }
    if (UseBa != 0) {
        ULONG TxAmsdu = ((d->TxAmsduOn != 0) && ((d->BaOffload & 1u) != 0)) ? 1u : 0u;

        Put16 (T + 0, 0x16);                      /* STA_REC_BA_OFFLOAD (16 B, gen4m nicUniCmdStaRecTagBAOffload) */
        Put16 (T + 2, 16);
        T[4] = (UCHAR)(((d->BaOffload & 1u) != 0) ? 1u : 0u);   /* fgTxAmpduEn */
        T[5] = (UCHAR)(((d->BaOffload & 2u) != 0) ? 1u : 0u);   /* fgRxAmpduEn */
        T[6] = (UCHAR)TxAmsdu;                    /* v0.2.29: fgTxAmsduEn (CONNAC3 HW TX A-MSDU) */
        T[7] = 0;                                 /* fgRxAmsduEn = 0 (keep off until DupDiag confirms RxBaDup) */
        Put32 (T + 8, (TxAmsdu != 0) ? 11454u : 0u);   /* v0.2.29: u4MaxAmsduLen = 0x2CBE (gen4m default; FW clamps to AP HT Cap) */
        Put16 (T + 12, ((d->BaOffload & 1u) != 0) ? 64u : 0u);  /* u2TxBaSize = 64 (TX0 has 128 slots) */
        Put16 (T + 14, ((d->BaOffload & 2u) != 0)
               ? (USHORT)((d->RxBaWin != 0) ? d->RxBaWin : 32u) : 0u);   /* v0.2.26: u2RxBaSize = SwRxBaWin (default 64) */
        T += 16;
    }

    BaseLen = (ULONG)(T - P);
    if (d->StaHdrTrans != 1u) {
        St = KwStaUni (d, 0x03, 0x07, P, BaseLen);
    } else {
        Put16 (T + 0, 0x2B);                      /* STA_REC_HDR_TRANS (mt7925): from_ds 0, to_ds 1, dis_rx_hdr_tran 0 */
        Put16 (T + 2, 8);
        T[5] = 1;
        St = KwStaUni (d, 0x03, 0x07, P, BaseLen + 8u);
        if (St != 0) {
            d->StaHdrTrans = 0x100u | (St & 0xFFu);
            St = KwStaUni (d, 0x03, 0x07, P, BaseLen);
        }
    }

    if ((St != 0) && (UseHt != 0)) {              /* v0.2.24: safe automatic fallback to legacy STAREC if FW rejects HT/VHT/BA */
        d->HtCmdSt    = St;
        d->StaHt      = 0;
        d->StaVht     = 0;
        d->StaQos     = 0;
        d->StaBw      = 0;
        d->StaSco     = 0;
        d->StaS1      = d->ApCh;
        d->StaNss     = 1u;
        return KwStaRec (d, State, Rssi);
    }

    return St;
}

static ULONG KwStaRecRemove (KW_DEV *d)
{
    UCHAR P[8 + 8];

    RtlZeroMemory (P, sizeof (P));
    P[1] = (UCHAR)KW_WIDX_AP;
    Put16 (P + 8, 0x25);                          /* REMOVE */
    Put16 (P + 10, 8);
    P[12] = 0;                                    /* STA_REC_CMD_ACTION_STA */
    return KwStaUni (d, 0x03, 0x25, P, sizeof (P));
}

/* BSSINFO 0: BASIC 32 + RLM 16 + PROTECT 8 + IFS 20 + RATE 16 + SEC 8 + QBSS 8 + MLD 16 */
static ULONG KwStaBss (KW_DEV *d, BOOLEAN Connected)
{
    UCHAR  P[4 + 32 + 16 + 8 + 20 + 16 + 8 + 8 + 16];
    UCHAR *T;
    ULONG  Wmode;

    RtlZeroMemory (P, sizeof (P));
    T = P + 4;
    Put16 (T + 0, 0x00);                          /* BASIC */
    Put16 (T + 2, 32);
    T[4] = 1;
    T[7] = (Connected && (d->HwBandValid != 0)) ? d->HwBandIdx : 0xFFu;   /* v0.2.24: granted DBDC band, else auto */
    Put32 (T + 8, 0x10001u);                      /* CONNECTION_INFRA_STA */
    T[12] = Connected ? 0 : 1;                    /* MEDIA_STATE_CONNECTED / DISCONNECTED */
    RtlCopyMemory (T + 14, Connected ? d->Bssid : d->OwnMac, 6);
    Put16 (T + 20, KW_WIDX_BMC);
    Put16 (T + 22, Connected ? d->BcnInt : 100u);
    T[24] = Connected ? d->Dtim : 1;
    Wmode = (d->ApBand == 2u) ? 0x01u : 0x06u;    /* gen4m nicUniCmdBssInfoTagBasic: A=0x01, B|G=0x06, HT=0x18, VHT=0x20 */
    if (d->StaHt != 0) {
        Wmode |= 0x18u;
    }
    if (d->StaVht != 0) {
        Wmode |= 0x20u;
    }
    T[25] = Connected ? (UCHAR)Wmode : 0xFFu;
    Put16 (T + 26, Connected ? KW_WIDX_AP : 0xFEu);
    Put16 (T + 28, Connected ? ((d->ApBand == 2) ? 3u : 1u) : 2u);        /* OFDM_INDEX : ERP_INDEX */
    T[30] = Connected ? 0 : 0x0F;
    T    += 32;
    Put16 (T + 0, 0x02);                          /* RLM (MT6653 16 B: gen4m nicUniCmdSetBssRlmImpl) */
    Put16 (T + 2, 16);
    T[4]  = Connected ? d->ApCh : 0;
    T[5]  = Connected ? ((d->StaS1 != 0) ? d->StaS1 : d->ApCh) : 0;   /* ucCenterFreqS1 */
    T[6]  = 0;                                    /* ucCenterFreqS2 */
    T[7]  = Connected ? d->StaBw : 0;             /* ucChannelWidth: 0=20M, 1=40M, 2=80M */
    T[8]  = Connected ? ((d->StaNss >= 2u) ? 2u : 1u) : 1u;   /* ucTxStreams (MT6653 2x2 MIMO) */
    T[9]  = Connected ? ((d->StaNss >= 2u) ? 2u : 1u) : 1u;   /* ucRxStreams */
    T[10] = Connected ? d->StaHtOpInfo1 : 0;      /* v0.2.31: ucHtOpInfo1 (gen4m nicUniCmdSetBssRlmImpl [x1,#0xa]) */
    T[11] = Connected ? d->StaSco : 0;            /* v0.2.31: ucSco: 0=SCN, 1=SCA, 3=SCB (gen4m [x1,#0xb]) */
    T[12] = Connected ? d->ApBand : 0;
    T    += 16;
    Put16 (T + 0, 0x03);                          /* PROTECT */
    Put16 (T + 2, 8);
    T    += 8;
    Put16 (T + 0, 0x17);                          /* IFS_TIME */
    Put16 (T + 2, 20);
    T[4] = 1;
    Put16 (T + 8, (d->ShortSlot != 0) ? 9u : 20u);
    T    += 20;
    Put16 (T + 0, 0x0B);                          /* RATE */
    Put16 (T + 2, 16);
    Put16 (T + 4, Connected ? d->OpRates : 0u);
    Put16 (T + 6, Connected ? d->BasicRates : 0u);
    T    += 16;
    Put16 (T + 0, 0x10);                          /* SEC */
    Put16 (T + 2, 8);
    T[4] = (UCHAR)((Connected && (d->Psk != 0)) ? 7u : 0u);    /* AUTH_MODE_WPA2_PSK : OPEN */
    T[5] = (UCHAR)((Connected && (d->Psk != 0)) ? 6u : 1u);    /* ENCRYPTION3_ENABLED : DISABLED */
    T    += 8;
    Put16 (T + 0, 0x0F);                          /* QBSS */
    Put16 (T + 2, 8);
    T[4] = Connected ? d->StaQos : 0u;            /* v0.2.24: ucIsQbss = 1 when WMM negotiated */
    T    += 8;
    Put16 (T + 0, 0x1A);                          /* MLD */
    Put16 (T + 2, 16);
    T[4] = 0xFF;
    RtlCopyMemory (T + 6, d->OwnMac, 6);
    T[12] = 0xFF;
    return KwStaUni (d, 0x02, Connected ? 1u : 0u, P, sizeof (P));
}

/* v0.2.25/27: Pre-Auth 5 GHz BSS_INFO update (moves BSS 0 from UEFI's 2.4G/CCK default to 5 GHz OFDM / channel;
   with Sw5gPreBss=2 called BEFORE CH_PRIVILEGE Grant with BandIdx=0xFF auto so it never disturbs an active Grant) */
static ULONG KwStaBssPreAuth (KW_DEV *d)
{
    UCHAR  P[4 + 32 + 16 + 8 + 20 + 16 + 8 + 8 + 16];
    UCHAR *T;
    UCHAR  BandIdx = (d->HwBandValid != 0) ? d->HwBandIdx : 0xFFu;

    RtlZeroMemory (P, sizeof (P));
    T = P + 4;
    Put16 (T + 0, 0x00);                          /* BASIC */
    Put16 (T + 2, 32);
    T[4] = 1;
    T[7] = BandIdx;                               /* granted DBDC band (1 on 5 GHz) */
    Put32 (T + 8, 0x10001u);                      /* CONNECTION_INFRA_STA */
    T[12] = 1;                                    /* MEDIA_STATE_DISCONNECTED */
    RtlCopyMemory (T + 14, d->OwnMac, 6);
    Put16 (T + 20, KW_WIDX_BMC);
    Put16 (T + 22, (d->BcnInt != 0) ? d->BcnInt : 100u);
    T[24] = 1;
    T[25] = (d->ApBand == 2u) ? 0x01u : 0x06u;    /* A (5 GHz) : B|G (2.4 GHz) */
    Put16 (T + 26, 0xFEu);
    Put16 (T + 28, (d->ApBand == 2u) ? 3u : 1u);  /* OFDM_INDEX : ERP_INDEX */
    T[30] = 0;
    T    += 32;
    Put16 (T + 0, 0x02);                          /* RLM */
    Put16 (T + 2, 16);
    T[4]  = d->ApCh;
    T[5]  = d->ApCh;
    T[6]  = 0;
    T[7]  = 0;                                    /* 20 MHz for Auth/Assoc */
    T[8]  = 2;
    T[9]  = 2;
    T[10] = 0;
    T[11] = 0;
    T[12] = d->ApBand;
    T    += 16;
    Put16 (T + 0, 0x03);                          /* PROTECT */
    Put16 (T + 2, 8);
    T    += 8;
    Put16 (T + 0, 0x17);                          /* IFS_TIME */
    Put16 (T + 2, 20);
    T[4] = 1;
    Put16 (T + 8, 9u);
    T    += 20;
    Put16 (T + 0, 0x0B);                          /* RATE */
    Put16 (T + 2, 16);
    Put16 (T + 4, d->OpRates);
    Put16 (T + 6, d->BasicRates);
    T    += 16;
    Put16 (T + 0, 0x10);                          /* SEC */
    Put16 (T + 2, 8);
    T[4] = 0;
    T[5] = 1;
    T    += 8;
    Put16 (T + 0, 0x0F);                          /* QBSS */
    Put16 (T + 2, 8);
    T    += 8;
    Put16 (T + 0, 0x1A);                          /* MLD */
    Put16 (T + 2, 16);
    T[4] = 0xFF;
    RtlCopyMemory (T + 6, d->OwnMac, 6);
    T[12] = 0xFF;
    return KwStaUni (d, 0x02, 2u, P, sizeof (P));
}

/* CNM channel privilege: REQ (tag 0, 24 B) or ABORT (tag 1, 12 B) */
static ULONG KwStaChannel (KW_DEV *d, BOOLEAN Request)
{
    UCHAR P[4 + 24];

    RtlZeroMemory (P, sizeof (P));
    if (Request) {
        Put16 (P + 4, 0);
        Put16 (P + 6, 24);
        P[9]  = d->ChToken;
        P[10] = d->ApCh;
        P[12] = d->ApBand;
        P[14] = d->ApCh;                          /* v0.2.24: ucRfCenterFreqSeg1 (gen4m nicUniCmdChPrivilege) */
        P[17] = d->ApCh;                          /* ucRfCenterFreqSeg1FromAP */
        P[19] = 0;                                /* CH_REQ_TYPE_JOIN */
        Put32 (P + 20, 4000);                     /* max interval ms */
        P[24] = 0xFF;                             /* DBDC auto */
        return KwStaUni (d, 0x27, 0, P, 4 + 24);
    }

    Put16 (P + 4, 1);
    Put16 (P + 6, 12);
    P[9]  = d->ChToken;
    P[10] = 0xFF;
    return KwStaUni (d, 0x27, 1, P, 4 + 12);
}

/* ---- connection --------------------------------------------------------- */

typedef struct _KW_RSN {
    UCHAR Present;
    UCHAR Group;                                  /* suite type 00-0F-AC:n */
    UCHAR PairCcmp;
    UCHAR AkmPsk;
    USHORT Caps;
} KW_RSN;

static VOID KwParseRsn (const UCHAR *Ie, ULONG L, KW_RSN *R)
{
    ULONG o;
    ULONG n;
    ULONG i;

    RtlZeroMemory (R, sizeof (*R));
    if ((L < 8) || (Ie[0] != 1) || (Ie[1] != 0)) {
        return;
    }

    R->Present = 1;
    if ((Ie[2] == 0x00) && (Ie[3] == 0x0F) && (Ie[4] == 0xAC)) {
        R->Group = Ie[5];
    }

    o = 6;
    if (o + 2 > L) {
        return;
    }

    n  = (ULONG)Ie[o] | ((ULONG)Ie[o + 1] << 8);
    o += 2;
    for (i = 0; (i < n) && (o + 4 <= L); i++, o += 4) {
        if ((Ie[o] == 0x00) && (Ie[o + 1] == 0x0F) && (Ie[o + 2] == 0xAC) && (Ie[o + 3] == 4)) {
            R->PairCcmp = 1;
        }
    }

    if (o + 2 > L) {
        return;
    }

    n  = (ULONG)Ie[o] | ((ULONG)Ie[o + 1] << 8);
    o += 2;
    for (i = 0; (i < n) && (o + 4 <= L); i++, o += 4) {
        if ((Ie[o] == 0x00) && (Ie[o + 1] == 0x0F) && (Ie[o + 2] == 0xAC) && (Ie[o + 3] == 2)) {
            R->AkmPsk = 1;
        }
    }

    if (o + 2 <= L) {
        R->Caps = (USHORT)((ULONG)Ie[o] | ((ULONG)Ie[o + 1] << 8));
    }
}

static VOID KwHdr (KW_DEV *d, UCHAR *F, UCHAR Fc0)
{
    RtlZeroMemory (F, 24);
    F[0] = Fc0;
    RtlCopyMemory (F + 4, d->Bssid, 6);
    RtlCopyMemory (F + 10, d->OwnMac, 6);
    RtlCopyMemory (F + 16, d->Bssid, 6);
}

static VOID KwStaDrop (KW_DEV *d, BOOLEAN Deauth)
{
    UCHAR F[26];

    if ((d->LossQuiesce != 0) && ((d->DataInFlight[1] + d->DataInFlight[2]) != 0)) {
        d->DropQuiesce++;                         /* v0.2.14: no STAREC remove / BSSINFO / deauth while the MCU holds data */
        KwDataQuiesce (d);
    }

    if ((d->StaState == KW_STA_CONNECTED) && (d->Psk != 0) && (d->PtkSet == 0) && (d->ConnStateMode == 2u) &&
        (d->ConnStateSent == 2u) && (d->CmdStuck == 0)) {
        d->NoPtkDrops++;                          /* v0.2.21: a PSK connection ended before its pairwise key while the peer
                                                     was PORT_SECURE from association (v0.2.22: ignore if TX15 was stuck) */
        KwKlog (d, 0x46u, d->NoPtkDrops, 0);
        if (d->NoPtkDrops >= 2u) {
            d->ConnStateMode = 1u;
        }
    }

    if ((d->StaState == KW_STA_CONNECTED) && Deauth) {
        KwHdr (d, F, 0xC0);                       /* deauthentication, reason 3 (leaving) */
        F[24] = 3;
        F[25] = 0;
        KwStaMgmtTx (d, F, 26);
    }

    if (d->StaState != KW_STA_IDLE) {
        KwStaRecRemove (d);
        KwStaBss (d, FALSE);
    }

    d->StaState     = KW_STA_IDLE;
    d->PtkSet       = 0;
    d->GtkSet       = 0;
    d->Aid          = 0;
    d->HwBandIdx    = 0;
    d->HwBandValid  = 0;
    d->MgmtFlagsCur = 0;
    d->StaQos       = 0;
    d->StaHt        = 0;
    d->StaVht       = 0;
    d->StaBw        = 0;
    d->StaSco       = 0;
    d->StaS1             = 0;
    d->StaNss            = 1;
    d->Tx8023Active      = 0;
    d->Tx8023FreeErrRun  = 0;
    d->Probe8023ConnSent = 0;
    d->Probe8023ConnOk   = 0;
    d->TxBaTid           = 0;
    d->TxBaAct           = 0;
    d->TxBaMap           = 0;
    d->TxBaWin           = 0;
    d->PwrQueried        = 0;
    d->LastRxMs          = 0;
    {
        KIRQL Irql;

        KeAcquireSpinLock (&gTxLock, &Irql);      /* v0.2.11: forget queued data frames */
        gDqTail         = gDqHead;
        RtlZeroMemory (d->Tx0Busy, sizeof (d->Tx0Busy));
        RtlZeroMemory (d->Tx0Free, sizeof (d->Tx0Free));
        d->Tx0InFlight  = 0;
        d->Tx0DidxValid = 0;
        KeReleaseSpinLock (&gTxLock, Irql);
        d->DataInFlight[1] = 0;                   /* v0.2.12 */
        d->DataInFlight[2] = 0;
    }

    KwRxBaResetAll (d);                           /* v0.2.25: drop stale RX BA reorder buffers */
    KwRxqFlush ();
}

static ULONG KwStaConnect0 (KW_DEV *d, const KW6653_CONNECT *C, KW6653_ASSOC *A);

/* v0.2.2: every attempt goes into ConnHist (published as Conn0..Conn7) */
static ULONG KwStaConnect (KW_DEV *d, const KW6653_CONNECT *C, KW6653_ASSOC *A)
{
    ULONG R;

    KwDataQuiesce (d);                            /* v0.2.13: a roam starts with data still in the MCU queue */
    R = KwStaConnect0 (d, C, A);
    ULONG k = d->ConnHistN % 8u;

    RtlCopyMemory (d->ConnHistBssid[k], C->Bssid, 6);
    d->ConnHistRes[k]   = R | ((ULONG)A->StatusCode << 16);
    d->ConnHistGroup[k] = (UCHAR)(A->GroupCipher | (C->Psk ? 0x80u : 0u));
    d->ConnHistN++;
    return R;
}

typedef struct _KW_IE_CAPS {
    UCHAR  Wmm;
    UCHAR  Ht;
    UCHAR  HtOp;
    UCHAR  Vht;
    UCHAR  VhtOp;
    UCHAR  HtAmpdu;
    UCHAR  HtOpInfo1;
    UCHAR  VhtOpW;
    UCHAR  VhtOpS1;
    UCHAR  VhtOpS2;
    UCHAR  EdcaValid;
    UCHAR  He;
    UCHAR  Eht;
    UCHAR  Erp;
    USHORT HtCap;
    USHORT HtExtCap;
    USHORT HtOpInfo2;
    UCHAR  HtMcs[8];
    ULONG  VhtCap;
    USHORT VhtRxMcs;
    USHORT VhtTxMcs;
    UCHAR  EdcaAifs[4];
    UCHAR  EdcaEcwMin[4];
    UCHAR  EdcaEcwMax[4];
    USHORT EdcaTxop[4];
} KW_IE_CAPS;

/* v0.2.26: UNI CID 0x04 EDCA_SET (gen4m nicUniCmdUpdateEdcaSet: 4 B header + 4 x 12 B AC TLVs = 52 B) */
static ULONG KwStaEdca (KW_DEV *d)
{
    UCHAR  P[4 + 4 * 12];
    ULONG  q;
    UCHAR *T;

    RtlZeroMemory (P, sizeof (P));
    P[0] = 0;                                     /* ucWmmSet = 0 (BSS 0 WMM set 0) */
    for (q = 0; q < 4u; q++) {
        T = P + 4u + q * 12u;
        Put16 (T + 0, 0u);                        /* UNI_CMD_EDCA_AC_PARM (tag 0) */
        Put16 (T + 2, 12u);                       /* length 12 */
        T[4] = (UCHAR)q;                          /* ucQueueIndex: 0=BE, 1=BK, 2=VI, 3=VO */
        T[5] = 0x0Fu;                             /* ucValidParam: CWmin|CWmax|TXOP|AIFS */
        T[6] = d->EdcaEcwMin[q];
        T[7] = d->EdcaEcwMax[q];
        Put16 (T + 8, d->EdcaTxop[q]);
        T[10] = d->EdcaAifs[q];
        T[11] = 0;
    }

    return KwStaUni (d, 0x04u, 0u, P, sizeof (P));
}

/* v0.2.34: UNI CID 0x02 Tag 0x15 (UNI_BSS_INFO_PS, gen4m nicUniCmdPowerSaveMode: 12 B, ucPowerMode=0 CAM).
   Keeps MT6653 firmware in Continuous Active Mode to eliminate 32.8 ms TX hardware sleep stalls.
   Opt-in SwPmCam=2 additionally sends Tag 0x1B (UNI_BSS_INFO_PM_DISABLE, 8 B) for A/B testing. */
static ULONG KwStaPmCam (KW_DEV *d)
{
    UCHAR P[12];
    ULONG St;

    RtlZeroMemory (P, sizeof (P));
    P[0] = 0;                                     /* ucBssInfoIdx = 0 */
    Put16 (P + 4, 0x0015u);                       /* UNI_BSS_INFO_PS */
    Put16 (P + 6, 8u);                            /* TLV length = 8 */
    P[8] = 0;                                     /* ENUM_PSP_CONTINUOUS_ACTIVE (CAM) */
    St = KwStaUni (d, 0x02u, 0x15u, P, sizeof (P));
    if (d->PmCamOn >= 2u) {
        UCHAR D[8];
        ULONG St2;

        RtlZeroMemory (D, sizeof (D));
        D[0] = 0;                                 /* ucBssInfoIdx = 0 */
        Put16 (D + 4, 0x001Bu);                   /* UNI_BSS_INFO_PM_DISABLE */
        Put16 (D + 6, 4u);                        /* TLV length = 4 */
        St2 = KwStaUni (d, 0x02u, 0x1Bu, D, sizeof (D));
        St  = (St & 0xFFFFu) | ((St2 & 0xFFFFu) << 16);
    }

    return St;
}

/* v0.2.27/v0.2.30: UNI CID 0x22 (UNI_CMD_ID_GET_MIB_INFO, gen4m nicUniCmdMibInfo / nicUniEventMibInfo).
   Queries MT6653 hardware TX A-MPDU (0xD1..0xD3), aggregation buckets (0x70..0x74), RX CRC/OOR/MPDU/AMPDU (0x00..0x03),
   and BSSID0 RTS/BA-Miss/AckFail/Retry (0x39, 0x3D, 0x41, 0x45, 0x49) counters for HwBandIdx. */
static VOID KwQueryMib (KW_DEV *d)
{
    static const ULONG MibIds[17] = {
        0xD1u, 0xD2u, 0xD3u, 0x70u, 0x71u, 0x72u, 0x73u, 0x74u,
        0x00u, 0x01u, 0x02u, 0x03u, 0x39u, 0x3Du, 0x41u, 0x45u, 0x49u
    };
    UCHAR              Pl[4u + 17u * 8u];
    ULONGLONG          T0;
    UCHAR              SentSeq;
    ULONG              i;

    if ((d->StaState != KW_STA_CONNECTED) || (d->MibDiagOn == 0) || (d->CmdStuck != 0) || (d->MibFails >= 3u)) {
        return;
    }

    RtlZeroMemory (Pl, sizeof (Pl));
    Pl[0] = (d->HwBandValid != 0) ? d->HwBandIdx : 0u;
    for (i = 0; i < 17u; i++) {
        Put16 (Pl + 4u + i * 8u + 0u, 0u);        /* tag 0 */
        Put16 (Pl + 4u + i * 8u + 2u, 8u);        /* len 8 */
        Put32 (Pl + 4u + i * 8u + 4u, MibIds[i]); /* mibIdx */
    }

    d->WaitCid = 0x22u;
    if (!KwSendUni (d, 0x22u, 0x02u, Pl, sizeof (Pl))) {
        d->WaitCid = 0;
        d->MibSt   = 0xFFu;
        d->MibFails++;
        return;
    }

    SentSeq = d->Seq;
    T0      = KwNowMs ();
    while (KwNowMs () - T0 < 250u) {
        if (KwStopping ()) {
            break;
        }

        if (KwDataPoll (d) != 0) {                /* v0.2.32: wake NetRxQueue immediately during MIB wait */
            KwRxNotifyIfNeeded ();
        }
        if (!KwEvtPoll (d)) {
            if (KwNowMs () - T0 < 5u) {           /* v0.2.32: FW replies in <1 ms; yield instead of 1 ms sleep */
                KwYield ();
            } else {
                KwSleepMs (1);
            }
            continue;
        }

        if (KwEvtIsFrame (d)) {
            KwHandleFrameEvt (d);
            continue;
        }

        if (d->Evt[36] == 0x0Bu) {
            d->Sleep0B++;
            continue;
        }

        if ((d->EvtLen >= 48u) && (d->Evt[37] == SentSeq) && ((d->Evt[38] & 0x06u) != 0x06u) &&
            (d->Evt[36] != 0x2Du) && (d->Evt[36] != 0x0Fu)) {
            ULONG o      = 48u;
            ULONG Parsed = 0;

            d->WaitCid = 0;
            d->MibEid  = d->Evt[36];
            if (d->Evt[36] == 0x01u) {
                d->MibSt = 0x100u | ((d->EvtLen >= 52u) ? (Le32 (d->Evt + 48u) & 0xFFu) : 0xFFu);
                d->MibFails++;
                return;
            }

            while (o + 4u <= d->EvtLen) {
                ULONG Tag  = Le16 (d->Evt + o);
                ULONG TLen = Le16 (d->Evt + o + 2u);

                if ((TLen < 4u) || (o + TLen > d->EvtLen)) {
                    break;
                }

                if ((Tag == 0u) && (TLen >= 16u)) {
                    ULONG Mid = Le32 (d->Evt + o + 4u);
                    ULONG Val = Le32 (d->Evt + o + 8u);

                    if (Mid == 0xD1u) {
                        d->MibAmpdu = Val;
                    } else if (Mid == 0xD2u) {
                        d->MibMpdu = Val;
                    } else if (Mid == 0xD3u) {
                        d->MibMpduAck = Val;
                    } else if ((Mid >= 0x70u) && (Mid <= 0x74u)) {
                        d->MibRange[Mid - 0x70u] = Val;
                    } else if (Mid == 0x00u) {
                        d->MibRxCrc = Val;
                    } else if (Mid == 0x01u) {
                        d->MibRxOor = Val;
                    } else if (Mid == 0x02u) {
                        d->MibRxMpdu = Val;
                    } else if (Mid == 0x03u) {
                        d->MibRxAmpdu = Val;
                    } else if (Mid == 0x39u) {
                        d->MibRtsTx = Val;
                    } else if (Mid == 0x3Du) {
                        d->MibRtsRetry = Val;
                    } else if (Mid == 0x41u) {
                        d->MibBaMiss = Val;
                    } else if (Mid == 0x45u) {
                        d->MibAckFail = Val;
                    } else if (Mid == 0x49u) {
                        d->MibFrmRetry = Val;
                    }

                    Parsed++;
                }

                o += TLen;
            }

            d->MibSt = (Parsed != 0) ? 0u : (0x200u | d->Evt[36]);
            if (Parsed != 0) {
                d->MibQueries++;
                d->MibFails = 0;
            } else {
                d->MibFails++;
            }

            return;
        }

        if (KwStaEvent (d)) {
            continue;
        }

        d->OtherEvents++;
    }

    d->WaitCid = 0;
    d->MibSt   = 0xFEu;
    d->MibFails++;
}

/* v0.2.29/v0.2.30: one-shot read-only TX power table query (UNI CID 0x2B Tag 7, gen4m wlanoidQueryTxPowerInfo /
   priv_driver_get_txpower_info / nicUniCmdTxPowerCtrl / wlanSendSetQueryUniCmdAdv / nicUniCmdEventTxPowerInfo).
   Wire format verified in .ko: Option=0x07 (SET|UNI|ACK, fgSetQuery=1 fgNeedResp=1), Tag=7, Len=8,
   Payload={ucAction=7, ucInfoType=5 (TXPOWER_INFO_ALL_RATE), ucBandIdx=HwBandIdx, 0}.
   Reply payload at Evt+52 (or matching TLV body): P[0]=5 (ucInfoType), P[1]=DbdcIdx, P[2]=Band (0=2G,1=5G),
   P[3]=IsHe, P[4 + rate_idx*2 + dbdc] = signed 0.5 dBm (CCK 0..3, OFDM 4..11, HT20 12..19), P[0x346]=Max, P[0x347]=Min. */
static VOID KwQueryTxPower (KW_DEV *d)
{
    UCHAR     Pl[12];
    ULONGLONG T0;
    UCHAR     SentSeq;

    if ((d->StaState != KW_STA_CONNECTED) || (d->PwrDiagOn == 0) || (d->CmdStuck != 0)) {
        return;
    }

    RtlZeroMemory (Pl, sizeof (Pl));
    Put16 (Pl + 4u, 7u);                          /* UNI_CMD_TXPOWER_SHOW_INFO (tag 7) */
    Put16 (Pl + 6u, 8u);                          /* TLV length = 4 + 4 */
    Pl[8]  = 7u;                                  /* ucPowerCtrlAction = GET_TX_POWER_INFO (7) */
    Pl[9]  = 5u;                                  /* ucInfoType = TXPOWER_INFO_ALL_RATE (5) */
    Pl[10] = (d->HwBandValid != 0) ? d->HwBandIdx : 0u;

    d->WaitCid = 0x2Bu;
    if (!KwSendUni (d, 0x2Bu, 0x07u, Pl, sizeof (Pl))) {   /* v0.2.30: Option 0x07 (SET|UNI|ACK) matching gen4m wlanSendSetQueryUniCmdAdv */
        d->WaitCid = 0;
        d->PwrSt   = 0xFFu;
        return;
    }

    SentSeq = d->Seq;
    T0      = KwNowMs ();
    while (KwNowMs () - T0 < 250u) {
        if (KwStopping ()) {
            break;
        }

        if (KwDataPoll (d) != 0) {                /* v0.2.32: wake NetRxQueue immediately during MIB wait */
            KwRxNotifyIfNeeded ();
        }
        if (!KwEvtPoll (d)) {
            if (KwNowMs () - T0 < 5u) {           /* v0.2.32: FW replies in <1 ms; yield instead of 1 ms sleep */
                KwYield ();
            } else {
                KwSleepMs (1);
            }
            continue;
        }

        if (KwEvtIsFrame (d)) {
            KwHandleFrameEvt (d);
            continue;
        }

        if (d->Evt[36] == 0x0Bu) {
            d->Sleep0B++;
            continue;
        }

        if ((d->EvtLen >= 48u) && (d->Evt[37] == SentSeq) && ((d->Evt[38] & 0x06u) != 0x06u) &&
            (d->Evt[36] != 0x2Du) && (d->Evt[36] != 0x0Fu)) {
            const UCHAR *P = NULL;

            d->WaitCid = 0;
            d->PwrEid  = d->Evt[36];
            if (d->Evt[36] == 0x01u) {
                d->PwrSt = 0x100u | ((d->EvtLen >= 52u) ? (Le32 (d->Evt + 48u) & 0xFFu) : 0xFFu);
                return;
            }

            if ((d->EvtLen >= 52u + 0x348u) && (d->Evt[52u] == 5u)) {
                P = d->Evt + 52u;
            } else {
                ULONG o = 48u;

                while (o + 4u <= d->EvtLen) {
                    ULONG TLen = Le16 (d->Evt + o + 2u);

                    if ((TLen < 4u) || (o + TLen > d->EvtLen)) {
                        break;
                    }

                    if ((TLen >= 4u + 0x348u) && (d->Evt[o + 4u] == 5u)) {
                        P = d->Evt + o + 4u;
                        break;
                    }

                    o += TLen;
                }
            }

            if (P != NULL) {
                ULONG Dbdc = (P[1] <= 1u) ? (ULONG)P[1] : 0u;

                d->PwrSt    = 0u;
                d->PwrDbdc  = (ULONG)P[1];
                d->PwrBand  = (ULONG)P[2];
                d->PwrIsHe  = (ULONG)P[3];
                d->PwrCck0  = (LONG)(signed char)P[4u + 0u * 2u + Dbdc];
                d->PwrOfdm0 = (LONG)(signed char)P[4u + 4u * 2u + Dbdc];
                d->PwrOfdm7 = (LONG)(signed char)P[4u + 11u * 2u + Dbdc];
                d->PwrHt0   = (LONG)(signed char)P[4u + 12u * 2u + Dbdc];
                d->PwrHt7   = (LONG)(signed char)P[4u + 19u * 2u + Dbdc];
                d->PwrMax   = (LONG)(signed char)P[0x346u];
                d->PwrMin   = (LONG)(signed char)P[0x347u];
            } else {
                d->PwrSt   = 0x200u | ((d->EvtLen >= 53u) ? (ULONG)d->Evt[52u] : 0xFFu);
                d->PwrBand = d->EvtLen;           /* diagnostic: record reply length if layout differs */
            }

            return;
        }

        if (KwStaEvent (d)) {
            continue;
        }

        d->OtherEvents++;
    }

    d->WaitCid = 0;
    d->PwrSt   = 0xFEu;
}

static VOID KwParseCaps (const UCHAR *Ie, ULONG IeLen, KW_IE_CAPS *C)
{
    ULONG o;

    RtlZeroMemory (C, sizeof (*C));
    C->VhtRxMcs = 0xFFFFu;
    C->VhtTxMcs = 0xFFFFu;
    for (o = 0; o + 2u <= IeLen; o += 2u + Ie[o + 1]) {
        UCHAR Id = Ie[o];
        UCHAR L  = Ie[o + 1];

        if (o + 2u + L > IeLen) {
            break;
        }

        if ((Id == 42u) && (L >= 1u)) {           /* ERP Information */
            C->Erp = Ie[o + 2u];
        } else if ((Id == 45u) && (L >= 26u)) {   /* HT Capabilities */
            C->Ht       = 1u;
            C->HtCap    = Le16 (Ie + o + 2u);
            C->HtAmpdu  = Ie[o + 4u];
            RtlCopyMemory (C->HtMcs, Ie + o + 5u, 8);
            C->HtExtCap = Le16 (Ie + o + 21u);
        } else if ((Id == 61u) && (L >= 22u)) {   /* HT Operation */
            C->HtOp      = 1u;
            C->HtOpInfo1 = Ie[o + 3u];
            C->HtOpInfo2 = Le16 (Ie + o + 4u);
        } else if ((Id == 191u) && (L >= 12u)) {  /* VHT Capabilities */
            C->Vht      = 1u;
            C->VhtCap   = Le32 (Ie + o + 2u);
            C->VhtRxMcs = Le16 (Ie + o + 6u);
            C->VhtTxMcs = Le16 (Ie + o + 10u);
        } else if ((Id == 192u) && (L >= 5u)) {   /* VHT Operation */
            C->VhtOp   = 1u;
            C->VhtOpW  = Ie[o + 2u];
            C->VhtOpS1 = Ie[o + 3u];
            C->VhtOpS2 = Ie[o + 4u];
        } else if ((Id == 255u) && (L >= 1u)) {   /* IEEE 802.11 Extension IE (HE / EHT) */
            if ((Ie[o + 2u] == 35u) && (L >= 22u)) {
                C->He = 1u;
            } else if ((Ie[o + 2u] == 108u) && (L >= 10u)) {
                C->Eht = 1u;
            }
        } else if ((Id == 221u) && (L >= 7u) && (Ie[o + 2u] == 0x00u) && (Ie[o + 3u] == 0x50u) &&
                   (Ie[o + 4u] == 0xF2u) && (Ie[o + 5u] == 0x02u) && ((Ie[o + 6u] == 0x00u) || (Ie[o + 6u] == 0x01u))) {
            C->Wmm = 1u;                          /* WMM Info / Parameter IE */
            if ((Ie[o + 6u] == 0x01u) && (L >= 24u)) {
                ULONG ac;

                for (ac = 0; ac < 4u; ac++) {
                    const UCHAR *Rec  = Ie + o + 10u + ac * 4u;
                    ULONG        Aci  = (Rec[0] >> 5) & 3u;
                    UCHAR        Aifs = (UCHAR)(Rec[0] & 0x0Fu);

                    C->EdcaAifs[Aci]   = (Aifs >= 2u) ? Aifs : 2u;
                    C->EdcaEcwMin[Aci] = (UCHAR)(Rec[1] & 0x0Fu);
                    C->EdcaEcwMax[Aci] = (UCHAR)((Rec[1] >> 4) & 0x0Fu);
                    C->EdcaTxop[Aci]   = Le16 (Rec + 2u);
                }

                C->EdcaValid = 1u;
            }
        }
    }
}

static ULONG KwStaConnect0 (KW_DEV *d, const KW6653_CONNECT *C, KW6653_ASSOC *A)
{
    UCHAR        F[24 + KW6653_IE_MAX];
    const UCHAR *Ie;
    ULONG        IeLen;
    ULONG        o;
    ULONG        k;
    ULONG        n;
    ULONG        Cap;
    ULONG        Body;
    ULONG        Try;
    const UCHAR *Ssid  = NULL;
    ULONG        SsidL = 0;
    const UCHAR *Rsn   = NULL;
    ULONG        RsnL  = 0;
    KW_RSN       R;
    KW_IE_CAPS   ApC;
    KW_IE_CAPS   RspC;
    USHORT       OurHtCap = 0;
    BOOLEAN      AskHt    = FALSE;
    BOOLEAN      Found    = FALSE;
    LONG         Rssi     = -70;
    static const UCHAR Rates24[12] = { 2, 4, 11, 22, 12, 18, 24, 36, 48, 72, 96, 108 };
    static const UCHAR Rates5[8]   = { 12, 18, 24, 36, 48, 72, 96, 108 };
    const UCHAR *Our;
    ULONG        OurN;

    RtlZeroMemory (A, sizeof (*A));
    d->ConnTries++;
    KwKlog (d, 0x22u, d->ConnTries, 0);           /* v0.2.16 */
    d->ConnT0 = (ULONG)KwNowMs ();
    if (d->KwhVer != KWH_VERSION2) {
        return (A->Result = KW6653_E_NODATA);
    }

    KwLockAps ();
    for (k = 0; k < d->ApCount; k++) {
        if (RtlCompareMemory (d->Ap[k].Bssid, C->Bssid, 6) == 6) {
            A->BcnLen = d->Ap[k].BodyLen;
            RtlCopyMemory (A->Bcn, d->Ap[k].Body, A->BcnLen);
            A->Ch   = d->Ap[k].Ch;
            A->Band = d->Ap[k].Band;
            Rssi    = d->Ap[k].Rssi;
            Found   = TRUE;
            break;
        }
    }

    KwUnlockAps ();
    A->Rssi = Rssi;
    if (!Found || (A->BcnLen < 12) || (A->Ch == 0)) {
        return (A->Result = KW6653_E_NOTFOUND);
    }

    /* beacon body: timestamp 8, interval 2, capability 2, IEs */
    Cap   = (ULONG)A->Bcn[10] | ((ULONG)A->Bcn[11] << 8);
    Ie    = A->Bcn + 12;
    IeLen = A->BcnLen - 12u;
    d->BasicRates = 0;
    d->OpRates    = 0;
    d->Dtim       = 1;
    for (o = 0; o + 2 <= IeLen; o += 2u + Ie[o + 1]) {
        if (o + 2u + Ie[o + 1] > IeLen) {
            break;
        }

        if ((Ie[o] == 0) && (Ssid == NULL)) {
            Ssid  = Ie + o + 2;
            SsidL = Ie[o + 1];
        } else if ((Ie[o] == 1) || (Ie[o] == 50)) {
            for (k = 0; k < Ie[o + 1]; k++) {
                d->OpRates = (USHORT)(d->OpRates | KwRateBit (Ie[o + 2 + k]));
                if ((Ie[o + 2 + k] & 0x80u) != 0) {
                    d->BasicRates = (USHORT)(d->BasicRates | KwRateBit (Ie[o + 2 + k]));
                }
            }
        } else if ((Ie[o] == 5) && (Ie[o + 1] >= 2)) {
            d->Dtim = (Ie[o + 3] != 0) ? Ie[o + 3] : 1;
        } else if (Ie[o] == 48) {
            Rsn  = Ie + o + 2;
            RsnL = Ie[o + 1];
        }
    }

    KwParseRsn (Rsn, RsnL, &R);
    KwParseCaps (Ie, IeLen, &ApC);
    d->PmCamSt    = 0xFFFFu;
    d->ApHtCap    = ApC.HtCap;
    d->ApHtOp1    = ApC.HtOpInfo1;
    d->ApCapFlags = (UCHAR)((ApC.Ht ? 0x01u : 0u) |
                            (((ApC.HtCap & 0x0002u) != 0) ? 0x02u : 0u) |
                            (((ApC.HtOpInfo1 & 0x04u) != 0) ? 0x04u : 0u) |
                            (ApC.Vht ? 0x08u : 0u) |
                            (ApC.He ? 0x10u : 0u) |
                            (ApC.Eht ? 0x20u : 0u) |
                            (((ApC.Erp & 0x02u) != 0) ? 0x40u : 0u) |
                            (((ApC.HtOpInfo2 & 0x0003u) != 0) ? 0x80u : 0u));
    A->GroupCipher = R.Group;                     /* v0.2.2: known early for the connection history */
    if ((SsidL == 0) || (SsidL > 32) || (Ssid == NULL)) {
        return (A->Result = KW6653_E_HIDDEN);
    }

    if (C->Psk != 0) {
        if (!R.Present || !R.PairCcmp || !R.AkmPsk) {
            return (A->Result = KW6653_E_SECURITY);
        }

        if ((R.Group != 4) && (R.Group != 2)) {
            return (A->Result = KW6653_E_CIPHER);   /* v0.2.2: group CCMP, or TKIP (WPA/WPA2 mixed mode); pairwise always CCMP */
        }

        if ((R.Caps & 0x40u) != 0) {
            return (A->Result = KW6653_E_PMF);      /* MFPR: management frame protection required */
        }
    } else if ((Cap & 0x10u) != 0) {
        return (A->Result = KW6653_E_SECURITY);     /* privacy bit but no RSN (WEP / WPA1): not supported */
    }

    A->GroupCipher = R.Group;
    if (d->StaState != KW_STA_IDLE) {
        KwStaDrop (d, TRUE);
    }

    RtlCopyMemory (d->Bssid, C->Bssid, 6);
    d->ApCh      = A->Ch;
    d->ApBand    = A->Band;
    d->Psk       = C->Psk;
    d->BcnInt    = (USHORT)((ULONG)A->Bcn[8] | ((ULONG)A->Bcn[9] << 8));
    d->ShortSlot = (UCHAR)(((Cap & 0x400u) != 0) || (A->Band == 2));
    d->Aid       = 0;
    if (d->BasicRates == 0) {
        d->BasicRates = (A->Band == 2) ? (USHORT)((1u << 6) | (1u << 8) | (1u << 10)) : (USHORT)0x000Fu;
    }

    d->StaState     = KW_STA_CONNECTING;
    d->Conn5gBcnOn  = 0;                          /* v0.2.35: only a 5 GHz attempt re-arms the beacon counter */
    d->ChToken++;
    d->Grant        = 0;
    d->HwBandIdx    = 0;
    d->HwBandValid  = 0;
    d->MgmtFlagsCur = 0;
    d->StaQos       = 0;
    d->StaHt        = 0;
    d->StaVht       = 0;
    d->StaBw        = 0;
    d->StaSco       = 0;
    d->StaS1        = A->Ch;
    d->StaAmpduParam = 0;
    d->StaHtOpInfo1  = 0;
    d->StaNss        = 1u;
    d->StaHtCap      = 0;
    d->StaHtExtCap   = 0;
    RtlZeroMemory (d->StaHtMcs, sizeof (d->StaHtMcs));
    d->StaVhtCap     = 0;
    d->StaVhtRxMcs   = 0xFFFFu;
    d->StaVhtTxMcs   = 0xFFFFu;
    d->HtCmdSt           = 0;
    d->EdcaSt            = 0xFFFFu;
    d->Tx8023Active      = 0;
    d->Tx8023FreeErrRun  = 0;
    d->Probe8023ConnSent = 0;
    d->Probe8023ConnOk   = 0;
    d->Probe8023Ms       = KwNowMs ();
    d->TxBaTid           = 0;
    d->TxBaAct           = 0;
    d->TxBaMap           = 0;
    d->TxBaWin           = 0;
    d->PwrQueried        = 0;
    d->LastRxMs          = 0;
    d->LastRxBurstMs     = 0;
    d->LastTxsExt        = 0;
    KwRxBaResetAll (d);
    KwDriverOwn (d);
    {
        ULONG PreBssSt = 0xFFFFu;
        ULONG Sta1St;
        ULONG RxAny0   = d->RxMgmtAny;

        if (A->Band == 2u) {
            d->Conn5gWin = 1u;                    /* v0.2.35: capture FW log text from here to the end of the Auth tries */
            d->Fw5gN     = 0;
            if ((d->MbmcMode == 2u) && (d->MbmcSent == 0)) {
                KwMbmcSet (d, 1);                 /* v0.2.35: DBDC on right before the first 5 GHz connect */
            }
        }

        if ((A->Band == 2u) && (d->PreBss5g == 2u)) {
            PreBssSt = KwStaBssPreAuth (d);       /* v0.2.27: switch BSS 0 to 5 GHz OFDM BEFORE CH_PRIVILEGE Grant */
        }

        KwStaChannel (d, TRUE);
        for (k = 0; (k < 1500) && ((d->Grant & 0x100u) == 0); k++) {
            KwDataPoll (d);
            while (KwEvtPoll (d)) {
                if (KwEvtIsFrame (d)) {
                    KwHandleFrameEvt (d);
                } else if (!KwStaEvent (d)) {
                    d->OtherEvents++;
                }
            }

            KwSleepMs (1);
        }

        if ((A->Band == 2u) && (d->PreBss5g == 1u)) {
            PreBssSt = KwStaBssPreAuth (d);       /* v0.2.25/26 mode: after CH_PRIVILEGE Grant */
        }

        Sta1St = KwStaRec (d, 0, Rssi);           /* STA_STATE_1 */

        if (A->Band == 2u) {
            d->Conn5gTries++;
            d->Conn5gCh        = A->Ch;
            d->Conn5gGrant     = d->GrantInfo;
            d->Conn5gPreBssSt  = PreBssSt;
            d->Conn5gTxsPwr    = 0;
            d->Conn5gSta1St    = Sta1St;
            d->Conn5gAuthRes   = 0xFFFFu;
            d->Conn5gWinTry    = 0xFFu;
            d->Conn5gRxAny     = 0;
            d->Conn5gMbmc      = (d->MbmcSent & 0xFFu) | ((d->MbmcSt & 0xFFFFu) << 8);
            for (k = 0; k < 6u; k++) {
                d->Conn5gTxs[k] = 0xFFFFFFFFu;
            }
            d->Conn5gAuthActive = 1u;
        }

        /* open-system authentication (seq 1) */
        /* v0.2.25: on 5 GHz with Sw5gPreBss=1, try gen4m authComposeAuthFrame TX15 ALTX0 AUTO+RTS+SWSN first,
           then TX15 Q0 AUTO+RTS, TX15 ALTX0 2T-6M, TX15 Q0 1T-6M, TX0 ALTX0 AUTO, TX15 Q1 AUTO. */
        d->AuthStatus = 0xFFFF;
        for (Try = 0; Try < 6; Try++) {
            ULONG Mode;
            ULONG Fl = 0;

            if ((A->Band == 2u) && (d->PreBss5g != 0)) {
                static const UCHAR Mode5g[6] = { 0, 0, 0, 0, 2, 1 };
                static const ULONG Fl5g[6]   = {
                    KW_TXF_ALTX15 | KW_TXF_NOFIX | KW_TXF_FORCERTS | KW_TXF_SWSN,
                    KW_TXF_NOFIX | KW_TXF_FORCERTS | KW_TXF_SWSN,
                    KW_TXF_ALTX15 | KW_TXF_FIX2T | KW_TXF_SWSN,
                    0u,
                    KW_TXF_NOFIX | KW_TXF_SWSN,
                    KW_TXF_NOFIX
                };

                Mode = Mode5g[Try];
                Fl   = Fl5g[Try];
            } else {
                Mode = (d->MgmtModeCur + Try) % 3u;
            }

            KwHdr (d, F, 0xB0);
            RtlZeroMemory (F + 24, 6);
            F[26] = 1;
            d->MgmtNew = 0;
            KwStaMgmtTxModeF (d, F, 30, Mode, Try, Fl);
            if (KwStaWaitMgmt (d, 0xB, 350) && (d->MgmtLen >= 30) && (d->Mgmt[26] == 2)) {
                d->AuthStatus   = (ULONG)d->Mgmt[28] | ((ULONG)d->Mgmt[29] << 8);
                d->MgmtModeCur  = Mode;
                d->MgmtFlagsCur = Fl;
                d->MgmtModeOk   = Mode + 1u;
                if (A->Band == 2u) {
                    d->Conn5gWinTry = Try;
                }
                break;
            }
        }

        if (A->Band == 2u) {
            d->Conn5gAuthActive = 0;
            d->Conn5gWin        = 0;              /* v0.2.35 */
            d->Conn5gAuthRes    = d->AuthStatus;
            d->Conn5gRxAny      = d->RxMgmtAny - RxAny0;
        }
    }

    if (d->AuthStatus != 0) {
        A->StatusCode = (USHORT)d->AuthStatus;
        KwStaChannel (d, FALSE);
        KwStaDrop (d, FALSE);
        return (A->Result = (d->AuthStatus == 0xFFFF) ? KW6653_E_AUTH_TIMEOUT : KW6653_E_AUTH);
    }

    /* association request body: capability, listen interval, SSID, rates, extended rates, RSN */
    Body = 0;
    Cap  = 0x0001u | ((C->Psk != 0) ? 0x0010u : 0u) | ((A->Band == 1) ? (0x0020u | 0x0400u) : 0u);
    Put16 (A->Req + 0, Cap);
    Put16 (A->Req + 2, 10);
    Body = 4;
    A->Req[Body++] = 0;
    A->Req[Body++] = (UCHAR)SsidL;
    RtlCopyMemory (A->Req + Body, Ssid, SsidL);
    Body += SsidL;
    Our   = (A->Band == 2) ? Rates5 : Rates24;
    OurN  = (A->Band == 2) ? 8u : 12u;
    n     = (OurN > 8u) ? 8u : OurN;
    A->Req[Body++] = 1;
    A->Req[Body++] = (UCHAR)n;
    for (k = 0; k < n; k++) {
        A->Req[Body++] = (UCHAR)(Our[k] | (((d->BasicRates & KwRateBit (Our[k])) != 0) ? 0x80u : 0u));
    }

    if (OurN > 8u) {
        A->Req[Body++] = 50;
        A->Req[Body++] = (UCHAR)(OurN - 8u);
        for (k = 8; k < OurN; k++) {
            A->Req[Body++] = (UCHAR)(Our[k] | (((d->BasicRates & KwRateBit (Our[k])) != 0) ? 0x80u : 0u));
        }
    }

    if (C->Psk != 0) {
        static const UCHAR RsnTail[] = { 0x01, 0x00, 0x00, 0x0F, 0xAC, 0x04, 0x01, 0x00, 0x00, 0x0F, 0xAC, 0x02, 0x00, 0x00 };
        A->Req[Body++] = 48;
        A->Req[Body++] = 20;
        A->Req[Body++] = 1;                       /* version 1 */
        A->Req[Body++] = 0;
        A->Req[Body++] = 0x00;                    /* group cipher (from the AP) */
        A->Req[Body++] = 0x0F;
        A->Req[Body++] = 0xAC;
        A->Req[Body++] = R.Group;
        RtlCopyMemory (A->Req + Body, RsnTail, sizeof (RsnTail));   /* 1 x CCMP, 1 x PSK, caps 0 */
        Body += sizeof (RsnTail);
    }

    /* v0.2.24: append HT Capabilities (45), VHT Capabilities (191 on 5 GHz), and WMM Info (221) when AP advertises HT + WMM */
    if ((d->HtEnable != 0) && (ApC.Ht != 0) && (ApC.Wmm != 0) && (Body + 28u + 14u + 9u <= KW6653_IE_MAX)) {
        ULONG Want40 = ((d->MaxBw >= 1u) && ((ApC.HtCap & 0x0002u) != 0)) ? 1u : 0u;
        ULONG Nss    = (d->MaxNss >= 2u) ? 2u : 1u;

        AskHt    = TRUE;
        OurHtCap = (USHORT)(0x012Du | ((Want40 != 0) ? (0x0002u | 0x0040u | ((A->Band == 1u) ? 0x1000u : 0u)) : 0u) |
                            ((Nss >= 2u) ? 0x0080u : 0u));   /* LDPC | SMPS disabled | SGI20 | RxSTBC1 [| 40M | SGI40 | TxSTBC] */
        RtlZeroMemory (A->Req + Body, 28);
        A->Req[Body + 0] = 45u;                   /* HT Capabilities IE */
        A->Req[Body + 1] = 26u;
        Put16 (A->Req + Body + 2, OurHtCap);
        A->Req[Body + 4] = (UCHAR)(0x03u | ((d->AmpduSpace & 7u) << 2));   /* Max A-MPDU 64 KB (3), min MPDU spacing (v0.2.28: 3 = 1 us gen4m default) */
        A->Req[Body + 5] = 0xFFu;                 /* MCS 0..7 (1SS) */
        A->Req[Body + 6] = (Nss >= 2u) ? 0xFFu : 0x00u;   /* MCS 8..15 (2SS) */
        Body += 28u;

        if ((A->Band == 2u) && (d->HtEnable >= 2u) && (ApC.Vht != 0)) {
            ULONG  OurVhtCap = 0x03800110u | ((d->MaxBw >= 2u) ? 0x00000020u : 0u) | ((Nss >= 2u) ? 0x00000080u : 0u);
                                                  /* Max MPDU 3895 B | Rx LDPC | SGI80 | TxSTBC | RxSTBC1 | Max AMPDU exp 7 */
            USHORT OurVhtMcs = (Nss >= 2u) ? 0xFFFAu : 0xFFFEu;   /* MCS 0..9 on 1..2 SS */

            RtlZeroMemory (A->Req + Body, 14);
            A->Req[Body + 0] = 191u;              /* VHT Capabilities IE */
            A->Req[Body + 1] = 12u;
            Put32 (A->Req + Body + 2, OurVhtCap);
            Put16 (A->Req + Body + 6, OurVhtMcs);
            Put16 (A->Req + Body + 10, OurVhtMcs);
            Body += 14u;
        }

        {
            static const UCHAR WmmInfo[9] = { 0xDD, 0x07, 0x00, 0x50, 0xF2, 0x02, 0x00, 0x01, 0x00 };

            RtlCopyMemory (A->Req + Body, WmmInfo, sizeof (WmmInfo));
            Body += sizeof (WmmInfo);
        }
    }

    A->ReqLen = (USHORT)Body;
    d->AssocStatus = 0xFFFF;
    for (Try = 0; Try < 3; Try++) {
        KwHdr (d, F, 0x00);
        RtlCopyMemory (F + 24, A->Req, Body);
        d->MgmtNew = 0;
        KwStaMgmtTx (d, F, 24 + Body);
        if (KwStaWaitMgmt (d, 0x1, 600) && (d->MgmtLen >= 30)) {
            d->AssocStatus = (ULONG)d->Mgmt[26] | ((ULONG)d->Mgmt[27] << 8);
            d->Aid         = (USHORT)(((ULONG)d->Mgmt[28] | ((ULONG)d->Mgmt[29] << 8)) & 0x3FFFu);
            A->RespLen     = (USHORT)(((d->MgmtLen - 24) > KW6653_IE_MAX) ? KW6653_IE_MAX : (d->MgmtLen - 24));
            RtlCopyMemory (A->Resp, d->Mgmt + 24, A->RespLen);
            break;
        }
    }

    A->StatusCode = (USHORT)d->AssocStatus;
    if (d->AssocStatus != 0) {
        KwStaChannel (d, FALSE);
        KwStaDrop (d, FALSE);
        return (A->Result = (d->AssocStatus == 0xFFFF) ? KW6653_E_ASSOC_TIMEOUT : KW6653_E_ASSOC);
    }

    /* v0.2.24: negotiate HT / VHT / WMM / channel width from Assoc Response (falling back to beacon Op IEs if omitted) */
    if (AskHt && (A->RespLen > 6u)) {
        KwParseCaps (A->Resp + 6u, A->RespLen - 6u, &RspC);
        if (RspC.Wmm != 0) {
            static const UCHAR  DefAifs[4]   = { 3, 7, 2, 2 };
            static const UCHAR  DefEcwMin[4] = { 4, 4, 3, 2 };
            static const UCHAR  DefEcwMax[4] = { 10, 10, 4, 3 };
            static const USHORT DefTxop[4]   = { 0, 0, 94, 47 };
            const KW_IE_CAPS   *Ec           = (RspC.EdcaValid != 0) ? &RspC : ((ApC.EdcaValid != 0) ? &ApC : NULL);

            d->StaQos = 1u;
            if (Ec != NULL) {
                RtlCopyMemory (d->EdcaAifs, Ec->EdcaAifs, 4);
                RtlCopyMemory (d->EdcaEcwMin, Ec->EdcaEcwMin, 4);
                RtlCopyMemory (d->EdcaEcwMax, Ec->EdcaEcwMax, 4);
                RtlCopyMemory (d->EdcaTxop, Ec->EdcaTxop, sizeof (d->EdcaTxop));
            } else {
                RtlCopyMemory (d->EdcaAifs, DefAifs, 4);
                RtlCopyMemory (d->EdcaEcwMin, DefEcwMin, 4);
                RtlCopyMemory (d->EdcaEcwMax, DefEcwMax, 4);
                RtlCopyMemory (d->EdcaTxop, DefTxop, sizeof (d->EdcaTxop));
            }
        }

        if ((d->StaQos != 0) && (RspC.Ht != 0)) {
            UCHAR OpInfo1 = (RspC.HtOp != 0) ? RspC.HtOpInfo1 : ApC.HtOpInfo1;
            ULONG Nss     = (d->MaxNss >= 2u) ? 2u : 1u;

            d->StaHt         = 1u;
            d->StaHtCap      = (USHORT)((RspC.HtCap & OurHtCap) | (RspC.HtCap & 0x000Cu));
            d->StaHtExtCap   = RspC.HtExtCap;
            d->StaAmpduParam = RspC.HtAmpdu;
            d->StaHtMcs[0]   = RspC.HtMcs[0];
            d->StaHtMcs[1]   = (Nss >= 2u) ? RspC.HtMcs[1] : 0u;
            d->StaNss        = ((Nss >= 2u) && (d->StaHtMcs[1] != 0)) ? 2u : 1u;
            d->StaHtOpInfo1  = OpInfo1;
            if ((d->MaxBw >= 1u) && ((d->StaHtCap & 0x0002u) != 0) && ((OpInfo1 & 0x04u) != 0)) {
                UCHAR Sco = (UCHAR)(OpInfo1 & 3u);

                if ((Sco == 1u) || (Sco == 3u)) {
                    d->StaBw  = 1u;
                    d->StaSco = Sco;
                    d->StaS1  = (UCHAR)((Sco == 1u) ? (A->Ch + 2u) : (A->Ch - 2u));
                }
            }

            if ((A->Band == 2u) && (d->HtEnable >= 2u) && (RspC.Vht != 0)) {
                UCHAR VhtW  = (RspC.VhtOp != 0) ? RspC.VhtOpW : ApC.VhtOpW;
                UCHAR VhtS1 = (RspC.VhtOp != 0) ? RspC.VhtOpS1 : ApC.VhtOpS1;

                d->StaVht      = 1u;
                d->StaVhtCap   = RspC.VhtCap;
                d->StaVhtRxMcs = (USHORT)(RspC.VhtRxMcs | ((Nss >= 2u) ? 0xFFF0u : 0xFFFCu));
                d->StaVhtTxMcs = (USHORT)(RspC.VhtTxMcs | ((Nss >= 2u) ? 0xFFF0u : 0xFFFCu));
                if ((Nss >= 2u) && (((d->StaVhtRxMcs >> 2) & 3u) != 3u)) {
                    d->StaNss = 2u;
                }

                if ((d->MaxBw >= 2u) && (VhtW >= 1u) && (VhtS1 != 0)) {
                    LONG Diff = (LONG)VhtS1 - (LONG)A->Ch;

                    if (Diff < 0) {
                        Diff = -Diff;
                    }

                    if (Diff <= 6) {
                        d->StaBw = 2u;            /* 80 MHz */
                        d->StaS1 = VhtS1;
                    }
                }
            }
        }
    }

    A->Aid = d->Aid;
    d->AssocMs  = (ULONG)KwNowMs () - d->ConnT0;
    d->PtkSet   = 0;
    d->GtkSet   = 0;
    d->StaState = KW_STA_CONNECTED;               /* v0.2.4: the AP sends EAPOL M1 right after the assoc response - accept it */
    d->ConnRssi = Rssi;
    KwStaRec (d, 2, Rssi);                        /* STA_STATE_3 (auto-falls back to legacy if FW rejects HT/VHT/BA) */
    KwStaBss (d, TRUE);
    if (d->PmCamOn != 0) {
        d->PmCamSt = KwStaPmCam (d);              /* v0.2.34: UNI CID 0x02 Tag 0x15 PS=CAM (eliminates 32.8 ms FW PS stalls) */
    }
    if ((d->StaQos != 0) && (d->EdcaOn != 0)) {
        d->EdcaSt = KwStaEdca (d);                /* v0.2.26: UNI CID 0x04 EDCA_SET (WMM AC 0..3 parameters) */
    }
    KwStaChannel (d, FALSE);
    A->PhyMode  = (d->StaVht != 0) ? 2u : ((d->StaHt != 0) ? 1u : 0u);
    A->BwMhz    = (d->StaBw == 2u) ? 80u : ((d->StaBw == 1u) ? 40u : 20u);
    A->Nss      = (d->StaNss >= 2u) ? 2u : 1u;
    d->PtkSet   = 0;
    d->GtkSet   = 0;
    d->StaState = KW_STA_CONNECTED;
    d->ConnOk++;
    if (A->Band == 2u) {
        d->Conn5gOk++;
    }
    InterlockedExchange (&gLinkLost, 0);
    return (A->Result = 0);
}

/* key install: UNI STAREC (CID 3) tag 0x27 len 0x44 (MT6653 nicUniCmdInstallKey) */
/* v0.2.15: before a key install, put every frame Windows already handed us on the air with the CURRENT key
   (EAPOL buffer + data queue) and wait for their TX statuses, at most 1 s */
static VOID KwDataDrain (KW_DEV *d)
{
    ULONGLONG T0 = KwNowMs ();
    ULONG     Sent0 = d->TxData;
    ULONG     Target = gDqHead;                   /* only what is queued now; new traffic does not extend the wait */

    d->KeyDrains++;
    for (;;) {
        KwEapolService (d);
        KwDataService (d);
        KwDataPoll (d);
        while (KwEvtPoll (d)) {
            if (KwEvtIsFrame (d)) {
                KwHandleFrameEvt (d);
            } else if (d->Evt[36] == 0x0B) {
                d->Sleep0B++;
            } else if (!KwStaEvent (d)) {
                d->OtherEvents++;
            }
        }

        if ((gEapolPend == 0) && ((LONG)(gDqTail - Target) >= 0) && ((d->DataInFlight[1] + d->DataInFlight[2]) == 0)) {
            d->KeyDrainLeft = 0;
            break;
        }

        if ((KwNowMs () - T0 >= 1000u) || (d->StaState != KW_STA_CONNECTED)) {
            d->KeyDrainLeft = (((LONG)(Target - gDqTail) > 0) ? (Target - gDqTail) : 0u) + d->DataInFlight[1] + d->DataInFlight[2] + ((gEapolPend != 0) ? 1u : 0u);
            break;
        }

        KwSleepMs (1);
    }

    d->KeyDrainMs   = (ULONG)(KwNowMs () - T0);
    d->KeyDrainSent = d->TxData - Sent0;
}

static ULONG KwStaKey (KW_DEV *d, BOOLEAN Pair, ULONG KeyId, ULONG Cipher, const UCHAR *Key, ULONG KeyLen,
                       const UCHAR *Rsc, ULONG RscLen)
{
    UCHAR  P[8 + 4 + 64];
    UCHAR *T;
    ULONG  St;

    if ((d->StaState != KW_STA_CONNECTED) ||
        !(((Cipher == 4) && (KeyLen == 16)) || ((Cipher == 2) && !Pair && (KeyLen == 32)))) {
        d->KeyStatus = 0xEE;                      /* CCMP (pairwise / group) or a TKIP group key only */
        return 0xEE;
    }

    if (d->KeyDrainOn != 0) {
        KwDataDrain (d);                          /* v0.2.15: M4 out with the old key, MCU queue empty */
        if (d->StaState != KW_STA_CONNECTED) {
            d->KeyStatus = 0xEE;
            return 0xEE;
        }
    }

    if (Pair && (d->PtkSet != 0)) {
        d->Rekeys++;
    }

    RtlZeroMemory (P, sizeof (P));
    P[1] = (UCHAR)(Pair ? KW_WIDX_AP : KW_WIDX_BMC);
    Put16 (P + 8, 0x27);
    Put16 (P + 10, 0x44);
    T     = P + 12;
    T[0]  = 1;                                    /* add */
    T[1]  = Pair ? 1 : 0;                         /* tx key */
    T[2]  = Pair ? 1 : 0;                         /* key type: unicast */
    T[3]  = 0;                                    /* not authenticator */
    RtlCopyMemory (T + 4, d->Bssid, 6);
    T[10] = 0;                                    /* BSS 0 */
    T[11] = (UCHAR)Cipher;                        /* CIPHER_SUITE_CCMP */
    T[12] = (UCHAR)KeyId;
    T[13] = (UCHAR)KeyLen;
    T[14] = (UCHAR)(Pair ? KW_WIDX_AP : KW_WIDX_BMC);
    T[15] = 0;
    RtlCopyMemory (T + 16, Key, KeyLen);
    if ((Cipher == 2) && (d->TkipMicSwap != 0)) {
        /* Windows hands TK | Tx MIC | Rx MIC (local view, like cfg80211); the firmware wants TK | Rx MIC | Tx MIC
           (gen4m mtk_cfg80211_add_key swaps bytes 16..23 / 24..31). Parameters\TkipMicSwap = 0 turns this off. */
        RtlCopyMemory (T + 16 + 16, Key + 24, 8);
        RtlCopyMemory (T + 16 + 24, Key + 16, 8);
    }

    if (Rsc != NULL) {
        RtlCopyMemory (T + 48, Rsc, (RscLen > 16) ? 16 : RscLen);
    }

    {
        ULONG Before = ((ULONG)d->PtkSet << 16) | ((ULONG)d->GtkSet << 17);

        St = KwStaUni (d, 0x03, 0x27, P, sizeof (P));
        KwKlog (d, 0x20u, ((Pair ? 1u : 0u) << 8) | (KeyId & 0xFFu), (St & 0xFFFFu) | Before);   /* v0.2.16 */
        InterlockedIncrement (&gKlogKeys);
    }
    d->KeySets++;
    d->KeyStatus = St;
    if (St == 0) {
        if (Pair) {
            d->PtkSet = 1;
            if (d->ConnStateMode == 1u) {         /* v0.2.21: PORT_SECURE once the pairwise key is in */
                d->ConnSecureSt = KwStaRec (d, 2u | KW_STAREC_SECURE, d->ConnRssi);
                d->ConnSecureN++;
                KwKlog (d, 0x45u, d->ConnStateSent, d->ConnSecureSt & 0xFFFFu);
            }
        } else {
            d->GtkSet = 1;
        }
    }

    return St;
}

/* v0.2.35: UNI CID 0x28 MBMC {rsv 4} + tag 0 len 8 {MbmcEn, AAModeEn 0, RfBand 0, rsv} (vendor nicUniCmdSetMbmc:
   entry 0xC B, tag 0 at +0, len 8, +4 = CMD_DBDC_SETTING.ucDbdcEn, +5 = ucDBDCAAMode, +6 = 0) */
static ULONG KwMbmcSet (KW_DEV *d, UCHAR En)
{
    UCHAR P[4 + 8];

    RtlZeroMemory (P, sizeof (P));
    Put16 (P + 4, 0);
    Put16 (P + 6, 8);
    P[8] = En;
    d->MbmcSt = KwStaUni (d, 0x28, 0, P, sizeof (P));
    d->MbmcSent++;
    KwKlog (d, 0x5Bu, En, d->MbmcSt);
    return d->MbmcSt;
}

/* RX header translation on (UNI 0x12): tag 0 {enable 1, check BSSID 1, mode 0}, tag 1 {VLAN 0, 0, 0} */
static VOID KwStaInit (KW_DEV *d)
{
    UCHAR P[20];

    RtlZeroMemory (P, sizeof (P));
    Put16 (P + 4, 0);
    Put16 (P + 6, 8);
    P[8] = 1;
    P[9] = 1;
    Put16 (P + 12, 1);
    Put16 (P + 14, 8);
    d->HdrTrans = (UCHAR)(KwStaUni (d, 0x12, 0, P, sizeof (P)) == 0);
}

/* ---- worker-side request handling ------------------------------------- */

#ifndef KW_HOST_SIM
#define KW_REQ_CONNECT     1
#define KW_REQ_DISCONNECT  2
#define KW_REQ_KEY         3
#define KW_REQ_DELKEYS     4

typedef struct _KW_REQ {
    volatile LONG   Pending;
    ULONG           Type;
    KW6653_CONNECT  C;
    KW6653_ASSOC   *A;
    BOOLEAN         Pair;
    ULONG           KeyId;
    ULONG           Cipher;
    UCHAR           Key[32];
    ULONG           KeyLen;
    UCHAR           Rsc[16];
    ULONG           RscLen;
    ULONG           Result;
    KEVENT          Done;
} KW_REQ;

static KW_REQ     gReq;
static FAST_MUTEX gReqLock;
static KEVENT     gAttached;
#endif

static VOID KwSignalAttached (VOID)
{
#ifndef KW_HOST_SIM
    KeSetEvent (&gAttached, IO_NO_INCREMENT, FALSE);
#endif
}

static VOID KwStaService (KW_DEV *d)
{
    LONG  Lost;
    KIRQL Irql;

#ifdef KW_HOST_SIM
    SimStaHook (d);                               /* the simulator issues its scripted requests from the worker, like gReq */
#else
    if (InterlockedCompareExchange (&gReq.Pending, 0, 1) == 1) {
        switch (gReq.Type) {
        case KW_REQ_CONNECT:
            gReq.Result = KwStaConnect (d, &gReq.C, gReq.A);
            d->ConnFail = gReq.Result;
            break;
        case KW_REQ_DISCONNECT:
            KwDataQuiesce (d);                    /* v0.2.13 */
            KwStaDrop (d, TRUE);
            gReq.Result = 0;
            break;
        case KW_REQ_KEY:
            gReq.Result = KwStaKey (d, gReq.Pair, gReq.KeyId, gReq.Cipher, gReq.Key, gReq.KeyLen, gReq.Rsc, gReq.RscLen);
            break;
        case KW_REQ_DELKEYS:
            d->PtkSet   = 0;
            d->GtkSet   = 0;
            gReq.Result = 0;
            break;
        default:
            gReq.Result = 0xFFFFFFFFu;
            break;
        }

        KeSetEvent (&gReq.Done, IO_NO_INCREMENT, FALSE);
    }
#endif

    Lost = InterlockedExchange (&gLinkLost, 0);
    if ((Lost != 0) && (d->StaState == KW_STA_CONNECTED)) {
        d->LinkLoss = (ULONG)Lost;
        KwKlog (d, 0x24u, (ULONG)Lost, 0);        /* v0.2.16 */
        KwStaDrop (d, FALSE);
        KwEv (d, EV_EID, ((ULONG)Lost & 0xFFFu) | 0x27000u);
        if (gLinkFn != NULL) {
            gLinkFn (gLinkCtx);
        }
    }

    /* TX0 slots the MAC finished (DIDX moved past them) and for which no free-done report came: release after 50 ms.
       v0.2.32: KwTxFreeRpt clears Tx0Busy immediately; throttle this orphan-slot BAR0 scan to 20 ms & only when Tx0InFlight != 0. */
    if ((d->KwhVer == KWH_VERSION2) && (d->Tx0N != 0) && (d->Tx0InFlight != 0)) {
        ULONGLONG Now = KwNowMs ();

        if ((Now - d->LastTx0ReapMs) >= 20u) {
            ULONG Didx = KwRd (d, KW_TXR (0) + 12) % d->Tx0N;
            ULONG k;

            d->LastTx0ReapMs = Now;
            KeAcquireSpinLock (&gTxLock, &Irql);
            d->Tx0DidxCache = Didx;
            d->Tx0DidxValid = 1u;
            for (k = 0; k < d->Tx0N; k++) {
                if ((d->Tx0Busy[k] != 0) && (d->Tx0Free[k] != 0)) {
                    d->Tx0Busy[k] = 0;
                    if (d->Tx0InFlight != 0) {
                        d->Tx0InFlight--;
                    }
                } else if ((d->Tx0Busy[k] != 0) && (k != Didx) && (((ULONG)Now - (d->Tx0Busy[k] & ~1u)) >= 50u)) {
                    d->Tx0Busy[k] = 0;
                    if (d->Tx0InFlight != 0) {
                        d->Tx0InFlight--;
                    }
                }
            }

            KeReleaseSpinLock (&gTxLock, Irql);
        }
    }

    KwRxNotifyIfNeeded ();
}

static VOID KwStaShutdown (KW_DEV *d)
{
    if (d->StaState != KW_STA_IDLE) {
        KwStaDrop (d, TRUE);
    }
}

static BOOLEAN KwGate (KW_DEV *d)
{
    d->Step     = 1;
    d->GateMac0 = KwPhysRd (KW_SPM_PAGE, KW_SPM_MAC0);
    d->GatePhy0 = KwPhysRd (KW_SPM_PAGE, KW_SPM_PHY0);
    if ((d->GateMac0 & KW_PWR_MASK) != KW_PWR_ON_VAL) {
        KwEv (d, EV_GATE, 1);
        return FALSE;
    }

    if ((d->GatePhy0 & KW_PWR_MASK) != KW_PWR_ON_VAL) {
        KwEv (d, EV_GATE, 2);
        return FALSE;
    }

    d->Step   = 2;
    d->GateCg = KwPhysRd (KW_PEXT_PAGE, KW_PEXT_CG_STA);
    if ((d->GateCg & KW_CG_NEEDED) != 0) {
        KwEv (d, EV_GATE, 3);
        return FALSE;
    }

    d->Step      = 3;                             /* MAC is powered and clocked: its registers are safe to read */
    d->GateRst   = KwPhysRd (KW_PCIE_MAC_PAGE, KW_MAC_RST_CTRL);
    d->GateLink  = KwPhysRd (KW_PCIE_MAC_PAGE, KW_MAC_LINK);
    d->GateLtssm = KwPhysRd (KW_PCIE_MAC_PAGE, KW_MAC_LTSSM);
    if ((d->GateRst & 0xFu) != 0) {
        KwEv (d, EV_GATE, 4);
        return FALSE;
    }

    if ((d->GateLink & (1u << 8)) == 0) {
        KwEv (d, EV_GATE, 5);
        return FALSE;
    }

    return TRUE;
}

static BOOLEAN KwAttach (KW_DEV *d)
{
    ULONG i;

    d->Step = 4;
    d->Bar  = (volatile UCHAR *)KwMap (KW_BAR0_PHYS, KW_BAR0_SIZE, PAGE_READWRITE | PAGE_NOCACHE);
    if (d->Bar == NULL) {
        KwEv (d, EV_GATE, 8);
        return FALSE;
    }

    d->Hcr = KwRd (d, KW_TOP_HCR);
    if ((d->Hcr != 0x00006653u) && (d->Hcr != 0xDEAD1234u)) {   /* DEAD1234 = alive but that region sleeps */
        KwEv (d, EV_GATE, 6);
        return FALSE;
    }

    d->Step   = 5;
    d->GloCfg = KwRd (d, KW_WD_GLO);
    for (i = 0; i < 4; i++) {
        d->T15[i] = KwRd (d, KW_TXR (RING_CMD) + i * 4);
        d->R7[i]  = KwRd (d, KW_RXR (RING_EVT) + i * 4);
    }

    d->Lpctl   = KwRd (d, KW_LPCTL);
    d->DmaPhys = d->T15[0];
    if ((d->DmaPhys == 0) || ((d->DmaPhys & 0xFFFu) != 0) || ((d->T15[1] & 0xFFFu) != L_NCMD)) {
        KwEv (d, EV_GATE, 7);
        return FALSE;
    }

    d->Step    = 6;
    d->DmaSize = L_DMA_SIZE;                      /* v1 size first; remapped below for KWH1 v2 */
    d->Dma     = (volatile UCHAR *)KwMap (d->DmaPhys, d->DmaSize, PAGE_READWRITE | PAGE_WRITECOMBINE);
    if (d->Dma == NULL) {
        KwEv (d, EV_GATE, 8);
        return FALSE;
    }

    for (i = 0; i < 64; i++) {
        d->Kwh[i] = KwDmaRd32 (d, KWH_OFF + i * 4);
    }

    d->KwhCrcCalc = KwCrc32 ((const UCHAR *)d->Kwh, KWH_SIZE - 4);
    d->KwhVer     = d->Kwh[1];
    if ((d->KwhVer == KWH_VERSION2) && (d->Kwh[6] == L_PAGES2) && (d->KwhCrcCalc == d->Kwh[63])) {
        KwUnmap (d->Dma, d->DmaSize);
        d->DmaSize = L_PAGES2 * 0x1000u;
        d->Dma     = (volatile UCHAR *)KwMap (d->DmaPhys, d->DmaSize, PAGE_READWRITE | PAGE_WRITECOMBINE);
        if (d->Dma == NULL) {
            KwEv (d, EV_GATE, 8);
            return FALSE;
        }
    }

    if ((d->Kwh[0] != KWH_MAGIC) || ((d->KwhVer != KWH_VERSION) && (d->KwhVer != KWH_VERSION2)) || (d->Kwh[2] != KWH_SIZE) ||
        (d->KwhCrcCalc != d->Kwh[63]) ||
        (d->Kwh[4] != (ULONG)d->DmaPhys) || (d->Kwh[5] != 0) || (d->Kwh[6] * 0x1000u != d->DmaSize) ||
        (d->Kwh[9] != (ULONG)KW_BAR0_PHYS) ||
        (d->Kwh[11] != L_OFF_TXCMD) || (d->Kwh[12] != L_NCMD) || (d->Kwh[13] != L_OFF_TXBUF) || (d->Kwh[14] != L_TXBUF_STRIDE) ||
        (d->Kwh[15] != L_OFF_RXD) || (d->Kwh[16] != L_NRX) || (d->Kwh[17] != L_RX_FIRST) || (d->Kwh[18] != L_RX_N) ||
        (d->Kwh[19] != L_OFF_RXBUF) || (d->Kwh[20] != L_RXBUF) ||
        (d->Kwh[24] >= L_NCMD) || (d->Kwh[25] >= L_NRX) || (d->Kwh[27] >= L_NRX) || (d->Kwh[28] >= L_NRX) ||
        ((d->Kwh[30] & (KWH_F_PATCH | KWH_F_READY | KWH_F_NICCAP)) != (KWH_F_PATCH | KWH_F_READY | KWH_F_NICCAP)) ||
        (d->R7[0] != (ULONG)d->DmaPhys + L_OFF_RXD + (RING_EVT - L_RX_FIRST) * 0x40u)) {
        KwEv (d, EV_GATE, 9);
        return FALSE;
    }

    /* TX15: UEFI's next slot must agree with the hardware CIDX (nothing queued since) */
    if (d->T15[2] != d->Kwh[24]) {
        KwEv (d, EV_GATE, 10);
        return FALSE;
    }

    /* v0.2: KWH1 v2 data rings (TX0 / RX4); everything else is v1-compatible */
    if (d->KwhVer == KWH_VERSION2) {
        d->Tx0Off    = d->Kwh[39];
        d->Tx0N      = d->Kwh[40];
        d->Tx0Buf    = d->Kwh[41];
        d->Tx0Stride = d->Kwh[42];
        d->Rx4Off    = d->Kwh[43];
        d->Rx4N      = d->Kwh[44];
        d->Rx4Buf    = d->Kwh[45];
        d->Rx4Size   = d->Kwh[46];
        if ((d->Tx0N == 0) || (d->Tx0N > 128) || (d->Tx0Stride < 0x600) || (d->Rx4N == 0) || (d->Rx4N > 64) ||
            (d->Rx4Size != L_RXBUF) || (d->Kwh[26] >= d->Rx4N) ||
            (d->Tx0Off + d->Tx0N * 16u > d->DmaSize) || (d->Tx0Buf + d->Tx0N * d->Tx0Stride > d->DmaSize) ||
            (d->Rx4Off + d->Rx4N * 16u > d->DmaSize) || (d->Rx4Buf + d->Rx4N * d->Rx4Size > d->DmaSize) ||
            (KwRd (d, KW_TXR (0) + 0) != (ULONG)d->DmaPhys + d->Tx0Off) || ((KwRd (d, KW_TXR (0) + 4) & 0xFFFu) != d->Tx0N) ||
            (KwRd (d, KW_RXR (L_RX_FIRST) + 0) != (ULONG)d->DmaPhys + d->Rx4Off) ||
            ((KwRd (d, KW_RXR (L_RX_FIRST) + 4) & 0xFFFu) != d->Rx4N)) {
            KwEv (d, EV_GATE, 11);
            return FALSE;
        }

        d->Tx0Idx = KwRd (d, KW_TXR (0) + 8) % d->Tx0N;
    } else if (d->Kwh[26] >= L_NRX) {
        KwEv (d, EV_GATE, 9);
        return FALSE;
    }

    RtlCopyMemory (d->OwnMac, &d->Kwh[31], 6);
    d->CmdIdx   = d->Kwh[24];
    d->EvtIdx   = d->Kwh[25];
    d->RxIdx[0] = d->Kwh[26];
    d->RxIdx[1] = d->Kwh[27];
    d->RxIdx[2] = d->Kwh[28];
    d->Seq      = (UCHAR)d->Kwh[29];
    d->ScanSeq  = 1;
    KwEv (d, EV_KWH, d->Kwh[30]);
    return TRUE;
}

/* on stop: write our software ring indices back into KWH1 so that a later "sc start" can continue the session */
static VOID KwSaveKwh (KW_DEV *d)
{
    ULONG i;

    d->Kwh[24] = d->CmdIdx;
    d->Kwh[25] = d->EvtIdx;
    d->Kwh[26] = d->RxIdx[0];
    d->Kwh[27] = d->RxIdx[1];
    d->Kwh[28] = d->RxIdx[2];
    d->Kwh[29] = d->Seq;
    d->Kwh[38] = d->Kwh[38] + 1;                  /* number of Windows sessions that handed back */
    d->Kwh[63] = KwCrc32 ((const UCHAR *)d->Kwh, KWH_SIZE - 4);
    for (i = 0; i < 64; i++) {
        KwDmaWr32 (d, KWH_OFF + i * 4, d->Kwh[i]);
    }

    KwBarrier ();
}

/* v0.2.29: drain all ready RX7 slots (4-slot ring shared by TxFreeRpt, TXS, UNI events) */
static ULONG KwEvtDrain (KW_DEV *d)
{
    ULONG EvtWork = 0;

    while (KwEvtPoll (d)) {
        EvtWork++;
        if (KwEvtIsFrame (d)) {
            KwHandleFrameEvt (d);
        } else if (d->Evt[36] == 0x0B) {
            d->Sleep0B++;
        } else if (!KwStaEvent (d)) {
            d->OtherEvents++;
            KwEv (d, EV_EID, ((ULONG)d->Evt[36] << 8) | 5u);
        }
    }

    return EvtWork;
}

static VOID KwRun (KW_DEV *d)
{
    ULONGLONG LastScan;
    ULONGLONG LastPub;
    ULONG     LastTrace = 0;
    ULONG     Drained;

    KwEv (d, EV_START, d->Mode);
    if (d->Mode == 0) {
        d->State = ST_MODE0;
        KwSignalAttached ();
        KwPublish (d);
        return;
    }

    d->State = ST_WAIT;
    KwPublish (d);
    if (!KwGate (d) || !KwAttach (d)) {
        d->State = ST_GATE_FAIL;
        KwSignalAttached ();
        KwPublish (d);
        return;
    }

    if (d->Mode == 1) {
        d->State = ST_READONLY;
        KwSignalAttached ();
        KwPublish (d);
        return;
    }

    d->State = ST_RUNNING;
    d->Step  = 7;
    KwSignalAttached ();                          /* v0.2: Kw6653Start waits for this so the MAC is known early */
    KwDriverOwn (d);
    KwEv (d, EV_DRVOWN, d->DrvOwnMs);

    /* drain whatever the firmware queued between EBS and now */
    Drained = 0;
    while ((Drained < 256) && KwEvtPoll (d)) {
        if (KwEvtIsFrame (d)) {
            KwHandleFrameEvt (d);
        } else if (d->Evt[36] == 0x0B) {
            d->Sleep0B++;
        } else if (!KwStaEvent (d)) {
            d->OtherEvents++;
            KwEv (d, EV_EID, ((ULONG)d->Evt[36] << 8) | 4u);
        }

        Drained++;
    }

    KwDataPoll (d);
    KwEv (d, EV_DRAIN, Drained);

    d->Step = 8;
    KwNicCap (d);
    KwPublish (d);

    if (d->KwhVer == KWH_VERSION2) {
        KwStaInit (d);                            /* v0.2: RX header translation on */
        if (d->MbmcMode == 1u) {
            KwMbmcSet (d, 1);                     /* v0.2.35: vendor DbdcMode 1 (static DBDC) at start */
        }
    }

    d->Step = 9;
    KwScan (d);
    KwPublish (d);

    d->Step  = 10;
    LastScan = KwNowMs ();
    LastPub  = LastScan;
    {
        ULONGLONG LastMib     = LastScan;
        ULONGLONG LastDeferMs = 0;
        ULONG     IdleYields  = 0;
        ULONG     ContBursts  = 0;

        while (!KwStopping ()) {
            ULONG RxWork;
            ULONG EvtWork = 0;
            ULONG Free0   = d->Rx7FreeRpt;
            ULONG RxData0 = d->RxData;
            ULONG FreeWork;

            d->Ticks++;
            EvtWork  = KwEvtDrain (d);            /* v0.2.29: service 4-slot RX7 BEFORE RX4 so TxFreeRpt / TXS never overflow */
            RxWork   = KwDataPollEx (d, TRUE);    /* v0.2.30: 128-pkt RX4 cap + RX7 interleave every 32 pkts */
            if ((d->RxBaBuffered != 0) || (d->RxBaAmsduHold != 0)) {
                KwRxBaTimeout (d);                /* v0.2.25/28: flush head-miss RX BA holes / incomplete A-MSDUs */
            }
            if (!KwRxqEmpty ()) {                 /* v0.2.33: always notify when gRxq non-empty (fixes RxWork==0 / RxBaTimeout / ArmRxNotify zero-sleep livelock) */
                if (KwRxNotifyIfNeeded () && (RxWork == 0)) {
                    d->RxLateNotifies++;
                }
            }
            EvtWork += KwEvtDrain (d);            /* v0.2.29: and again AFTER RX4 */

            KwEapolService (d);                   /* v0.2.7: EAPOL on the 802.11 path */
            KwDataService (d);                    /* v0.2.11: data on the 802.11 / v0.2.27 native 802.3 path */
            KwAltProbe (d);                       /* v0.2.20 */
            KwProbe8023 (d);                      /* v0.2.27: safe native 802.3 HW MAT auto-probe */
            KwStaService (d);                     /* v0.2: connect / disconnect / key requests, TX-done housekeeping */

            if ((InterlockedExchange (&gScanRequest, 0) != 0) ||
                ((d->RescanSec != 0) && (KwNowMs () - LastScan >= (ULONGLONG)d->RescanSec * 1000u))) {
                /* a scan requested by Windows within 8 s of the last one is served from the table;
                   v0.2.13: while connected no off-channel scan at all (the table keeps being fed by the AP's beacons) */
                if ((d->StaState != KW_STA_IDLE) && (d->ScanWhileConn == 0)) {
                    d->ScanSkipConn++;
                    LastScan = KwNowMs ();
                } else if (KwNowMs () - LastScan >= 8000) {
                    KwDriverOwn (d);
                    KwScan (d);
                    LastScan = KwNowMs ();
                    KwPublish (d);
                }
            }

            if ((d->StaState == KW_STA_CONNECTED) && (d->PtkSet != 0) && (d->GtkSet != 0) &&
                (d->PwrDiagOn != 0) && (d->PwrQueried == 0) && (d->CmdStuck == 0) &&
                (((ULONG)KwNowMs () - d->ConnT0) >= 1500u)) {
                d->PwrQueried = 1u;
                KwQueryTxPower (d);               /* v0.2.29: one-shot read-only TX power table query (UNI CID 0x2B Tag 7) */
            }

            FreeWork = d->Rx7FreeRpt - Free0;
            if (d->RxData != RxData0) {           /* v0.2.30/31: true RX data only (updated BEFORE publish/MIB defer check) */
                ULONGLONG RxNow = KwNowMs ();

                d->LastRxMs = RxNow;
                if ((d->RxData - RxData0) >= 4u) {
                    d->LastRxBurstMs = RxNow;     /* v0.2.33: genuine DL burst (>=4 pkts or >=256 B frame; never upload TCP ACKs) */
                }
            }

            {
                ULONGLONG NowMs     = KwNowMs ();
                ULONGLONG LastTraf  = d->LastTrafMs;
                ULONGLONG LastRx    = d->LastRxMs;
                BOOLEAN   TrafBusy  = (BOOLEAN)((d->PubDeferOn != 0) &&
                                                (((LastTraf != 0) && ((NowMs <= LastTraf) || (NowMs - LastTraf < 2000u))) ||
                                                 ((LastRx != 0) && ((NowMs <= LastRx) || (NowMs - LastRx < 2000u)))));
                BOOLEAN   BurstBusy = (BOOLEAN)((d->PubDeferOn != 0) &&
                                                (((LastTraf != 0) && ((NowMs <= LastTraf) || (NowMs - LastTraf < 500u))) ||
                                                 ((LastRx != 0) && ((NowMs <= LastRx) || (NowMs - LastRx < 500u)))));
                BOOLEAN   PubDue;

                if ((d->StaState == KW_STA_CONNECTED) && (d->PtkSet != 0) && (d->GtkSet != 0) &&
                    (d->MibDiagOn != 0) && (d->CmdStuck == 0) && (d->MibFails < 3u) &&
                    (NowMs - LastMib >= 10000u) && (!BurstBusy || (NowMs - LastMib >= 60000u))) {
                    LastMib = NowMs;
                    KwQueryMib (d);               /* v0.2.27..34: query HW MIB every 10 s (deferred during active burst, 60 s cap) */
                }

                PubDue = (BOOLEAN)((NowMs - LastPub >= 10000u) ||
                                   (((ULONG)gTraceN != LastTrace) && (NowMs - LastPub >= 1000u)) ||
                                   ((d->PubDeferOn != 0) && !TrafBusy && (NowMs - LastPub >= 3000u) &&
                                    ((LastTraf > LastPub) || (LastRx > LastPub))));
                if (PubDue) {
                    if ((TrafBusy && (NowMs - LastPub < 300000u)) ||
                        (BurstBusy && (NowMs - LastPub < 360000u))) {
                        if ((LastDeferMs == 0) || (NowMs - LastDeferMs >= 1000u)) {
                            LastDeferMs = NowMs;
                            d->PubDeferred++;     /* v0.2.31/34: never stall active bursts (300 s traffic / 360 s burst cap) */
                        }
                    } else {
                        LastPub   = NowMs;
                        LastTrace = (ULONG)gTraceN;
                        KwPublish (d);
                    }
                }
            }

            if ((d->StaState == KW_STA_CONNECTED) && (KwNowMs () - d->TrafMs >= 1000u)) {
                ULONG Ack = d->DataAck[1] + d->DataAck[2];   /* v0.2.19: one traffic entry per second while connected */
                ULONG dTx = d->TxData - d->TrafTx;
                ULONG dRx = d->RxData - d->TrafRx;
                ULONG RxS = dRx >> 5;                        /* v0.2.30: 32 pkt/unit, saturated at 255 (>= 8160 pkt/s ~98 Mb/s) */

                if (RxS > 0xFFu) {
                    RxS = 0xFFu;
                }

                d->TrafMs = KwNowMs ();
                KwKlog (d, 0x40u, (dTx & 0xFFFFu) | (((Ack - d->TrafAck) & 0xFFFFu) << 16),
                        ((d->DataQDrop - d->TrafDrop) & 0xFFu) | (((d->DataSendFail - d->TrafFail) & 0xFFu) << 8) |
                        (((d->DataTxsLost - d->TrafLost) & 0xFFu) << 16) | (RxS << 24));
                if ((dTx + dRx) >= 16u) {                    /* v0.2.32: preserve active-traffic seconds in Tlog00..31 */
                    KW_TLOG_ENTRY *E = &d->Tlog[d->TlogN % KW_TLOG_N];

                    E->Sec    = (ULONG)((d->TrafMs - gKlogT0) / 1000u);
                    E->Tx     = dTx;
                    E->Rx     = dRx;
                    E->Rfull  = d->Tx0RingFull - d->TrafRfull;
                    E->Slide  = d->RxBaSlide - d->TrafSlide;
                    E->Dup    = d->RxBaDup - d->TrafDup;
                    E->Oor    = d->MibRxOor - d->TrafOor;
                    E->RxqMax = d->SecRxqMax;
                    E->Rate   = d->LastTxsRate;
                    E->Ext    = d->LastTxsExt;
                    d->TlogN++;
                }

                d->SecRxqMax = 0;
                d->TrafRfull = d->Tx0RingFull;
                d->TrafSlide = d->RxBaSlide;
                d->TrafDup   = d->RxBaDup;
                d->TrafOor   = d->MibRxOor;
                d->TrafTx = d->TxData; d->TrafAck = Ack; d->TrafDrop = d->DataQDrop;
                d->TrafFail = d->DataSendFail; d->TrafLost = d->DataTxsLost; d->TrafRx = d->RxData;
            }

            if ((d->FastPoll != 0) && (d->StaState == KW_STA_CONNECTED)) {
                if (KwRx4Ready (d) && (ContBursts < 2u)) {
                    ContBursts++;
                    IdleYields = 0;
                    d->FastPolls++;               /* v0.2.33: cap no-yield drain at 2 bursts (keeps oor=0 without starving NetRxQueue) */
                } else if ((RxWork >= 1u) || (EvtWork >= 1u) || (FreeWork >= 1u) || (gDqHead != gDqTail)) {
                    ContBursts = 0;
                    IdleYields = 0;
                    d->FastPolls++;               /* v0.2.27: any RX4 / RX7 / Free-Done / TX work -> immediate yield */
                    KwYield ();
                } else if ((d->FastTail != 0) &&
                           (d->LastRxBurstMs != 0) && (KwNowMs () - d->LastRxBurstMs <= 2u) &&
                           (IdleYields < d->FastTail)) {
                    ContBursts = 0;
                    IdleYields++;
                    d->FastPolls++;               /* v0.2.33: DL-burst-only tail (never spins on !KwRxqEmpty or upload TCP ACKs) */
                    KwYield ();
                } else {
                    ContBursts = 0;
                    IdleYields = 0;
                    if (d->TxWakeOn != 0) {
                        ULONG Us = 1000u;

                        if ((d->LastTrafMs != 0) && (KwNowMs () - d->LastTrafMs <= 20u)) {
                            Us = (d->PollUs < 1000u) ? d->PollUs : 1000u;
                            if ((d->Tx0InFlight != 0) && (d->PollUs < 1000u) && (Us > 250u)) {
                                Us = 250u;        /* v0.2.34: low-latency 250 us RX4/RX7 poll while upload TX is in flight */
                            }
                        }

                        KwWaitWakeUs (Us);        /* v0.2.30/34: event-wakeable active 250-500 us / idle 1 ms wait */
                    } else {
                        KwSleepMs (1u);
                    }
                }
            } else {
                ContBursts = 0;
                IdleYields = 0;
                if ((d->StaState != 0) && (d->TxWakeOn != 0)) {
                    KwWaitWakeUs (1000u);
                } else {
                    KwSleepMs ((d->StaState != 0) ? 1u : 20u);   /* v0.2: poll fast while connected (data path) */
                }
            }
        }
    }

    KwStaShutdown (d);
    KwEv (d, EV_STOP, 1);
    KwSaveKwh (d);
    KwPublish (d);
}


/* ======================================================================== */
/*  v0.2 public API (kernel; the host simulator calls KwSta* directly)      */
/* ======================================================================== */

#ifndef KW_HOST_SIM

static ULONG KwRequest (ULONG Type, ULONG TimeoutMs)
{
    LARGE_INTEGER T;
    NTSTATUS      S;

    if ((gDev == NULL) || (gDev->State != ST_RUNNING)) {
        return KW6653_E_NOTREADY;
    }

    gReq.Type = Type;
    KeClearEvent (&gReq.Done);
    InterlockedExchange (&gReq.Pending, 1);
    T.QuadPart = -(LONGLONG)TimeoutMs * 10000;
    S          = KeWaitForSingleObject (&gReq.Done, Executive, KernelMode, FALSE, &T);
    if (S == STATUS_TIMEOUT) {
        /* the worker may still pick it up later; make sure it does not touch caller memory */
        if (InterlockedCompareExchange (&gReq.Pending, 0, 1) == 1) {
            return KW6653_E_TIMEOUT;
        }

        KeWaitForSingleObject (&gReq.Done, Executive, KernelMode, FALSE, NULL);
    }

    return gReq.Result;
}

ULONG Kw6653Connect (const KW6653_CONNECT *C, KW6653_ASSOC *A)
{
    ULONG R;

    ExAcquireFastMutex (&gReqLock);
    gReq.C = *C;
    gReq.A = A;
    R      = KwRequest (KW_REQ_CONNECT, 20000);
    if (R == KW6653_E_NOTREADY || R == KW6653_E_TIMEOUT) {
        A->Result = R;
    }

    gReq.A = NULL;
    ExReleaseFastMutex (&gReqLock);
    return R;
}

VOID Kw6653Disconnect (VOID)
{
    ExAcquireFastMutex (&gReqLock);
    KwRequest (KW_REQ_DISCONNECT, 5000);
    ExReleaseFastMutex (&gReqLock);
}

ULONG Kw6653SetKey (BOOLEAN Pairwise, ULONG KeyId, ULONG Cipher, const UCHAR *Key, ULONG KeyLen, const UCHAR *Rsc, ULONG RscLen)
{
    ULONG R;

    if ((Key == NULL) || (KeyLen > sizeof (gReq.Key))) {
        return KW6653_E_PARAM;
    }

    ExAcquireFastMutex (&gReqLock);
    gReq.Pair   = Pairwise;
    gReq.KeyId  = KeyId;
    gReq.Cipher = Cipher;
    gReq.KeyLen = KeyLen;
    RtlCopyMemory (gReq.Key, Key, KeyLen);
    gReq.RscLen = 0;
    RtlZeroMemory (gReq.Rsc, sizeof (gReq.Rsc));
    if (Rsc != NULL) {
        gReq.RscLen = (RscLen > sizeof (gReq.Rsc)) ? sizeof (gReq.Rsc) : RscLen;
        RtlCopyMemory (gReq.Rsc, Rsc, gReq.RscLen);
    }

    R = KwRequest (KW_REQ_KEY, 5000);
    RtlZeroMemory (gReq.Key, sizeof (gReq.Key));
    ExReleaseFastMutex (&gReqLock);
    return R;
}

/* v0.2.16: what Windows asked to delete (WDI_SET_DELETE_CIPHER_KEYS TLV), logged before Kw6653DeleteKeys */

VOID Kw6653NoteDeleteKeys (const UCHAR *Tlv, ULONG TlvLen)
{
    ULONG n = (TlvLen < sizeof (gDelTlv)) ? TlvLen : (ULONG)sizeof (gDelTlv);

    gDelTlvLen = TlvLen;
    gDelKeysN++;
    if ((Tlv != NULL) && (n != 0)) {
        RtlCopyMemory (gDelTlv, Tlv, n);
    }

    if (gDev != NULL) {
        KwKlog (gDev, 0x21u, TlvLen, ((Tlv != NULL) && (TlvLen >= 4u)) ? Le32 (Tlv) : 0u);
    }
}

VOID Kw6653DeleteKeys (VOID)
{
    ExAcquireFastMutex (&gReqLock);
    KwRequest (KW_REQ_DELKEYS, 2000);
    ExReleaseFastMutex (&gReqLock);
}

#endif /* !KW_HOST_SIM */

BOOLEAN Kw6653DataPathReady (VOID)
{
    return (BOOLEAN)((gDev != NULL) && (gDev->State == ST_RUNNING) && (gDev->KwhVer == KWH_VERSION2));
}

BOOLEAN Kw6653IsConnected (VOID)
{
    return (BOOLEAN)((gDev != NULL) && (gDev->StaState == KW_STA_CONNECTED));
}

/* v0.2.5: the OS (nwifi, native 802.11) hands us 802.11 data frames: ToDS, A1 BSSID, A2 SA, A3 DA, [QoS], LLC/SNAP.
   Convert to 802.3 in Out (DA | SA | EtherType | payload). Returns the 802.3 length, 0 = not such a frame. */
static ULONG KwDot11To8023 (KW_DEV *d, const UCHAR *F, ULONG L, UCHAR *Out, ULONG OutMax)
{
    ULONG H;

    if ((L < 24u + 8u) || ((F[0] & 0x0Cu) != 0x08u) || ((F[1] & 0x03u) != 0x01u) || (RtlCompareMemory (F + 4, d->Bssid, 6) != 6)) {
        return 0;
    }

    H = 24u;
    if ((F[0] & 0x80u) != 0) {                    /* QoS data */
        H += 2u;
        if ((F[1] & 0x80u) != 0) {                /* +HTC */
            H += 4u;
        }
    }

    if ((L < H + 8u) || (F[H] != 0xAA) || (F[H + 1] != 0xAA) || (F[H + 2] != 0x03) || (F[H + 3] != 0x00) || (F[H + 4] != 0x00) ||
        ((F[H + 5] != 0x00) && (F[H + 5] != 0xF8)) || (L - H - 6u + 12u > OutMax)) {
        return 0;
    }

    RtlCopyMemory (Out, F + 16, 6);               /* DA = A3 */
    RtlCopyMemory (Out + 6, F + 10, 6);           /* SA = A2 */
    RtlCopyMemory (Out + 12, F + H + 6, L - H - 6u);
    return L - H - 6u + 12u;
}

/* v0.2.28: submit one frame under gTxLock (shared by Kw6653DataTx and Kw6653DataTxBatch) */
static BOOLEAN Kw6653DataTxOneLocked (KW_DEV *d, const UCHAR *Frame, ULONG Len, BOOLEAN DeferDoorbell, BOOLEAN *PendingDb)
{
    static UCHAR E[2048];                         /* only used under gTxLock */
    ULONG        EL;

    if ((Frame == NULL) || (Len < 14u)) {
        return FALSE;
    }

    EL = (Len <= sizeof (E) + 18u) ? KwDot11To8023 (d, Frame, Len, E, sizeof (E)) : 0;
    if (EL != 0) {
        d->TxFrom80211++;
        return KwTx8023 (d, E, EL, DeferDoorbell, PendingDb);
    }

    if (((Frame[0] & 0x0Cu) == 0x08u) && ((Frame[1] & 0x03u) == 0x01u) && (Len >= 32u)) {
        d->TxBadFmt++;                            /* looks like 802.11 ToDS but did not convert: still try it as 802.3 */
        KwFlog (d, 5u, Len, ((ULONG)Frame[0] << 8) | Frame[1], ((ULONG)Frame[24] << 24) | ((ULONG)Frame[25] << 16) |
                ((ULONG)Frame[26] << 8) | Frame[27]);
    }

    d->TxFrom8023++;
    return KwTx8023 (d, Frame, Len, DeferDoorbell, PendingDb);
}

BOOLEAN Kw6653DataTx (const UCHAR *Frame, ULONG Len)
{
    KIRQL   Irql;
    BOOLEAN Ok;
    BOOLEAN NeedWake;

    if ((gDev == NULL) || (Frame == NULL) || (Len < 14)) {
        return FALSE;
    }

    KeAcquireSpinLock (&gTxLock, &Irql);
    Ok       = Kw6653DataTxOneLocked (gDev, Frame, Len, FALSE, NULL);
    NeedWake = (BOOLEAN)(Ok && (gDev->TxWakeOn != 0) && ((gDqHead != gDqTail) || (gEapolPend != 0)));
    KeReleaseSpinLock (&gTxLock, Irql);
    if (NeedWake) {
        KwWakeWorker ();                          /* v0.2.29: only wake KwRun when worker has gDq/EAPOL work, never on direct TX0 */
    }

    return Ok;
}

/* v0.2.28: batched TX0 submission - one gTxLock, lazy cached DIDX, single PCIe TX0 doorbell per burst */
ULONG Kw6653DataTxBatch (const KW6653_TX_PKT *Pkts, ULONG Count)
{
    static UCHAR Raw[2048];                       /* only used under gTxLock for multi-fragment packets */
    KIRQL        Irql;
    BOOLEAN      Defer;
    BOOLEAN      PendingDb = FALSE;
    ULONG        OkCnt     = 0;
    ULONG        i;
    BOOLEAN      NeedWake;

    if ((gDev == NULL) || (Pkts == NULL) || (Count == 0)) {
        return 0;
    }

    KeAcquireSpinLock (&gTxLock, &Irql);
    Defer = (gDev->TxBatchOn != 0) ? TRUE : FALSE;
    gDev->TxBatchCalls++;
    gDev->TxBatchPkts += Count;
    if (Count > gDev->TxBatchMax) {
        gDev->TxBatchMax = Count;
    }

    for (i = 0; i < Count; i++) {
        const KW6653_TX_PKT *P = &Pkts[i];
        const UCHAR         *Frame;
        ULONG                Len;

        if ((P->FragCnt == 0) || (P->FragCnt > KW6653_TX_FRAG_MAX) || (P->TotalLen < 14u) || (P->TotalLen > sizeof (Raw))) {
            continue;
        }

        if (P->FragCnt == 1u) {
            Frame = P->Frag[0];
            Len   = P->FragLen[0];
        } else {
            ULONG f;
            ULONG Off = 0;

            for (f = 0; f < P->FragCnt; f++) {
                ULONG fl = P->FragLen[f];

                if ((P->Frag[f] == NULL) || (fl > sizeof (Raw) - Off)) {
                    Off = 0;
                    break;
                }

                RtlCopyMemory (Raw + Off, P->Frag[f], fl);
                Off += fl;
            }

            Frame = Raw;
            Len   = Off;
        }

        if ((Len >= 14u) && Kw6653DataTxOneLocked (gDev, Frame, Len, Defer, &PendingDb)) {
            OkCnt++;
        }
    }

    if (PendingDb) {                              /* invariant: always flush TX0 CIDX before releasing gTxLock */
        KwBarrier ();
        KwWr (gDev, KW_TXR (0) + 8, gDev->Tx0Idx);
        gDev->TxBatchDoorbells++;
    }

    {
        BOOLEAN TxHwm = FALSE;

        if ((OkCnt != 0) && (gDev->Tx0N >= 16u)) {
            ULONG Thr = (gDev->TxWakeThr != 0) ? gDev->TxWakeThr : (gDev->Tx0N >> 1);

            if ((gDev->Tx0InFlight >= Thr) ||
                ((gDev->Tx0Busy[gDev->Tx0Idx] != 0) && (gDev->Tx0Free[gDev->Tx0Idx] == 0))) {
                TxHwm = TRUE;
            }
        }

        NeedWake = (BOOLEAN)((OkCnt != 0) && (gDev->TxWakeOn != 0) &&
                             ((gDqHead != gDqTail) || (gEapolPend != 0) || TxHwm));
        if (NeedWake && TxHwm && (gDqHead == gDqTail) && (gEapolPend == 0)) {
            gDev->TxWakeHwm++;                    /* v0.2.31..34: wake KwRun on exact Tx0InFlight >= TxWakeThr (default 16) */
        }
    }
    KeReleaseSpinLock (&gTxLock, Irql);
    if (NeedWake) {
        KwWakeWorker ();                          /* v0.2.29/31: wake KwRun on gDq/EAPOL fallback or TX0 >=50% HWM */
    }

    return OkCnt;
}

ULONG Kw6653DataRxPop (UCHAR *Buf, ULONG Max)
{
    ULONG L = KwRxqPop (Buf, Max);

    if ((L != 0) && (gDev != NULL)) {
        gDev->RxqPops++;
    }

    return L;
}

VOID Kw6653QStat (ULONG Id, LONG Delta)            /* v0.2.4: NetAdapter queue counters, any IRQL <= DISPATCH_LEVEL */
{
    if (Id < 16u) {
        InterlockedExchangeAdd (&gQStat[Id], Delta);
    }
}

VOID Kw6653SetRxNotify (KW6653_NOTIFY *Fn, PVOID Ctx)   /* PASSIVE_LEVEL, never from inside the callback */
{
    ULONG t;

    InterlockedExchange (&gRxArmed, 0);
    gRxNotifyFn  = NULL;
    KwBarrier ();
    for (t = 0; (t < 1000) && (gRxNotifyBusy != 0); t++) {
        KwSleepMs (1);                            /* a notify already in flight must finish with the old queue */
    }

    gRxNotifyCtx = Ctx;
    KwBarrier ();
    gRxNotifyFn  = Fn;
}

VOID Kw6653Trace (ULONG Msg, ULONG Status)       /* any IRQL <= DISPATCH_LEVEL */
{
    ULONG i = (ULONG)InterlockedIncrement (&gTraceN) - 1u;

    gTraceMsg[i % KW_TRACE_N] = Msg;
    gTraceSt[i % KW_TRACE_N]  = Status;
    gTraceMs[i % KW_TRACE_N]  = (ULONG)KwNowMs ();
    if ((gDev != NULL) && ((Msg & 0xFFFFu) != 0x22u)) {   /* v0.2.17: WDI commands / indications in the key timeline (not GET_STATISTICS) */
        KwKlog (gDev, ((Msg & 0x80000000u) != 0) ? 0x31u : 0x30u, Msg & 0xFFFFu, Status);
    }
}

ULONG Kw6653LinkLossReason (VOID)
{
    return (gDev != NULL) ? gDev->LinkLoss : 0;
}

VOID Kw6653ArmRxNotify (BOOLEAN Arm)
{
    if (!Arm) {
        InterlockedExchange (&gRxArmed, 0);
        return;
    }

    InterlockedExchange (&gRxArmed, 1);
    if ((gDev != NULL) && (gDev->TxWakeOn != 0) && !KwRxqEmpty ()) {
        KwWakeWorker ();                          /* v0.2.28: frames already waiting -> wake KwRun immediately (~5 us) */
    }
}

VOID Kw6653SetLinkCallback (KW6653_NOTIFY *Fn, PVOID Ctx)
{
    gLinkCtx = Ctx;
    gLinkFn  = Fn;
}

/* ======================================================================== */
/*  public API (kw6653.h)                                                   */
/* ======================================================================== */

#ifndef KW_HOST_SIM

static volatile LONG gStarted;

KSTART_ROUTINE KwThread;

VOID KwThread (PVOID Ctx)
{
    KW_DEV *d = (KW_DEV *)Ctx;

    if (d->WorkerPrio != 0) {
        KeSetPriorityThread (KeGetCurrentThread (), (KPRIORITY)d->WorkerPrio);   /* v0.2.32: prevent RX4 starvation by priority-8 user/browser threads */
    }

    ExSetTimerResolution (5000, TRUE);            /* v0.2.28: 0.5 ms timer resolution (platform-clamped) for low-latency RX/ACK polling */
    if (!KwStopping ()) {
        KwRun (d);
    }

    ExSetTimerResolution (0, FALSE);
    PsTerminateSystemThread (STATUS_SUCCESS);
}

NTSTATUS Kw6653Start (VOID)
{
    NTSTATUS Status;

    if (InterlockedCompareExchange (&gStarted, 1, 0) != 0) {
        return STATUS_SUCCESS;                    /* already running */
    }

    KeInitializeEvent (&gStop, NotificationEvent, FALSE);
    KeInitializeEvent (&gWakeEvt, SynchronizationEvent, FALSE);
    InterlockedExchange (&gRunSleeping, 0);
    KeInitializeEvent (&gAttached, NotificationEvent, FALSE);
    KeInitializeEvent (&gReq.Done, NotificationEvent, FALSE);
    ExInitializeFastMutex (&gApLock);
    ExInitializeFastMutex (&gReqLock);
    KeInitializeSpinLock (&gTxLock);
    KeInitializeSpinLock (&gRxLock);
    RtlInitEmptyUnicodeString (&gParamPath, gParamBuf, (USHORT)(sizeof (gParamBuf) - sizeof (WCHAR)));
    RtlAppendUnicodeToString (&gParamPath, L"\\Registry\\Machine\\System\\CurrentControlSet\\Services\\KlimtWifiCx\\Parameters");
    gParamBuf[gParamPath.Length / sizeof (WCHAR)] = 0;
    RtlCreateRegistryKey (RTL_REGISTRY_ABSOLUTE, gParamPath.Buffer);

#if defined(NTDDI_WIN10_VB) && (NTDDI_VERSION >= NTDDI_WIN10_VB)
    gDev = (KW_DEV *)ExAllocatePool2 (POOL_FLAG_NON_PAGED, sizeof (KW_DEV), KW_TAG);
#else
    gDev = (KW_DEV *)ExAllocatePoolWithTag (NonPagedPoolNx, sizeof (KW_DEV), KW_TAG);
    if (gDev != NULL) {
        RtlZeroMemory (gDev, sizeof (KW_DEV));
    }
#endif
    if (gDev == NULL) {
        InterlockedExchange (&gStarted, 0);
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    gKlogT0 = KwNowMs ();                         /* v0.2.16 */
    gSklogN = 0;                                  /* v0.2.19 */
    InterlockedExchange (&gKlogN, 0);
    InterlockedExchange (&gKlogKeys, 0);

#if defined(NTDDI_WIN10_VB) && (NTDDI_VERSION >= NTDDI_WIN10_VB)
    gRxq  = (KW_RXQ *)ExAllocatePool2 (POOL_FLAG_NON_PAGED, sizeof (KW_RXQ), KW_TAG);
    gRxBa = (KW_RXBA *)ExAllocatePool2 (POOL_FLAG_NON_PAGED, sizeof (KW_RXBA), KW_TAG);
#else
    gRxq  = (KW_RXQ *)ExAllocatePoolWithTag (NonPagedPoolNx, sizeof (KW_RXQ), KW_TAG);
    if (gRxq != NULL) {
        RtlZeroMemory (gRxq, sizeof (KW_RXQ));
    }
    gRxBa = (KW_RXBA *)ExAllocatePoolWithTag (NonPagedPoolNx, sizeof (KW_RXBA), KW_TAG);
    if (gRxBa != NULL) {
        RtlZeroMemory (gRxBa, sizeof (KW_RXBA));
    }
#endif

    gDev->Mode      = KwRegReadDword (L"Mode", 2);
    gDev->RescanSec = KwRegReadDword (L"ScanPeriodSec", 30);
    gDev->TkipMicSwap = KwRegReadDword (L"TkipMicSwap", 1);
    gDev->RxFmt       = KwRegReadDword (L"RxFormat", 1) & 1u;
    gDev->EapolRate   = KwRegReadDword (L"EapolFixedRate", 1) & 1u;
    gDev->EapolTxMode = KwRegReadDword (L"EapolTxMode", 3);
    /* v0.2.10: switches use NEW names. v0.2.8/v0.2.9 published their state as Tx0CtParse / Tx0Dw6 / StaHdrTrans in this
       same key and then read those back as settings - so v0.2.9 still ran with Tx0CtParse 72 (the hang). Never again:
       Sw* are only read, Cfg* are only written. */
    gDev->Dw6Extra    = KwRegReadDword (L"SwTx0Dw6", 0) & 0xCu;
    gDev->StaHdrTrans = KwRegReadDword (L"SwHdrTrans", 0) & 1u;
    gDev->DataTxMode  = KwRegReadDword (L"SwDataTx", 3);
    gDev->DataFixRate = KwRegReadDword (L"SwDataFixRate", 1) & 1u;
    gDev->McuInflightMax = KwRegReadDword (L"SwMcuInflight", 1);
    gDev->ScanWhileConn  = KwRegReadDword (L"SwScanConnected", 0) & 1u;
    gDev->Allow5G        = KwRegReadDword (L"Sw5G", 1) & 1u;          /* v0.2.24: enabled with 5 GHz FixRate=1 (6M OFDM) + TGID fix */
    gDev->LossQuiesce    = KwRegReadDword (L"SwLossQuiesce", 1) & 1u;   /* v0.2.14 */
    gDev->EvtPumpOn      = KwRegReadDword (L"SwEvtPump", 1) & 1u;
    gDev->KeyDrainOn     = KwRegReadDword (L"SwKeyDrain", 1) & 1u;   /* v0.2.15 */
    gDev->BcnFilterMs    = KwRegReadDword (L"SwBcnFilterMs", 2000);   /* v0.2.18 */
    gDev->ProbeOn        = KwRegReadDword (L"SwAltProbe", 2);         /* v0.2.32: 0=off, 1=always 5 s, 2=defer during active traffic once TX0 proven */
    gDev->ConnStateMode  = KwRegReadDword (L"SwConnState", 0);         /* v0.2.22: default 0 (= conn_state 1, matching gen4m) */
    gDev->PromoteOn      = KwRegReadDword (L"SwTx0Promote", 1) & 1u;
    gDev->Tx0AutoRate    = KwRegReadDword (L"SwTx0AutoRate", 1) & 1u;
    gDev->TxdFix         = KwRegReadDword (L"SwTx0TxdFix", 1) & 1u;    /* v0.2.22: CONNAC3 DW6 MSDU_count + DW0 EtherTypeOffset */
    {
        ULONG Ac = KwRegReadDword (L"SwTx0Ac", 1);                    /* v0.2.27: fresh switch (kills stale SwTx0Q=3 trap): 1=AC_BE Q1, 0=AC_BK Q0, 2=ALTX0 */
        if (Ac > 2u) {
            Ac = 1u;
        }
        gDev->Tx0Ac      = Ac;
        gDev->Tx0Q       = (Ac == 0u) ? 3u : ((Ac == 2u) ? 2u : 4u);
    }
    gDev->Tx0TxsEvery    = KwRegReadDword (L"SwTx0TxsEvery", 0);       /* v0.2.25: default 0 (use SwTx0TxsMs time probe; 1=all, >1=1-in-N) */
    gDev->Tx0DemoteOn    = KwRegReadDword (L"SwTx0Demote", 0) & 1u;    /* v0.2.23: 0 = never demote proven TX0 to TX15 MCU */
    gDev->Tx0Direct      = KwRegReadDword (L"SwTx0Direct", 1) & 1u;    /* v0.2.24: direct TX0 fast-path from Kw6653DataTx */
    gDev->FastPoll       = KwRegReadDword (L"SwFastPoll", 1) & 1u;     /* v0.2.24: adaptive yield during active traffic */
    gDev->HtEnable       = KwRegReadDword (L"SwHt", 2);                /* v0.2.24: 0 legacy, 1 HT (11n), 2 HT+VHT (11ac) */
    gDev->MaxBw          = KwRegReadDword (L"SwMaxBw", 2);             /* v0.2.24: 0 20M, 1 40M, 2 80M */
    gDev->MaxNss         = KwRegReadDword (L"SwMaxNss", 2);            /* v0.2.24: 1 = 1x1, 2 = 2x2 MIMO */
    gDev->BaOffload      = KwRegReadDword (L"SwBaOffload", 3) & 3u;    /* v0.2.24: bit 0 TX AMPDU 64, bit 1 RX AMPDU */
    gDev->Tx0TxsMs       = KwRegReadDword (L"SwTx0TxsMs", 1000);       /* v0.2.25: 1 TXS probe / 1000 ms on proven TX0 (0 = none) */
    gDev->RxReorderOn    = KwRegReadDword (L"SwRxReorder", 1) & 1u;    /* v0.2.25: host RX BA reordering */
    gDev->RxBaToMs       = KwRegReadDword (L"SwRxBaToMs", 40);         /* v0.2.25: RX BA head-miss timeout ms */
    gDev->PreBss5g       = KwRegReadDword (L"Sw5gPreBss", 2);          /* v0.2.27: 2=before Grant (default), 1=after Grant, 0=off */
    gDev->MbmcMode       = KwRegReadDword (L"SwMbmc", 1);              /* v0.2.35: 1=DBDC on at start (vendor), 2=before 1st 5 GHz connect, 0=off */
    if (gDev->MbmcMode > 2u) {
        gDev->MbmcMode = 1u;
    }
    gDev->Tx0Retry       = KwRegReadDword (L"SwTx0Retry", 30);         /* v0.2.26: gen4m TX0 txCntLimit=30 & remTxTime=0 (0 = legacy 7/8) */
    gDev->EdcaOn         = KwRegReadDword (L"SwEdca", 1) & 1u;         /* v0.2.26: send UNI CID 0x04 EDCA_SET for WMM */
    gDev->EdcaSt         = 0xFFFFu;
    gDev->RxBaWin        = KwRegReadDword (L"SwRxBaWin", 64);          /* v0.2.26: RX BA window 64 (16..64; 32 = v0.2.25 rollback) */
    gDev->BandPref       = KwRegReadDword (L"SwBandPref", 0);          /* v0.2.26: 0 normal, 1 prefer5g (+25 dB), 2 only5g */
    gDev->Tx8023On       = KwRegReadDword (L"SwTx8023", 1) & 1u;       /* v0.2.27: safe auto-probe & promote native 802.3 HW MAT */
    gDev->MibDiagOn      = KwRegReadDword (L"SwMibDiag", 1) & 1u;      /* v0.2.27: query HW TX A-MPDU MIB (UNI CID 0x22) */
    gDev->MibSt          = 0xFFFFu;
    gDev->FastTail       = KwRegReadDword (L"SwFastTail", 4);          /* v0.2.33: DL-burst-only tail yields (default 4, max 64; zero upload spin) */
    gDev->RxBaAmsduOn    = KwRegReadDword (L"SwRxBaAmsdu", 1) & 1u;    /* v0.2.28: A-MSDU PF=3/2/1 RX BA + Non-QoS/Frag bypass */
    gDev->TxBatchOn      = KwRegReadDword (L"SwTxBatch", 1) & 1u;      /* v0.2.28: batched TX0 + single doorbell + DIDX cache */
    gDev->RxBatchOn      = KwRegReadDword (L"SwRxBatch", 1) & 1u;      /* v0.2.28/30: batched RX4 CIDX doorbell (threshold SwRxBatchThr) */
    gDev->RxBatchThr     = KwRegReadDword (L"SwRxBatchThr", 4);        /* v0.2.32: RX4 CIDX flush threshold (default 4 -> >=44/48 free slots) */
    gDev->TxWakeOn       = KwRegReadDword (L"SwTxWake", 1) & 1u;       /* v0.2.28/29: event-driven KwRun wakeup (RX re-arm / gDq only) */
    gDev->PollUs         = KwRegReadDword (L"SwPollUs", 500);          /* v0.2.30: active sleep timeout us (default 500, range 250..1000) */
    gDev->AmpduSpace     = KwRegReadDword (L"SwAmpduSpace", 3) & 7u;   /* v0.2.28: HT Cap min MPDU spacing (3 = 1 us gen4m; 6 = 8 us) */
    gDev->RtsPolicy      = KwRegReadDword (L"SwRtsPolicy", 0) & 3u;    /* v0.2.31: rollback default to 0 (v0.2.28 55 Mb/s; 3 forced 100% RTS / 46.6% RTS fail) */
    gDev->TxAmsduOn      = KwRegReadDword (L"SwTxAmsdu", 0) & 1u;      /* v0.2.31: rollback default to 0 (v0.2.28 baseline; 1 = opt-in HW TX A-MSDU) */
    gDev->PwrDiagOn      = KwRegReadDword (L"SwPwrDiag", 0) & 1u;      /* v0.2.31: default 0 (live TXS already reports exact dBm; CID 0x2B Tag 7 returned 0xBB) */
    gDev->PubDeferOn     = KwRegReadDword (L"SwPubDefer", 1) & 1u;     /* v0.2.31: defer KwPublish/KwQueryMib during active traffic + single-handle reg batch */
    gDev->WorkerPrio     = KwRegReadDword (L"SwWorkerPrio", 12);       /* v0.2.34: dynamic 12 (> fg browser 10, < realtime 16); 0 = OS default 8 */
    gDev->PmCamOn        = KwRegReadDword (L"SwPmCam", 1);             /* v0.2.34: 1 = UNI CID 0x02 Tag 0x15 CAM; 2 = +Tag 0x1B PM_DISABLE; 0 = off */
    gDev->PmCamSt        = 0xFFFFu;
    gDev->TxWakeThr      = KwRegReadDword (L"SwTxWakeThr", 16);        /* v0.2.34: wake KwRun when Tx0InFlight >= 16 (range 4..128; 0 = Tx0N/2 = 64) */
    gDev->PwrSt          = 0xFFFFu;
    gDev->Tx0Stage       = (gDev->Tx0AutoRate != 0) ? 1u : 2u;
    if (gDev->ProbeOn > 2u) {
        gDev->ProbeOn = 2u;
    }
    if ((gDev->WorkerPrio != 0) && (gDev->WorkerPrio < 8u)) {
        gDev->WorkerPrio = 8u;
    }
    if (gDev->WorkerPrio > 15u) {
        gDev->WorkerPrio = 15u;                   /* v0.2.33/34: strictly dynamic band (< LOW_REALTIME_PRIORITY 16) */
    }
    if (gDev->PmCamOn > 2u) {
        gDev->PmCamOn = 2u;
    }
    if ((gDev->TxWakeThr != 0) && (gDev->TxWakeThr < 4u)) {
        gDev->TxWakeThr = 4u;
    }
    if (gDev->TxWakeThr > 128u) {
        gDev->TxWakeThr = 128u;
    }
    if (gDev->RxBatchThr < 1u) {
        gDev->RxBatchThr = 1u;
    }
    if (gDev->RxBatchThr > 16u) {
        gDev->RxBatchThr = 16u;
    }
    if (gDev->PollUs < 250u) {
        gDev->PollUs = 250u;
    }
    if (gDev->PollUs > 1000u) {
        gDev->PollUs = 1000u;
    }
    if (gDev->PreBss5g > 2u) {
        gDev->PreBss5g = 2u;
    }
    if (gDev->FastTail > 64u) {
        gDev->FastTail = 64u;
    }
    if (gDev->Tx0Retry > 30u) {
        gDev->Tx0Retry = 30u;
    }
    if (gDev->RxBaWin < 16u) {
        gDev->RxBaWin = 16u;
    }
    if (gDev->RxBaWin > KW_RXBA_WIN_MAX) {
        gDev->RxBaWin = KW_RXBA_WIN_MAX;
    }
    if (gDev->BandPref > 2u) {
        gDev->BandPref = 2u;
    }
    if (gDev->Tx0TxsMs > 60000u) {
        gDev->Tx0TxsMs = 60000u;
    }
    if (gDev->RxBaToMs < 5u) {
        gDev->RxBaToMs = 5u;
    }
    if (gDev->RxBaToMs > 500u) {
        gDev->RxBaToMs = 500u;
    }
    if (gDev->HtEnable > 2u) {
        gDev->HtEnable = 2u;
    }
    if (gDev->MaxBw > 2u) {
        gDev->MaxBw = 2u;
    }
    if ((gDev->MaxNss == 0) || (gDev->MaxNss > 2u)) {
        gDev->MaxNss = 2u;
    }
    if (gDev->Tx0TxsEvery > 256u) {
        gDev->Tx0TxsEvery = 256u;
    }
    if (gDev->ConnStateMode > 2u) {
        gDev->ConnStateMode = 2u;
    }
    if (gDev->BcnFilterMs > 60000u) {
        gDev->BcnFilterMs = 60000u;
    }
    if ((gDev->McuInflightMax == 0) || (gDev->McuInflightMax > 8u)) {
        gDev->McuInflightMax = 1;
    }
    if (gDev->DataTxMode > 3u) {
        gDev->DataTxMode = 3u;
    }
    KwRegCopySz (L"PrevSess1", L"PrevSess2");     /* keep the last two sessions' summaries across a driver restart */
    if (KwRegReadDword (L"KlogKeys", 0) != 0) {   /* v0.2.17: the last session that installed keys keeps its timeline as PKlogNN */
        ULONG j;
        WCHAR A[12], B[12];
        static const WCHAR *KeepSrc[22] = {
            L"ProbeNullAltx", L"ProbeNullAc", L"ProbeProtAltx", L"ProbeProtAc",
            L"ProbeMgmtAltx", L"ProbeNullBypass", L"Probe8023", L"MibDiag",
            L"MibRxDiag", L"Tx0Data", L"DataPaths", L"ConnState", L"TxFreeStat",
            L"EapolPaths", L"Rx7Diag", L"SpeedDiag", L"RxBaDiag", L"Conn5gDiag",
            L"BatchDiag", L"DupDiag", L"PwrDiag", L"ThermalDiag"
        };
        static const WCHAR *KeepDst[22] = {
            L"PProbeNullAltx", L"PProbeNullAc", L"PProbeProtAltx", L"PProbeProtAc",
            L"PProbeMgmtAltx", L"PProbeNullBypass", L"PProbe8023", L"PMibDiag",
            L"PMibRxDiag", L"PTx0Data", L"PDataPaths", L"PConnState", L"PTxFreeStat",
            L"PEapolPaths", L"PRx7Diag", L"PSpeedDiag", L"PRxBaDiag", L"PConn5gDiag",
            L"PBatchDiag", L"PDupDiag", L"PPwrDiag", L"PThermalDiag"
        };

        for (j = 0; j < KW_KLOG_N; j++) {
            KwPrintW (A, 12, L"Klog%02u", j);
            KwPrintW (B, 12, L"PKlog%02u", j);
            KwRegCopySz (A, B);
        }

        if (KwRegReadDword (L"SKlogN", 0) != 0) { /* v0.2.19: and its snapshot at the first stall */
            for (j = 0; j < KW_KLOG_N; j++) {
                KwPrintW (A, 12, L"SKlog%02u", j);
                KwPrintW (B, 12, L"PSKlog%02u", j);
                KwRegCopySz (A, B);
            }
        }

        if (KwRegReadDword (L"TlogN", 0) != 0) {  /* v0.2.32: preserve active-traffic speedtest timeline */
            for (j = 0; j < KW_TLOG_N; j++) {
                KwPrintW (A, 12, L"Tlog%02u", j);
                KwPrintW (B, 12, L"PTlog%02u", j);
                KwRegCopySz (A, B);
            }
        }

        for (j = 0; j < 22u; j++) {               /* v0.2.22..32: keep probes + 802.3 + MIB/MibRx + TX0 / path / RX7 / SpeedDiag / RxBaDiag / Conn5gDiag / BatchDiag / DupDiag / PwrDiag / ThermalDiag */
            KwRegCopySz (KeepSrc[j], KeepDst[j]);
        }

        KwRegCopySz (L"Conn5gDiag2", L"PConn5gDiag2");   /* v0.2.35: 5 GHz MBMC / beacon / FW log diagnostics */
        for (j = 0; j < KW_FW5G_N; j++) {
            KwPrintW (A, 12, L"Fw5g%02u", j);
            KwPrintW (B, 12, L"PFw5g%02u", j);
            KwRegCopySz (A, B);
        }

        KwRegCopySz (L"Sess", L"PKlogSess");
        KwRegDword (L"KlogKeys", 0);
    }
    KwRegCopySz (L"Sess", L"PrevSess1");
    gDev->MgmtTxMode  = KwRegReadDword (L"MgmtTxMode", 0) % 3u;
    gDev->MgmtModeCur = gDev->MgmtTxMode;
    if (gDev->Mode > 2) {
        gDev->Mode = 2;
    }

    if ((gDev->RescanSec != 0) && (gDev->RescanSec < 10)) {
        gDev->RescanSec = 10;
    }

    Status = PsCreateSystemThread (&gThreadHandle, THREAD_ALL_ACCESS, NULL, NULL, NULL, KwThread, gDev);
    if (!NT_SUCCESS (Status)) {
        if (gRxq != NULL) {
            ExFreePoolWithTag (gRxq, KW_TAG);
            gRxq = NULL;
        }
        if (gRxBa != NULL) {
            ExFreePoolWithTag (gRxBa, KW_TAG);
            gRxBa = NULL;
        }
        ExFreePoolWithTag (gDev, KW_TAG);
        gDev = NULL;
        InterlockedExchange (&gStarted, 0);
        return Status;
    }

    ObReferenceObjectByHandle (gThreadHandle, THREAD_ALL_ACCESS, *PsThreadType, KernelMode, (PVOID *)&gThread, NULL);
    ZwClose (gThreadHandle);
    {
        LARGE_INTEGER T;                          /* v0.2: wait (max 5 s) for gate + attach so the NVRAM MAC is known */
        T.QuadPart = -50000000LL;
        KeWaitForSingleObject (&gAttached, Executive, KernelMode, FALSE, &T);
    }

    return STATUS_SUCCESS;
}

VOID Kw6653Stop (VOID)
{
    if (InterlockedCompareExchange (&gStarted, 0, 1) != 1) {
        return;
    }

    KeSetEvent (&gStop, IO_NO_INCREMENT, FALSE);
    if (gThread != NULL) {
        KeWaitForSingleObject (gThread, Executive, KernelMode, FALSE, NULL);
        ObDereferenceObject (gThread);
        gThread = NULL;
    }

    if (gDev != NULL) {
        KwUnmap (gDev->Dma, gDev->DmaSize);
        KwUnmap (gDev->Bar, KW_BAR0_SIZE);
        ExFreePoolWithTag (gDev, KW_TAG);
        gDev = NULL;
    }

    if (gRxq != NULL) {
        KW_RXQ *Q = gRxq;
        gRxq = NULL;
        ExFreePoolWithTag (Q, KW_TAG);
    }

    if (gRxBa != NULL) {
        KW_RXBA *B = gRxBa;
        gRxBa = NULL;
        ExFreePoolWithTag (B, KW_TAG);
    }
}

#endif /* !KW_HOST_SIM */

VOID Kw6653RequestScan (VOID)
{
    InterlockedExchange (&gScanRequest, 1);
    if (gDev != NULL) {
        gDev->ScanRequests++;
    }
}

BOOLEAN Kw6653IsRunning (VOID)
{
    return (BOOLEAN)((gDev != NULL) && (gDev->State == ST_RUNNING));
}

BOOLEAN Kw6653GetOwnMac (UCHAR Mac[6])
{
    if ((gDev == NULL) || (gDev->State != ST_RUNNING)) {
        return FALSE;
    }

    RtlCopyMemory (Mac, gDev->OwnMac, 6);         /* KWH1 [31..32] = NVRAM MAC (UEFI WF12) */
    return (BOOLEAN)((Mac[0] & 1u) == 0) && ((Mac[0] | Mac[1] | Mac[2] | Mac[3] | Mac[4] | Mac[5]) != 0);
}

ULONG Kw6653SnapshotAps (KW6653_AP *Out, ULONG Max, ULONG MaxAgeMs)
{
    ULONG     k;
    ULONG     n;
    ULONG     Now;
    KW_DEV   *d = gDev;

    if ((d == NULL) || (Out == NULL)) {
        return 0;
    }

    n   = 0;
    Now = (ULONG)KwNowMs ();
    KwLockAps ();
    for (k = 0; (k < d->ApCount) && (n < Max); k++) {
        if ((d->Ap[k].Band == 2) && (d->Allow5G == 0)) {   /* v0.2.13: 5 GHz auth does not work yet - keep Windows off it */
            d->Hidden5G++;
            continue;
        }

        if ((d->Ap[k].BodyLen >= 12) && ((ULONG)(Now - d->Ap[k].LastSeenMs) <= MaxAgeMs)) {
            RtlCopyMemory (&Out[n], &d->Ap[k], sizeof (KW6653_AP));
            n++;
        }
    }

    d->Snapshots++;
    KwUnlockAps ();
    return n;
}

static VOID KwTlvHdr (UCHAR *P, USHORT Type, USHORT Len)
{
    P[0] = (UCHAR)Type;
    P[1] = (UCHAR)(Type >> 8);
    P[2] = (UCHAR)Len;
    P[3] = (UCHAR)(Len >> 8);
}

/*
 * WDI_TLV_BSS_ENTRY (0x08) {
 *   WDI_TLV_BSSID (0x02, 6)
 *   WDI_TLV_BEACON_FRAME (0x0a) or WDI_TLV_PROBE_RESPONSE_FRAME (0x09): frame body (timestamp, interval, capability, IEs)
 *   WDI_TLV_BSS_ENTRY_DEVICE_CONTEXT (0x0d, 8): opaque to the OS ("KW" + channel + band + ring + 3 pad)
 *   WDI_TLV_BSS_ENTRY_SIGNAL_INFO (0x0b, 8): INT32 RSSI dBm, UINT32 link quality 0..100
 *   WDI_TLV_BSS_ENTRY_CHANNEL_INFO (0x3a, 8): UINT32 channel, UINT32 band id }
 * Returns the number of bytes written (0 if it does not fit or the entry is unusable).
 */
ULONG Kw6653BuildBssTlv (const KW6653_AP *A, UCHAR *Buf, ULONG Size)
{
    ULONG Need;
    ULONG o;
    LONG  Rssi;
    LONG  Lq;

    if ((A == NULL) || (Buf == NULL) || (A->BodyLen < 12) || (A->BodyLen > KW6653_BODY_MAX) || (A->Ch == 0)) {
        return 0;
    }

    if ((gDev != NULL) && (gDev->BandPref == 2u) && (A->Band != 2u)) {
        return 0;                                 /* v0.2.26: SwBandPref=2 (only5g) hides 2.4 GHz APs */
    }

    Need = 4 + (4 + 6) + (4 + A->BodyLen) + (4 + 8) + (4 + 8) + (4 + 8);
    if ((Need > Size) || (Need - 4 > 0xFFFFu)) {
        return 0;
    }

    KwTlvHdr (Buf, 0x08, (USHORT)(Need - 4));
    o = 4;
    KwTlvHdr (Buf + o, 0x02, 6);
    RtlCopyMemory (Buf + o + 4, A->Bssid, 6);
    o += 10;
    KwTlvHdr (Buf + o, (USHORT)((A->Frame == 0x50) ? 0x09 : 0x0a), A->BodyLen);
    RtlCopyMemory (Buf + o + 4, A->Body, A->BodyLen);
    o += 4u + A->BodyLen;
    KwTlvHdr (Buf + o, 0x0d, 8);
    Buf[o + 4]  = 'K';
    Buf[o + 5]  = 'W';
    Buf[o + 6]  = A->Ch;
    Buf[o + 7]  = A->Band;
    Buf[o + 8]  = A->Ring;
    Buf[o + 9]  = 0;
    Buf[o + 10] = 0;
    Buf[o + 11] = 0;
    o += 12;
    Rssi = A->Rssi;
    if ((gDev != NULL) && (gDev->BandPref == 1u) && (A->Band == 2u)) {
        Rssi += 25;                               /* v0.2.26: SwBandPref=1 (prefer5g) boosts 5 GHz so Windows picks it first */
        if (Rssi > -35) {
            Rssi = -35;
        }
    }

    Lq = (Rssi + 100) * 2;
    if (Lq < 0) {
        Lq = 0;
    }

    if (Lq > 100) {
        Lq = 100;
    }

    KwTlvHdr (Buf + o, 0x0b, 8);
    Put32 (Buf + o + 4, (ULONG)Rssi);
    Put32 (Buf + o + 8, (ULONG)Lq);
    o += 12;
    KwTlvHdr (Buf + o, 0x3a, 8);
    Put32 (Buf + o + 4, A->Ch);
    Put32 (Buf + o + 8, A->Band);
    o += 12;
    return o;
}
