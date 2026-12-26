/* SPDX-License-Identifier: MS-PL
 * Copyright (c) 2026 Ko_KO_CHICKEN */
/* kw6653.h - MT6653 core API for KlimtWifiCx v0.2 (C; usable from the C++ WiFiCx HAL). Pure ASCII. */
#pragma once

#ifdef __cplusplus
extern "C" {
#endif

#define KW6653_MAX_AP      64u
#define KW6653_BODY_MAX    1024u

typedef struct _KW6653_AP {
    UCHAR  Bssid[6];
    UCHAR  Ch;
    UCHAR  Band;                                  /* 1 = 2.4 GHz, 2 = 5 GHz (WDI_BAND_ID_*) */
    UCHAR  SsidLen;
    CHAR   Ssid[33];
    UCHAR  Frame;                                 /* 0x80 beacon, 0x50 probe response */
    UCHAR  Ring;
    LONG   Rssi;                                  /* dBm (guess from RCPI) */
    ULONG  LastSeenMs;
    ULONG  Seen;
    USHORT BodyLen;                               /* 802.11 frame body: timestamp, interval, capability, IEs */
    USHORT Pad;
    UCHAR  Body[KW6653_BODY_MAX];
} KW6653_AP;

NTSTATUS Kw6653Start (VOID);
VOID     Kw6653Stop (VOID);
VOID     Kw6653RequestScan (VOID);
BOOLEAN  Kw6653IsRunning (VOID);
BOOLEAN  Kw6653GetOwnMac (UCHAR Mac[6]);
ULONG    Kw6653SnapshotAps (KW6653_AP *Out, ULONG Max, ULONG MaxAgeMs);
ULONG    Kw6653BuildBssTlv (const KW6653_AP *A, UCHAR *Buf, ULONG Size);

/* ---- v0.2: connection, keys, data path ---- */
#define KW6653_IE_MAX           512u

#define KW6653_E_NOTFOUND       1u                /* BSSID not in the scan table */
#define KW6653_E_HIDDEN         2u                /* hidden SSID (not supported in v0.2) */
#define KW6653_E_SECURITY       3u                /* needs RSN CCMP + PSK (or an open network) */
#define KW6653_E_CIPHER         4u                /* group cipher is not CCMP */
#define KW6653_E_PMF            5u                /* AP requires management frame protection */
#define KW6653_E_AUTH_TIMEOUT   6u
#define KW6653_E_AUTH           7u                /* AP rejected authentication (StatusCode) */
#define KW6653_E_ASSOC_TIMEOUT  8u
#define KW6653_E_ASSOC          9u                /* AP rejected association (StatusCode) */
#define KW6653_E_NODATA         10u               /* UEFI handoff is KWH1 v1 (no data rings): update the UEFI to v0.21 */
#define KW6653_E_NOTREADY       11u
#define KW6653_E_TIMEOUT        12u
#define KW6653_E_PARAM          13u

typedef struct _KW6653_CONNECT {
    UCHAR  Bssid[6];
    UCHAR  Psk;                                   /* 0 = open network, 1 = RSNA-PSK with CCMP */
    UCHAR  Pad;
} KW6653_CONNECT;

typedef struct _KW6653_ASSOC {
    ULONG  Result;                                /* 0 = associated, else KW6653_E_* */
    USHORT StatusCode;                            /* 802.11 status code from the AP */
    USHORT Aid;
    UCHAR  Ch;
    UCHAR  Band;                                  /* 1 = 2.4 GHz, 2 = 5 GHz */
    UCHAR  GroupCipher;                           /* RSN suite type (4 = CCMP) */
    UCHAR  PhyMode;                               /* v0.2.24: 0 legacy a/g, 1 HT (11n), 2 VHT (11ac) */
    LONG   Rssi;
    USHORT ReqLen;
    USHORT RespLen;
    USHORT BcnLen;
    UCHAR  BwMhz;                                 /* v0.2.24: negotiated channel width 20 / 40 / 80 */
    UCHAR  Nss;                                   /* v0.2.24: negotiated spatial streams 1 / 2 */
    UCHAR  Req[KW6653_IE_MAX];                    /* association request body: capability, listen interval, IEs */
    UCHAR  Resp[KW6653_IE_MAX];                   /* association response body: capability, status, AID, IEs */
    UCHAR  Bcn[KW6653_BODY_MAX];                  /* beacon / probe response body */
} KW6653_ASSOC;

typedef VOID KW6653_NOTIFY (PVOID Ctx);

ULONG    Kw6653Connect (const KW6653_CONNECT *C, KW6653_ASSOC *A);     /* PASSIVE_LEVEL, blocks up to ~20 s */
VOID     Kw6653Disconnect (VOID);                                    /* PASSIVE_LEVEL */
ULONG    Kw6653SetKey (BOOLEAN Pairwise, ULONG KeyId, ULONG Cipher, const UCHAR *Key, ULONG KeyLen,
                       const UCHAR *Rsc, ULONG RscLen);              /* PASSIVE_LEVEL; Cipher 4 = CCMP */
VOID     Kw6653DeleteKeys (VOID);
VOID     Kw6653NoteDeleteKeys (const UCHAR *Tlv, ULONG TlvLen);   /* v0.2.16: log what Windows deletes */
BOOLEAN  Kw6653DataPathReady (VOID);              /* TRUE = KWH1 v2: use Kw6653DataTx / Kw6653DataRxPop instead of ENL */
BOOLEAN  Kw6653IsConnected (VOID);
#define KW6653_TX_FRAG_MAX  4u
#define KW6653_TX_BATCH_MAX 32u

typedef struct _KW6653_TX_PKT {
    const UCHAR *Frag[KW6653_TX_FRAG_MAX];
    ULONG        FragLen[KW6653_TX_FRAG_MAX];
    ULONG        FragCnt;
    ULONG        TotalLen;
} KW6653_TX_PKT;

BOOLEAN  Kw6653DataTx (const UCHAR *Frame, ULONG Len);               /* 802.3/802.11 frame, <= DISPATCH_LEVEL */
ULONG    Kw6653DataTxBatch (const KW6653_TX_PKT *Pkts, ULONG Count); /* v0.2.28: batched TX0 with single doorbell, <= DISPATCH_LEVEL */
ULONG    Kw6653DataRxPop (UCHAR *Buf, ULONG Max);                    /* 802.3 frame, 0 = none, <= DISPATCH_LEVEL */
VOID     Kw6653SetRxNotify (KW6653_NOTIFY *Fn, PVOID Ctx);
VOID     Kw6653ArmRxNotify (BOOLEAN Arm);
VOID     Kw6653SetLinkCallback (KW6653_NOTIFY *Fn, PVOID Ctx);       /* called on the worker thread when the AP drops us */
ULONG    Kw6653LinkLossReason (VOID);                                /* 0x10C deauth, 0x10A disassoc, 0x200 beacon lost */
VOID     Kw6653Trace (ULONG Msg, ULONG Status);                     /* v0.2.1: WDI command (Msg) / indication (Msg|0x80000000) trace */
VOID     Kw6653QStat (ULONG Id, LONG Delta);                        /* v0.2.4: NetAdapter queue counters (0..4 TX, 8..12 RX) */

#ifdef __cplusplus
}
#endif
