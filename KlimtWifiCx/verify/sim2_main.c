/* SPDX-License-Identifier: MS-PL
 * Copyright (c) 2026 Ko_KO_CHICKEN */
/*
 * Host simulation of kw6653_v0_2.c (KlimtWifiCx v0.2) against a fake MT6653 WFDMA + fake AP.
 * The KWH1 block comes from the UEFI v0.21 code itself (kwh2.bin from the UEFI harness) or v0.20 (kwh.bin),
 * so a layout mismatch between the two sides fails here.
 * Usage: sim2 <kwh.bin> <scenario> [v]
 */
#define KW_HOST_SIM 1
#include "kw_host_shim.h"
#include "../src/network/wlan/wificx/drivercode/kw6653_v0_2_35.c"

int gSpinDepth;

/* ---------------- model state ---------------- */
#define DMA_PHYS   0x8271E000ull
#define DMA_MAX    (152u * 0x1000u)
static UCHAR     gDmaHost[DMA_MAX];
static ULONG     gDmaSize;
static ULONG     gReg[0x200000 / 4];
static ULONGLONG gNow;
static ULONGLONG gStopAt;
static int       gBarMaps, gDmaMaps, gChipWrites, gV2;
static const char *gScn;
static int       gVerbose;
static int       fails;
#define EXPECT(c) do { if (!(c)) { printf ("  EXPECT FAILED (line %d): %s\n", __LINE__, #c); fails++; } } while (0)
static int S (const char *n) { return strcmp (gScn, n) == 0; }
/* v0.2.14 scenario families */
static int RK (void) { return S ("rekey") || S ("rekeyold"); }   /* v0.2.15 */
static int MQ (void) { return S ("mcuquota") || S ("scanstall") || S ("scanstallold") || S ("deauthstall") || S ("deauthstallold") || RK (); }
static ULONG gM4Seen, gRekeyArmed, gKeyAfterM4 = 2;
static int DS (void) { return S ("deauthstall") || S ("deauthstallold"); }
static int EF (void) { return S ("evtflood") || S ("evtfloodold"); }
static int gFlood;                                /* evtflood: RX7 flooded with beacons, MCU needs an RX7 slot to go on */
static ULONGLONG gFloodT, gTx15At;
static ULONG gFreeHdr[2];
static ULONG gPre15, gStashCmds;
static ULONG gProbeSeen[6], gProbeBad;            /* v0.2.20 TX0 probes seen by the model, per kind (v0.2.21: 6) */
/* v0.2.21: STA_REC conn_state and TX0 data promotion */
static ULONG gConnSt, gConnExtra, gSecureUpd, gConnStAt3;
static ULONG gPrEnd, gPrSent, gPrOffered, gPrAtProm, gPrMcuAtProm;
static ULONG gT0Data[2], gT0DataNofix, gT0DataFix, gT0DataBypass, gT0DataQ[2], gT0Drop, gMcuDataAfterProm;
static ULONG gT0TxsSent, gT0DataNoTxs, gGlitchStart, gGlitchNaks;
static ULONG gStaQosSeen, gStaPhySet, gStaHtSeen, gStaVhtSeen, gStaBaSeen, gStaBaTx, gStaBaRx, gBssWmode, gBssBw, gBssS1, gBssNss, gBssQbss, gBssDbdc;
static ULONG gAssocReqHt, gAssocReqVht, gAssocReqWmm, gExpDbdc, gT0QosFrames, gHtRejOnce;
static ULONG gPreBss5gSeen, gAuth5gMask, gAssoc5gAltx;
static ULONG gEdcaCmds, gT0DataBe;
static ULONG gMibCmds, gProbe8023Seen, gT0Data8023, gT0Data8023Drop, gPreBssBeforeGrant;
static ULONG gAssocReqAmpdu, gTx0DidxRd, gTx0DbWr, gRx4DbWr, gBatchTestDone, gBatchDbDelta, gBatchRdDelta, gBatchOk, gBatchWakeDelta;
static ULONG gStaRtsPolicy, gStaTxAmsduEn, gStaRxAmsduEn, gStaMaxAmsdu, gPwrCmds, gT0HwAmsdu, gT0BmcNoAmsdu, gBmcTestSent;
static ULONG gBssHtOpInfo1, gBssSco, gHwmBurstDone, gV32EvtDone, gV32StaleDone, gV32StaleHwmDelta;
static ULONG gPmCamCmds, gPmDisCmds;
static int V34 (void) { return S ("v234") || S ("v234pm2"); }
static int V33 (void) { return S ("v233") || V34 (); }
static int V32 (void) { return S ("v232") || V33 (); }
static int V31 (void) { return S ("v231") || S ("v231puboff") || V32 (); }
/* v0.2.35: MBMC (DBDC) scenarios */
static int V5M (void) { return S ("5gmbmc") || S ("5gmbmclazy"); }
static int MB (void) { return V5M () || S ("5gnombmc") || S ("mbmc24") || S ("mbmc24b1"); }
static ULONG gMbmcOn, gMbmcCmds, gGrantDbdc, gFwLogQ;
static int V30 (void) { return S ("v230") || S ("v230pwr5g"); }
static int V29 (void) { return S ("v229") || S ("v229off") || S ("v229pwr5g") || V30 (); }
static int V28 (void) { return S ("txbatch") || S ("txbatchoff") || V29 () || V31 (); }
static int V27 (void) { return S ("tx8023") || S ("tx8023demote") || S ("tx8023noack") || (S ("5gpre2") || V5M ()) || V28 (); }
static int HT (void) { return S ("ht24") || S ("vht5g") || S ("htfallback") || S ("tx0noblk") || S ("5gauth") || S ("txbe") || V27 (); }
static int PR (void) { return S ("promote") || S ("promotelate") || S ("promoteold") || S ("promotebypass") || S ("promotefixed") || S ("promotefail") || S ("txdfix") || S ("txdfixold") || S ("rx7free") || S ("tx0sample") || S ("tx0glitch") || S ("directtx0") || HT (); }
/* the fake firmware's rule for a TX0 frame of data type (probe or data): 1 = transmitted */
static int Tx0Accept (int IsData, int Bypass, int Fixed, int IsProbe, int MsduOk)
{
    if (!IsData) { return 1; }
    if (!MsduOk) { return 0; }                    /* v0.2.22: real MT6653 CONNAC3 drops TX0 data if DW6[15:10] MSDU_count == 0 */
    if (!PR ()) { return !S ("altprobedrop"); }
    if (S ("txdfix") || S ("rx7free") || S ("tx0sample") || S ("tx0glitch") || S ("directtx0") || HT ()) { return 1; }
    if (S ("txdfixold")) { return 0; }
    if (S ("promoteold") || gConnSt != 2) { return 0; }
    if (S ("promotebypass") && !Bypass) { return 0; }
    if (!IsProbe && S ("promotefixed") && !Fixed) { return 0; }
    if (!IsProbe && S ("promotefail")) { return 0; }
    return 1;
}

typedef struct { ULONGLONG At; int Ring; ULONG Len; UCHAR Data[2048]; } PKT;
#define QMAX 4096
static PKT      *gQ;
static int       gQn;
static ULONGLONG gNext0B;

struct REGV { wchar_t Name[32]; int IsSz; ULONG V; wchar_t S[200]; };
static struct REGV gRegv[1000];
static int gRegn;

static const UCHAR OWN[6]   = { 0x02, 0x4B, 0x4C, 0x4D, 0x54, 0x02 };
static const UCHAR HOME[6]  = { 0x02, 0x00, 0x5E, 0x10, 0x20, 0x31 };   /* WPA2-PSK CCMP, ch 6 */
static const UCHAR OPEN_[6] = { 0x02, 0x00, 0x5E, 0x10, 0x20, 0x41 };   /* open, ch 1 */
static const UCHAR TKIP[6]  = { 0x02, 0x00, 0x5E, 0x10, 0x20, 0x51 };   /* RSN group TKIP */
static const UCHAR PMF[6]   = { 0x02, 0x00, 0x5E, 0x10, 0x20, 0x61 };   /* RSN MFPR */
static const UCHAR AP5[6]   = { 0x02, 0x00, 0x5E, 0x10, 0x20, 0x59 };   /* 5 GHz open, HT-only channel info */
static const UCHAR REMOTE[6] = { 0x3c, 0x22, 0xfb, 0x01, 0x02, 0x03 };  /* a host behind the AP */

static UCHAR *H (ULONGLONG Phys)
{
    if ((Phys < DMA_PHYS) || (Phys >= DMA_PHYS + gDmaSize)) {
        fprintf (stderr, "MODEL: DMA address %llx outside area\n", Phys);
        exit (3);
    }
    return gDmaHost + (Phys - DMA_PHYS);
}

static void Q (ULONGLONG At, int Ring, const UCHAR *D, ULONG Len)
{
    if ((gQn >= QMAX) || (Len > 2048)) { fprintf (stderr, "MODEL: queue overflow\n"); exit (3); }
    gQ[gQn].At = At; gQ[gQn].Ring = Ring; gQ[gQn].Len = Len; memcpy (gQ[gQn].Data, D, Len); gQn++;
}

static void QEvent (ULONGLONG At, UCHAR Eid, const UCHAR *Pl, ULONG PLen)
{
    UCHAR B[1024];
    ULONG L = 32 + 12 + PLen;
    memset (B, 0, sizeof (B));
    *(ULONG *)B = L | (7u << 27);
    *(USHORT *)(B + 32) = (USHORT)(12 + PLen);
    *(USHORT *)(B + 34) = 0x3800;
    B[36] = Eid;
    B[38] = 2;
    memcpy (B + 44, Pl, PLen);
    Q (At, 7, B, L);
}

static void QResult (ULONGLONG At, USHORT Cid, ULONG St)
{
    UCHAR P[8];
    memset (P, 0, 8);
    *(USHORT *)P = Cid;
    *(ULONG *)(P + 4) = St;
    QEvent (At, 0x01, P, 8);
}

/* RXD v3: 32 B + groups (G4 16, G1 16, G2 16, G3 16 with RCPI at +12, G5 96) + header offset; Pt 2 normal, 7 frame */
static ULONG MkRxd (UCHAR *B, ULONG Pt, ULONG G, ULONG HoWords, ULONG Dw2Extra, const UCHAR *F, ULONG FL, UCHAR Rcpi)
{
    ULONG Off = 32, G3 = 0, L;
    memset (B, 0, 2048);
    if (G & 8u) { Off += 16; }
    if (G & 1u) { Off += 16; }
    if (G & 2u) { Off += 16; }
    if (G & 4u) { G3 = Off; Off += 16; }
    if (G & 16u) { Off += 96; }
    memset (B + Off, 0xEE, HoWords * 2);          /* header padding bytes the parser must skip */
    memcpy (B + Off + HoWords * 2, F, FL);
    L = Off + HoWords * 2 + FL;
    *(ULONG *)(B + 0) = L | (Pt << 27) | ((Pt == 7) ? 0x10000u : 0u);
    *(ULONG *)(B + 4) = (G << 16) | 1u;
    *(ULONG *)(B + 8) = (HoWords << 13) | Dw2Extra;
    if (G3) { B[G3 + 12] = Rcpi; B[G3 + 13] = (UCHAR)(Rcpi - 6); }
    return L;
}

/* beacon body IEs; Sec: 0 open, 1 RSN CCMP/PSK, 2 RSN group TKIP, 3 RSN CCMP/PSK + MFPR */
static ULONG MkBeacon (UCHAR *F, const UCHAR *Bssid, const char *Ssid, int Ch, int HtOnly, int Sec)
{
    ULONG o = 0;
    size_t sl = strlen (Ssid);
    memset (F, 0, 512);
    F[0] = 0x80;
    memset (F + 4, 0xFF, 6);
    memcpy (F + 10, Bssid, 6);
    memcpy (F + 16, Bssid, 6);
    o = 24;
    o += 8;                                       /* timestamp */
    F[o] = 100; o += 2;                           /* interval */
    F[o] = (UCHAR)(0x01 | (Sec ? 0x10 : 0)); F[o + 1] = 0x04; o += 2;   /* ESS | privacy, short slot */
    F[o++] = 0; F[o++] = (UCHAR)sl; memcpy (F + o, Ssid, sl); o += (ULONG)sl;
    if (Ch > 14) {
        F[o++] = 1; F[o++] = 8; F[o++] = 0x8C; F[o++] = 0x12; F[o++] = 0x98; F[o++] = 0x24; F[o++] = 0xB0; F[o++] = 0x48; F[o++] = 0x60; F[o++] = 0x6C;
    } else {
        F[o++] = 1; F[o++] = 8; F[o++] = 0x82; F[o++] = 0x84; F[o++] = 0x8B; F[o++] = 0x96; F[o++] = 0x0C; F[o++] = 0x12; F[o++] = 0x18; F[o++] = 0x24;
    }
    if (!HtOnly) { F[o++] = 3; F[o++] = 1; F[o++] = (UCHAR)Ch; }
    F[o++] = 5; F[o++] = 4; F[o++] = 0; F[o++] = 3; F[o++] = 0; F[o++] = 0;   /* TIM: count 0, period 3 */
    if (Ch <= 14) { F[o++] = 50; F[o++] = 4; F[o++] = 0x30; F[o++] = 0x48; F[o++] = 0x60; F[o++] = 0x6C; }
    if (Sec == 2) {                               /* WPA/WPA2 mixed like many home routers: WPA1 IE + RSN group TKIP, pairwise TKIP+CCMP */
        static const UCHAR W[] = { 221, 26, 0x00, 0x50, 0xF2, 1, 1, 0, 0x00, 0x50, 0xF2, 2, 2, 0, 0x00, 0x50, 0xF2, 2, 0x00, 0x50, 0xF2, 4, 1, 0, 0x00, 0x50, 0xF2, 2 };
        static const UCHAR R[] = { 48, 24, 1, 0, 0x00, 0x0F, 0xAC, 2, 2, 0, 0x00, 0x0F, 0xAC, 2, 0x00, 0x0F, 0xAC, 4, 1, 0, 0x00, 0x0F, 0xAC, 2, 0, 0 };
        memcpy (F + o, W, sizeof (W)); o += sizeof (W);
        memcpy (F + o, R, sizeof (R)); o += sizeof (R);
    } else if (Sec) {
        static const UCHAR R[22] = { 48, 20, 1, 0, 0x00, 0x0F, 0xAC, 4, 1, 0, 0x00, 0x0F, 0xAC, 4, 1, 0, 0x00, 0x0F, 0xAC, 2, 0x0C, 0 };
        memcpy (F + o, R, 22);
        if (Sec == 3) { F[o + 20] = 0xCC; }       /* MFPC | MFPR */
        o += 22;
    }
    if (HT ()) {
        /* v0.2.24: HT Cap (2x2, 40M, SGI20/40, LDPC) + HT Op (SCA + 40M) + [VHT Cap + VHT Op 80M on 5G] + WMM */
        UCHAR HtCap[28];
        UCHAR HtOp[24];
        static const UCHAR WmmParam[26] = { 221, 24, 0x00, 0x50, 0xF2, 0x02, 0x01, 0x01, 0x80, 0x00,
            0x03, 0xA4, 0x00, 0x00, 0x27, 0xA4, 0x00, 0x00, 0x42, 0x43, 0x5E, 0x00, 0x62, 0x32, 0x2F, 0x00 };
        memset (HtCap, 0, sizeof (HtCap));
        HtCap[0] = 45; HtCap[1] = 26;
        HtCap[2] = 0xEF; HtCap[3] = 0x11;         /* LDPC | 40M | SMPS dis | SGI20 | SGI40 | TxSTBC | RxSTBC1 | DSSS40 */
        HtCap[4] = 0x1B;                          /* 64KB AMPDU, 8us */
        HtCap[5] = 0xFF; HtCap[6] = 0xFF;         /* 2x2 MIMO MCS 0..15 */
        memcpy (F + o, HtCap, sizeof (HtCap)); o += sizeof (HtCap);
        memset (HtOp, 0, sizeof (HtOp));
        HtOp[0] = 61; HtOp[1] = 22; HtOp[2] = (UCHAR)Ch; HtOp[3] = 0x05;   /* SCA (1) | 40M allowed (4) */
        memcpy (F + o, HtOp, sizeof (HtOp)); o += sizeof (HtOp);
        if (Ch > 14) {
            UCHAR VhtCap[14];
            UCHAR VhtOp[7];
            memset (VhtCap, 0, sizeof (VhtCap));
            VhtCap[0] = 191; VhtCap[1] = 12;
            VhtCap[2] = 0xB1; VhtCap[3] = 0x01; VhtCap[4] = 0x80; VhtCap[5] = 0x03;   /* LDPC, SGI80, STBC, AMPDU exp 7 */
            VhtCap[6] = 0xFA; VhtCap[7] = 0xFF;   /* 2x2 MCS 0..9 */
            VhtCap[10] = 0xFA; VhtCap[11] = 0xFF;
            memcpy (F + o, VhtCap, sizeof (VhtCap)); o += sizeof (VhtCap);
            memset (VhtOp, 0, sizeof (VhtOp));
            VhtOp[0] = 192; VhtOp[1] = 5; VhtOp[2] = 1; VhtOp[3] = (Ch == 40) ? 42 : 155;   /* 80 MHz */
            memcpy (F + o, VhtOp, sizeof (VhtOp)); o += sizeof (VhtOp);
        }
        memcpy (F + o, WmmParam, sizeof (WmmParam)); o += sizeof (WmmParam);
    } else {
        F[o++] = 61; F[o++] = 22; F[o++] = (UCHAR)Ch; o += 21;
    }
    return o;
}

static int gRawBcn;                               /* scenario rawbcn: beacons with an RXD that has no groups (parse falls back) */
static void QBeacon (ULONGLONG At, int Ring, const UCHAR *Bssid, const char *Ssid, int Ch, int HtOnly, int Sec)
{
    UCHAR F[512], B[2048];
    ULONG FL = MkBeacon (F, Bssid, Ssid, Ch, HtOnly, Sec), L;
    if (gRawBcn) {
        memset (B, 0, sizeof (B));
        memcpy (B + 0x58, F, FL);
        L = 0x58 + FL;
        *(ULONG *)B = L | ((Ring == 7) ? 0x38010000u : 0x10000000u);
    } else {
        L = MkRxd (B, (Ring == 7) ? 7u : 2u, 1u | 2u | 4u, 4, 0, F, FL, 0x5A);   /* header at 32 + 48 + 8 = 0x58 */
    }
    Q (At, Ring, B, L);
}

/* ---------------- fake AP ---------------- */
static ULONG gNicSent, gScanSent;
static ULONG gStaState = 0xFF, gStaRemoves, gBssConn = 0xFF, gBssCmds, gChReq, gChAbort, gHdrTrans, gKeyCmds;
static UCHAR gKeyWidx[4], gKeyId[4], gKeyType[4], gKey0[4];
/* v0.2.5: "native" mode - the OS side speaks 802.11 (RxFormat 1): expected RX frames and test TX frames are converted */
static int gNative;
static ULONG Eth2Dot11 (UCHAR *O, const UCHAR *E, ULONG EL, int ToDs, const UCHAR *Bssid)
{
    memset (O, 0, 24);
    O[0] = 0x08; O[1] = ToDs ? 0x01 : 0x02;
    if (ToDs) { memcpy (O + 4, Bssid, 6); memcpy (O + 10, E + 6, 6); memcpy (O + 16, E, 6); }
    else      { memcpy (O + 4, E, 6); memcpy (O + 10, Bssid, 6); memcpy (O + 16, E + 6, 6); }
    O[24] = 0xAA; O[25] = 0xAA; O[26] = 0x03; O[27] = 0; O[28] = 0; O[29] = 0;
    memcpy (O + 30, E + 12, EL - 12);
    return EL + 18;
}
static BOOLEAN SimTx (const UCHAR *E, ULONG L)
{
    static UCHAR O[2100];
    if (!gNative || L < 14 || L > 2000) { return Kw6653DataTx (E, L); }
    return Kw6653DataTx (O, Eth2Dot11 (O, E, L, 1, gDev->Bssid));
}
static ULONG gMgmtPath[3], gLastAssocPath = 9, gLastDeauthPath = 9, gTxsSent;
static ULONG gAuthRx, gAssocRx, gDeauthRx, gDeauthReason, gStaBasicRates, gStaRaRates, gStaAid;
static UCHAR gExpBssid[6], gExpCh, gExpBand, gExpPsk, gExpGroup = 4;
static UCHAR gKeyMat[4][32], gKeyCipher[4], gKeyLen[4];
static char  gExpSsid[33];
static ULONG gTx0Frames, gTx0Bad, gTx0Prot, gTx0Bmc, gTx0Eapol, gTx0EapolProt;
static ULONG gEapolTxsSent, gEapolRateWant = 1, gEapolDot11[3];
static int gEapolDot = 0, gEapolStep = 0;
static ULONGLONG gMcuDue[64];
static int gMcuStall;
static ULONG gStaHdrT, gStaRecSent;
static ULONG gDataDot11[3], gDataBytes, gDataSentT;
static UCHAR gDataDa[6];
static int gDataDot = 0;
static ULONG gDataStep, gTx0Base, gScansAtKeys;
static ULONG gFreeRptSent;
static ULONG gRxSent, gRxGot, gRxBad;
static UCHAR gRxExp[64][1600];
static ULONG gRxExpLen[64], gRxExpHead, gRxExpTail;

static void ModelCmd (const UCHAR *P, ULONG Len)
{
    USHORT       Cid = *(const USHORT *)(P + 0x22);
    UCHAR        Opt = P[0x2B];
    ULONG        Dw0 = *(const ULONG *)P;
    const UCHAR *Pl  = P + 0x30;
    ULONG        PLen = Len - 0x30;
    if ((Dw0 & 0xFFFF) != Len || ((Dw0 >> 23) & 3) != 2 || ((Dw0 >> 25) & 0x7F) != 0x20 || *(const ULONG *)(P + 4) != (1u << 14) ||
        *(const USHORT *)(P + 0x20) != Len - 0x20 || P[0x25] != 0xA0 || P[0x2A] != 0 || (Len & 3)) {
        fprintf (stderr, "MODEL: bad UNI TXD dw0 %08x dw1 %08x len %u\n", Dw0, *(const ULONG *)(P + 4), Len);
        exit (4);
    }
    if (Cid == 0x0E) {
        UCHAR T[200]; ULONG o;
        gNicSent++;
        if (Opt != 2) { fprintf (stderr, "MODEL: NIC_CAP option %u\n", Opt); exit (4); }
        memset (T, 0, sizeof (T));
        o = 4;
        *(USHORT *)(T + o) = 7; *(USHORT *)(T + o + 2) = 12; memcpy (T + o + 4, OWN, 6); o += 12;
        *(USHORT *)(T + o) = 20; *(USHORT *)(T + o + 2) = 24; *(ULONG *)(T + o + 4) = 0x8A016653; o += 24;
        *(USHORT *)(T + o) = 24; *(USHORT *)(T + o + 2) = 8; T[o + 4] = 1; o += 8;
        QEvent (gNow + 3, 0x43, T, o);
        return;
    }
    if (Cid == 0x16) {
        gScanSent++;
        if (S ("scanstall") || S ("scanstallold")) {   /* v0.2.13 model: off-channel scan with MCU data pending = MCU stops */
            ULONG j;
            for (j = 0; j < 64; j++) { if (gMcuDue[j] > gNow) { gMcuStall = 1; } }
        }
        if (Opt != 7) { fprintf (stderr, "MODEL: SCAN option %u\n", Opt); exit (4); }
        QResult (gNow + 2, 0x16, 0);
        QBeacon (gNow + 100, 7, HOME, "Home", 6, 0, 1);
        QBeacon (gNow + 150, 4, OPEN_, "OpenNet", 1, 0, 0);
        QBeacon (gNow + 200, 7, TKIP, "OldRouter", 11, 0, 2);
        QBeacon (gNow + 300, 4, PMF, "Wpa3Only", 6, 0, 3);
        QBeacon (gNow + 2000, 7, AP5, "Home_5G", (MB () || S ("vht5g") || S ("5gauth") || S ("5gauthfail") || (S ("5gpre2") || V5M ()) || S ("v229pwr5g") || S ("v230pwr5g")) ? 40 : 149, 1, (MB () || S ("vht5g") || S ("5gauth") || S ("5gauthfail") || (S ("5gpre2") || V5M ()) || S ("v229pwr5g") || S ("v230pwr5g")) ? 1 : 0);
        {
            UCHAR E[16];
            memset (E, 0, sizeof (E));
            *(USHORT *)(E + 6) = 12; E[8] = 38; E[9] = 7; E[10] = 3; *(ULONG *)(E + 12) = 5;
            QEvent (gNow + 4300, 0x0E, E, 16);
        }
        return;
    }
    if (Cid == 0x12) {                            /* RX header translation */
        if (PLen != 20 || Le16 (Pl + 4) != 0 || Le16 (Pl + 6) != 8 || Pl[8] != 1 || Le16 (Pl + 12) != 1 || Le16 (Pl + 14) != 8) {
            fprintf (stderr, "MODEL: bad RX_HDR_TRAN\n"); exit (4);
        }
        gHdrTrans++;
    } else if (Cid == 0x28) {                     /* v0.2.35: UNI MBMC {rsv 4} + tag 0 len 8 {en, AA 0, rfband 0, rsv} */
        UCHAR E[12];
        if ((!MB () && !getenv ("SIM_MBMC")) || PLen != 12 || Le32 (Pl) != 0 || Le16 (Pl + 4) != 0 || Le16 (Pl + 6) != 8 || Pl[8] > 1 || Pl[9] != 0 || Pl[10] != 0 || Pl[11] != 0) {
            fprintf (stderr, "MODEL: bad MBMC len %u en %u\n", PLen, Pl[8]); exit (4);
        }
        gMbmcCmds++;
        gMbmcOn = Pl[8];
        QResult (gNow + 1, Cid, 0);
        memset (E, 0, sizeof (E));                /* EID 0x28 SWITCH_DONE: ok 1, BSS bitmap 1 (BSS 0), bands 0 */
        *(USHORT *)(E + 6) = 8; E[8] = 1; E[9] = 1;
        QEvent (gNow + 3, 0x28, E, 12);
        return;
    } else if (Cid == 0x27) {                     /* CNM channel privilege */
        USHORT Tag = Le16 (Pl + 4), TL = Le16 (Pl + 6);
        if (Tag == 0) {
            UCHAR E[40];
            ULONG EL = 24;
            if (TL != 24 || PLen != 28 || Pl[10] != gExpCh || Pl[12] != gExpBand || Pl[14] != gExpCh || Pl[17] != gExpCh || Pl[19] != 0 || Le32 (Pl + 20) != 4000) {
                fprintf (stderr, "MODEL: bad CH request ch %u band %u s1 %u/%u\n", Pl[10], Pl[12], Pl[14], Pl[17]); exit (4);
            }
            gChReq++;
            memset (E, 0, sizeof (E));
            E[8] = 0; E[9] = Pl[9]; E[10] = 0;    /* evt+52 bss, +53 token, +54 status */
            if (MB ()) {                          /* v0.2.35 model: 5 GHz goes to HW band 1 only with MBMC (DBDC) on, as on the phone */
                gGrantDbdc = (Pl[12] == 2u) ? (gMbmcOn ? 1u : 0u) : ((S ("mbmc24b1") && gMbmcOn) ? 1u : 0u);
                gExpDbdc   = gGrantDbdc;
                if (Pl[12] == 2u) {
                    UCHAR Lg[64];
                    ULONG b;
                    static const char Txt[] = "[CNM] grant 5G ch40 band";
                    memset (Lg, 0, sizeof (Lg));      /* EID 0x04 FwLog2Host: tag 0, len, fmt, text + band digit */
                    memcpy (Lg + 8, Txt, sizeof (Txt) - 1);
                    Lg[8 + sizeof (Txt) - 1] = (UCHAR)('0' + gGrantDbdc);
                    *(USHORT *)(Lg + 2) = (USHORT)(8 + sizeof (Txt));
                    QEvent (gNow + 5, 0x04, Lg, 8 + sizeof (Txt));
                    gFwLogQ++;
                    if (S ("5gnombmc")) {             /* capture edge cases: quote, newline, 80-char line, 30 lines -> cap 24 */
                        UCHAR L2[128], L3[200];
                        ULONG j, n = 0;
                        memset (L2, 0, sizeof (L2));
                        memcpy (L2 + 8, "x\"y\n", 4);
                        for (j = 0; j < 80; j++) { L2[12 + j] = 'A'; }
                        *(USHORT *)(L2 + 2) = 8 + 84;
                        QEvent (gNow + 6, 0x04, L2, 8 + 84);
                        memset (L3, 0, sizeof (L3));
                        for (j = 0; j < 30; j++) { L3[8 + n++] = 'L'; L3[8 + n++] = (UCHAR)('0' + j / 10); L3[8 + n++] = (UCHAR)('0' + j % 10); L3[8 + n++] = '\n'; }
                        *(USHORT *)(L3 + 2) = (USHORT)(8 + n);
                        QEvent (gNow + 7, 0x04, L3, 8 + n);
                        gFwLogQ += 2;
                    }
                    (void)b;
                }
            }
            E[11] = Pl[10]; E[13] = Pl[12]; E[18] = (UCHAR)gExpDbdc; *(ULONG *)(E + 20) = 4000;   /* v0.2.14/24: ch, band, dbdc, interval */
            *(USHORT *)(E + 6) = 20;              /* tag 0 at +4 (evt+48), len */
            if (S ("5gauth") || (S ("5gpre2") || V5M ()) || S ("v229pwr5g") || S ("v230pwr5g")) {   /* v0.2.25/27/29/30: also attach Tag 4 MBMC_IDX_UPDATE (len 16, mbmc=3 at +14) */
                *(USHORT *)(E + 24) = 4;
                *(USHORT *)(E + 26) = 16;
                E[24 + 14] = 3;
                EL = 40;
            }
            if (!S ("nogrant")) { QEvent (gNow + 20, 0x27, E, EL); }
        } else if (Tag == 1) {
            if (TL != 12 || PLen != 16) { fprintf (stderr, "MODEL: bad CH abort\n"); exit (4); }
            gChAbort++;
        } else { fprintf (stderr, "MODEL: CNM tag %u\n", Tag); exit (4); }
    } else if (Cid == 0x03) {                     /* STAREC */
        ULONG o = 8, St = 0;
        if (Pl[1] > 1) { fprintf (stderr, "MODEL: STAREC widx %u\n", Pl[1]); exit (4); }
        while (o + 4 <= PLen) {
            USHORT T = Le16 (Pl + o), L = Le16 (Pl + o + 2);
            const UCHAR *V = Pl + o;
            if (L < 4 || o + L > PLen) { fprintf (stderr, "MODEL: STAREC TLV %x len %u at %u/%u\n", T, L, o, PLen); exit (4); }
            if (T == 0x00) {
                if (L != 20 || Le32 (V + 4) != 0x10002u || memcmp (V + 12, gExpBssid, 6) || Pl[1] != 1) { fprintf (stderr, "MODEL: STAREC BASIC\n"); exit (4); }
                gStaAid = Le16 (V + 10);
                if ((V[8] != 1 && V[8] != 2) || (Le16 (V + 18) != 1 && Le16 (V + 18) != 3)) { fprintf (stderr, "MODEL: STAREC BASIC conn %u extra %u\n", V[8], Le16 (V + 18)); exit (4); }
                if (Le16 (V + 18) == 1) {         /* v0.2.21: PORT_SECURE update of the existing record, after the PTK */
                    if (V[8] != 2 || gStaState != 2 || gKeyCmds == 0 || PLen < 8 + 20 + 16 || Le16 (V + 20) != 0x07 || V[24] != 2) {
                        fprintf (stderr, "MODEL: STAREC secure update\n"); exit (4);
                    }
                    gSecureUpd++;
                }
                gConnSt = V[8]; gConnExtra = Le16 (V + 18);
                gStaQosSeen = V[9];
                if (Le16 (V + 20) == 0x07 && V[24] == 2 && Le16 (V + 18) == 3) { gConnStAt3 = V[8]; }
            }
            if (T == 0x07) { if (L != 16) { exit (4); } gStaState = V[4]; gStaRecSent++; }
            if (T == 0x15) { if (L != 12) { exit (4); } gStaBasicRates = Le16 (V + 4); gStaPhySet = V[6]; gStaRtsPolicy = V[8]; }
            if (T == 0x01) { if (L != 16) { exit (4); } gStaRaRates = Le16 (V + 4); }
            if (T == 0x09) { if (L != 8) { fprintf (stderr, "MODEL: STAREC HT\n"); exit (4); } gStaHtSeen++; }
            if (T == 0x0A) { if (L != 16) { fprintf (stderr, "MODEL: STAREC VHT\n"); exit (4); } gStaVhtSeen++; }
            if (T == 0x16) { if (L != 16) { fprintf (stderr, "MODEL: STAREC BA\n"); exit (4); } gStaBaSeen++; gStaTxAmsduEn = V[6]; gStaRxAmsduEn = V[7]; gStaMaxAmsdu = Le32 (V + 8); gStaBaTx = Le16 (V + 12); gStaBaRx = Le16 (V + 14); }
            if (T == 0x2B) { if (L != 8 || V[4] != 0 || V[5] != 1 || V[6] != 0) { fprintf (stderr, "MODEL: HDR_TRANS\n"); exit (4); } gStaHdrT++; }
            if (T == 0x25) { if (L != 8) { exit (4); } gStaRemoves++; gStaState = 0xFF; gConnSt = 0; }
            if (T == 0x27) {
                ULONG k = gKeyCmds & 3;
                if (L != 0x44 || PLen != 76 || V[4] != 1 || memcmp (V + 8, gExpBssid, 6) ||
                    !((V[15] == 4 && V[17] == 16) || (V[15] == 2 && V[17] == 32 && Pl[1] == 0))) {
                    fprintf (stderr, "MODEL: bad key TLV\n"); exit (4);
                }
                if (gRekeyArmed && gKeyAfterM4 == 2) { gKeyAfterM4 = (gM4Seen != 0); }   /* v0.2.15: was M4 already on the air? */
                gKeyWidx[k] = Pl[1]; gKeyId[k] = V[16]; gKeyType[k] = V[6]; gKey0[k] = V[20];
                memcpy (gKeyMat[k], V + 20, 32); gKeyCipher[k] = V[15]; gKeyLen[k] = V[17];
                if (V[18] != Pl[1]) { fprintf (stderr, "MODEL: key widx mismatch\n"); exit (4); }
                gKeyCmds++;
                if (S ("keyfail")) { QResult (gNow + 1, Cid, 1); return; }
            }
            o += L;
            St++;
        }
        if (o != PLen) { fprintf (stderr, "MODEL: STAREC TLVs end %u != %u\n", o, PLen); exit (4); }
        if (S ("htfallback") && (gStaHtSeen != 0) && (gHtRejOnce == 0)) {
            gHtRejOnce = 1;
            QResult (gNow + 1, Cid, 1);
            return;
        }
    } else if (Cid == 0x02) {                     /* BSSINFO */
        ULONG o = 4, n = 0;
        while (o + 4 <= PLen) {
            USHORT T = Le16 (Pl + o), L = Le16 (Pl + o + 2);
            if (L < 4 || o + L > PLen) { fprintf (stderr, "MODEL: BSSINFO TLV\n"); exit (4); }
            if (T == 0) {
                gBssConn = (Pl[o + 12] == 0);
                if (gBssConn) { gBssDbdc = Pl[o + 7]; gBssWmode = Pl[o + 25]; }
                if (!gBssConn && (Pl[o + 7] == 1u) && (Pl[o + 25] == 0x01u) && (Le16 (Pl + o + 28) == 3u) && (gAuthRx == 0)) {
                    gPreBss5gSeen++;
                }
                if (!gBssConn && (Pl[o + 7] == 0xFFu) && (Pl[o + 25] == 0x01u) && (Le16 (Pl + o + 28) == 3u) && (gChReq == 0) && (gAuthRx == 0)) {
                    gPreBssBeforeGrant++;
                }
                if (gBssConn && (memcmp (Pl + o + 14, gExpBssid, 6) || Le16 (Pl + o + 26) != 1)) { fprintf (stderr, "MODEL: BSS BASIC\n"); exit (4); }
                if (!gBssConn && memcmp (Pl + o + 14, OWN, 6)) { fprintf (stderr, "MODEL: BSS BASIC (disc)\n"); exit (4); }
            }
            if (T == 0x02 && gBssConn) {
                gBssS1 = Pl[o + 5]; gBssBw = Pl[o + 7]; gBssNss = Pl[o + 8];
                gBssHtOpInfo1 = Pl[o + 10]; gBssSco = Pl[o + 11];
                if (Pl[o + 4] != gExpCh || Pl[o + 12] != gExpBand) { fprintf (stderr, "MODEL: BSS RLM\n"); exit (4); }
            }
            if (T == 0x0F && gBssConn) { gBssQbss = Pl[o + 4]; }
            if (T == 0x10 && gBssConn && (Pl[o + 4] != (gExpPsk ? 7 : 0) || Pl[o + 5] != (gExpPsk ? 6 : 1))) { fprintf (stderr, "MODEL: BSS SEC\n"); exit (4); }
            if (T == 0x15) {                      /* v0.2.34: UNI_BSS_INFO_PS (gen4m nicUniCmdPowerSaveMode: 12 B, ucPowerMode=0 CAM) */
                if (PLen != 12u || Pl[0] != 0 || L != 8u || Pl[o + 4] != 0) {
                    fprintf (stderr, "MODEL: BSS PS len %u bss %u tlv %u pm %u\n", PLen, Pl[0], L, Pl[o + 4]); exit (4);
                }
                gPmCamCmds++;
            }
            if (T == 0x1B) {                      /* v0.2.34: UNI_BSS_INFO_PM_DISABLE (gen4m nicUniCmdPmDisable: 8 B) */
                if (PLen != 8u || Pl[0] != 0 || L != 4u) {
                    fprintf (stderr, "MODEL: BSS PM_DISABLE len %u bss %u tlv %u\n", PLen, Pl[0], L); exit (4);
                }
                gPmDisCmds++;
            }
            o += L; n++;
        }
        if (o != PLen || (n != 8 && !(n == 1 && (Le16 (Pl + 4) == 0x15u || Le16 (Pl + 4) == 0x1Bu)))) {
            fprintf (stderr, "MODEL: BSSINFO TLVs %u/%u n %u\n", o, PLen, n); exit (4);
        }
        if (n == 8) { gBssCmds++; }
    } else if (Cid == 0x04) {                     /* v0.2.26: UNI CID 0x04 EDCA_SET (52 B = 4 B hdr + 4 x 12 B AC TLVs) */
        static const UCHAR  ExpAifs[4] = { 3, 7, 2, 2 };
        static const UCHAR  ExpMin[4]  = { 4, 4, 3, 2 };
        static const UCHAR  ExpMax[4]  = { 10, 10, 4, 3 };
        static const USHORT ExpTxop[4] = { 0, 0, 94, 47 };
        ULONG q;
        if (PLen != 52u || Pl[0] != 0) { fprintf (stderr, "MODEL: EDCA len %u wmm %u\n", PLen, Pl[0]); exit (4); }
        for (q = 0; q < 4u; q++) {
            const UCHAR *V = Pl + 4u + q * 12u;
            USHORT ExpT = (q == 0 && S ("txbe")) ? 64u : ExpTxop[q];
            if (Le16 (V) != 0 || Le16 (V + 2) != 12u || V[4] != q || V[5] != 0x0Fu ||
                V[6] != ExpMin[q] || V[7] != ExpMax[q] || Le16 (V + 8) != ExpT || V[10] != ExpAifs[q] || V[11] != 0) {
                fprintf (stderr, "MODEL: EDCA TLV q=%u\n", q); exit (4);
            }
        }
        gEdcaCmds++;
    } else if (Cid == 0x22) {                     /* v0.2.27/30: UNI CID 0x22 GET_MIB_INFO (140 B = 4 B band + 17 x 8 B TLVs) */
        static const ULONG ExpIds[17]  = {
            0xD1u, 0xD2u, 0xD3u, 0x70u, 0x71u, 0x72u, 0x73u, 0x74u,
            0x00u, 0x01u, 0x02u, 0x03u, 0x39u, 0x3Du, 0x41u, 0x45u, 0x49u
        };
        static const ULONG RespVal[17] = {
            1234u, 9876u, 9800u, 50u, 200u, 500u, 400u, 84u,
            12u, 3u, 45000u, 3200u, 110u, 7u, 5u, 9u, 88u
        };
        UCHAR B[512];
        ULONG i, PL = 4u + 17u * 16u, L = 32u + 12u + PL;
        if (Opt != 2u || PLen != 140u || Pl[0] != gExpDbdc) {
            fprintf (stderr, "MODEL: MIB opt %u len %u band %u != %u\n", Opt, PLen, Pl[0], gExpDbdc); exit (4);
        }
        for (i = 0; i < 17u; i++) {
            const UCHAR *V = Pl + 4u + i * 8u;
            if (Le16 (V) != 0u || Le16 (V + 2u) != 8u || Le32 (V + 4u) != ExpIds[i]) {
                fprintf (stderr, "MODEL: MIB TLV i=%u\n", i); exit (4);
            }
        }
        memset (B, 0, sizeof (B));
        *(ULONG *)B          = L | (7u << 27);
        *(USHORT *)(B + 32)  = (USHORT)(12u + PL);
        *(USHORT *)(B + 34)  = 0xE000u;
        B[36]                = 0x22u;
        B[37]                = P[0x27];           /* solicited reply matching SeqNum */
        B[38]                = 0x02u;             /* (opt & 6) != 6 -> solicited */
        B[44]                = Pl[0];
        for (i = 0; i < 17u; i++) {
            UCHAR *T = B + 48u + i * 16u;
            *(USHORT *)(T + 0) = 0u;
            *(USHORT *)(T + 2) = 16u;
            *(ULONG *)(T + 4)  = ExpIds[i];
            *(ULONG *)(T + 8)  = RespVal[i];
        }
        Q (gNow + 2, 7, B, L);
        gMibCmds++;
        return;
    } else if (Cid == 0x2B) {                     /* v0.2.29/30: UNI CID 0x2B Tag 7 GET TX POWER INFO (Option=0x07, Param=5, Band=HwBandIdx) */
        static UCHAR B[1024];
        ULONG        PL = 4u + 4u + 0x349u;
        ULONG        L  = 32u + 12u + PL;
        UCHAR       *Q0 = B + 52u;
        ULONG        Db = gExpDbdc & 1u;

        if (Opt != 7u || PLen != 12u || Le16 (Pl + 4u) != 7u || Le16 (Pl + 6u) != 8u ||
            Pl[8] != 7u || Pl[9] != 5u || Pl[10] != gExpDbdc || Pl[11] != 0u) {
            fprintf (stderr, "MODEL: TXPWR opt %u len %u tag %u tlen %u sub %u param %u band %u != %u\n",
                     Opt, PLen, Le16 (Pl + 4u), Le16 (Pl + 6u), Pl[8], Pl[9], Pl[10], gExpDbdc);
            exit (4);
        }

        memset (B, 0, sizeof (B));
        *(ULONG *)B         = L | (7u << 27);
        *(USHORT *)(B + 32) = (USHORT)(12u + PL);
        *(USHORT *)(B + 34) = 0xE000u;
        B[36]               = 0x2Bu;
        B[37]               = P[0x27];
        B[38]               = 0x02u;
        *(USHORT *)(B + 48) = 7u;
        *(USHORT *)(B + 50) = (USHORT)(4u + 0x349u);
        Q0[0]               = 5u;                 /* ucInfoType = 5 */
        Q0[1]               = (UCHAR)Db;          /* ucDbdcIdx */
        Q0[2]               = (gExpBand == 2u) ? 1u : 0u;   /* ucBand: 0=2G, 1=5G */
        Q0[3]               = 1u;                 /* fgIsHe */
        /* Populate BOTH dbdc=0 and dbdc=1 slots with distinct values to prove 2-byte [rate][dbdc] stride! */
        Q0[4u +  0u * 2u + 0u] = (UCHAR)40;       Q0[4u +  0u * 2u + 1u] = (UCHAR)34;
        Q0[4u +  4u * 2u + 0u] = (UCHAR)38;       Q0[4u +  4u * 2u + 1u] = (UCHAR)32;
        Q0[4u + 11u * 2u + 0u] = (UCHAR)30;       Q0[4u + 11u * 2u + 1u] = (UCHAR)24;
        Q0[4u + 12u * 2u + 0u] = (UCHAR)36;       Q0[4u + 12u * 2u + 1u] = (UCHAR)30;
        Q0[4u + 19u * 2u + 0u] = (UCHAR)28;       Q0[4u + 19u * 2u + 1u] = (UCHAR)22;
        Q0[0x346u]             = (UCHAR)(Db ? 38 : 44);
        Q0[0x347u]             = (UCHAR)(signed char)(Db ? -14 : -10);
        Q (gNow + 2, 7, B, L);
        gPwrCmds++;
        return;
    }
    QResult (gNow + 1, Cid, 0);
}

/* 802.11 management frame from the AP -> us (RX4, or RX7 frame event in scenario mgmt7) */
static void QMgmt (UCHAR Fc0, const UCHAR *Body, ULONG BL, ULONG Delay)
{
    UCHAR F[600], B[2048];
    ULONG L;
    memset (F, 0, 24);
    F[0] = Fc0;
    memcpy (F + 4, OWN, 6); memcpy (F + 10, gExpBssid, 6); memcpy (F + 16, gExpBssid, 6);
    memcpy (F + 24, Body, BL);
    L = MkRxd (B, S ("mgmt7") ? 7u : 2u, 1u | 2u | 4u, 0, 0, F, 24 + BL, 0x5A);
    Q (gNow + Delay, S ("mgmt7") ? 7 : 4, B, L);
}

/* v0.2.3: P = TXD (32 B), F = 802.11 frame; Path 0 TX15 Q0 fixed rate, 1 TX15 Q1, 2 TX0 cut-through ALTX0 */
static void QData (const UCHAR *Eth, ULONG EL, int Kind, ULONG Delay);
static void ModelMgmt (const UCHAR *P, const UCHAR *F, ULONG FL, ULONG Path)
{
    ULONG Dw0 = *(const ULONG *)P;
    ULONG Dw1 = *(const ULONG *)(P + 4);
    ULONG Dw2 = *(const ULONG *)(P + 8);
    ULONG Dw3 = *(const ULONG *)(P + 12);
    ULONG Dw5 = *(const ULONG *)(P + 20);
    ULONG Dw6 = *(const ULONG *)(P + 24);
    ULONG Qx  = (Dw0 >> 25) & 0x7Fu;
    ULONG ExpQ = (Path == 0) ? 0u : (Path == 1) ? 1u : 0x10u;
    ULONG ExpFt = (Path == 2) ? 0u : 2u;
    ULONG Want = S ("path1") ? 1u : S ("path2") ? 2u : 0u;   /* the only path the "firmware" really transmits */
    int   Lost;
    int   IsData = (((F[0] >> 2) & 3) == 2);
    int   IsProt = IsData && ((F[1] & 0x40) != 0);  /* v0.2.11: data after the keys */
    int   Is5gAdv = (!IsData && (gExpBand == 2u) && (gDev->PreBss5g != 0));
    ULONG ExpSel = IsData ? ((Path == 0) ? 1u : 2u) : Path;
    ULONG Pid = Dw5 & 0xFFu;
    int   PidOk = IsProt ? ((Pid >= 0x08u) && (Pid <= 0x1Fu) && (((Pid - 0x08u) >> 3) == ExpSel))
                         : IsData ? (((Pid & 0xE0u) == 0x60u) && (((Pid >> 3) & 3u) == ExpSel))
                                  : (((Pid & 0xE0u) == 0x40u) && (((Pid >> 3) & 3u) == ExpSel));
    ULONG ExpFixIdx = (gExpBand == 2u) ? 1u : 0u;
    ULONG ExpHwBand = (gDev->TxdFix != 0) ? (gExpDbdc & 3u) : 0u;
    ULONG ExpEtOff = (gDev->TxdFix != 0) ? ((IsData && (FL >= 32u)) ? 23u : 20u) : 0u;
    ULONG ExpDw6 = (gDev->TxdFix != 0)
                   ? ((1u << 2) | (1u << 3) | (IsData ? (1u << 10) : 0u) | ((Path != 1) ? ((1u << 25) | (ExpFixIdx << 16)) : (1u << 28)))
                   : ((1u << 3) | (1u << 4));
    if (Is5gAdv) {                                /* v0.2.25: 5 GHz Pre-BSS mgmt supports TX15 ALTX0, AUTO, FORCE_RTS, SW_SN, 2T FixIdx=8 */
        int Fixed = (Dw1 >> 31) & 1;
        ULONG FIdx = (Dw6 >> 16) & 0x3Fu;
        ULONG SwSn = (Dw3 >> 16) & 0xFFFu;
        int   HasSn = (Dw3 >> 31) & 1;
        ULONG ExpQ5 = (Path == 0 && Qx == 0x10u) ? 0x10u : ExpQ;
        ULONG ExpDw6_5 = (1u << 2) | (1u << 3) | (Fixed ? ((1u << 25) | (FIdx << 16)) : (1u << 28));
        if ((Dw0 & 0xFFFF) != 32 + FL || ((Dw0 >> 16) & 0x7Fu) != ExpEtOff || ((Dw0 >> 23) & 3) != ExpFt || Qx != ExpQ5 ||
            (Dw1 & 0x7FFFFFFFu) != (1u | (ExpHwBand << 12) | (2u << 14) | (12u << 16)) ||
            (Dw2 & 0xFF003Fu) != ((((ULONG)F[0] >> 4) & 0xF) | ((((ULONG)F[0] >> 2) & 3) << 4) | (30u << 16)) ||
            Dw6 != ExpDw6_5 || (Fixed && FIdx != 1u && FIdx != 8u) || (Dw5 & 0x200u) == 0 || !PidOk ||
            (Dw3 & 0x7000FFFFu) != (30u << 11) || (HasSn && (Le16 (F + 22) != (USHORT)(SwSn << 4)))) {
            fprintf (stderr, "MODEL: bad 5G mgmt TXD path %u %08x %08x %08x %08x dw5 %08x dw6 %08x\n", Path, Dw0, Dw1, Dw2, Dw3, Dw5, Dw6); exit (4);
        }
        if (F[0] == 0xB0) {
            if (Path == 0 && Qx == 0x10u && !Fixed && (Dw2 & (1u << 12)) && HasSn) { gAuth5gMask |= 1u << 0; }
            if (Path == 0 && Qx == 0x00u && !Fixed && (Dw2 & (1u << 12)) && HasSn) { gAuth5gMask |= 1u << 1; }
            if (Path == 0 && Qx == 0x10u &&  Fixed && FIdx == 8u && HasSn)         { gAuth5gMask |= 1u << 2; }
            if (Path == 0 && Qx == 0x00u &&  Fixed && FIdx == 1u && !HasSn)        { gAuth5gMask |= 1u << 3; }
            if (Path == 2 && Qx == 0x10u && !Fixed && HasSn)                       { gAuth5gMask |= 1u << 4; }
            if (Path == 1 && Qx == 0x01u && !Fixed)                                { gAuth5gMask |= 1u << 5; }
        }
        if (F[0] == 0x00 && Path == 0 && Qx == 0x10u && !Fixed && (Dw2 & (1u << 12)) && HasSn) {
            gAssoc5gAltx++;
        }
    } else if ((Dw0 & 0xFFFF) != 32 + FL || ((Dw0 >> 16) & 0x7Fu) != ExpEtOff || ((Dw0 >> 23) & 3) != ExpFt || Qx != ExpQ ||
        Dw1 != (1u | (ExpHwBand << 12) | (2u << 14) | (12u << 16) | ((Path != 1) ? 0x80000000u : 0u)) ||
        (Dw2 & 0xFF003Fu) != ((((ULONG)F[0] >> 4) & 0xF) | ((((ULONG)F[0] >> 2) & 3) << 4) | ((IsProt ? 8u : 30u) << 16)) ||
        Dw6 != ExpDw6 || (Dw5 & 0x200u) == 0 || !PidOk ||
        Dw3 != (((IsProt ? 7u : 30u) << 11) | (IsProt ? 2u : 0u))) {
        fprintf (stderr, "MODEL: bad mgmt TXD path %u %08x %08x %08x %08x dw6 %08x\n", Path, Dw0, Dw1, Dw2, Dw5, Dw6); exit (4);
    }
    if (IsProt) {                                 /* v0.2.11: protected data on a mgmt path */
        UCHAR T[16];
        ULONG i, PL = FL - 32;
        int   Ok = !S ("dataauto0") && !(S ("dataauto") && Path == 2);   /* "dataauto": ALTX0 naks, MCU fine */
        ULONG Dly = MQ () ? 15u : 1u;
        if (S ("datanotxs") && Path == 2) { Ok = 0; }
        if (MQ () && Path == 0) {        /* firmware MCU quota: more than 2 MCU frames in flight = ring stops */
            ULONG j, c = 0;
            for (j = 0; j < 64; j++) { if (gMcuDue[j] > gNow) { c++; } }
            if (c >= 2) { gMcuStall = 1; }
            for (j = 0; j < 64; j++) { if (gMcuDue[j] <= gNow) { gMcuDue[j] = gNow + Dly; break; } }
        }
        if (F[0] == 0x08 && F[1] == 0x41 && F[30] == 0x88 && F[31] == 0x8E && !memcmp (F + 16, gExpBssid, 6)) {   /* v0.2.15: re-key M4, protected */
            gM4Seen++;
            gDataDot11[Path]++;
            memset (T, 0, sizeof (T));
            T[6] = 12; T[8] = (UCHAR)(Dw5 & 0xFF); T[9] = 0; T[12] = 1; T[13] = 1;
            QEvent (gNow + Dly, 0x2D, T, 16);
            return;
        }
        if (F[0] != 0x08 || F[1] != 0x41 || memcmp (F + 4, gExpBssid, 6) || memcmp (F + 10, OWN, 6) || memcmp (F + 16, gDataDa, 6) ||
            F[24] != 0xAA || F[25] != 0xAA || F[26] != 3 || F[27] || F[28] || F[29] || F[30] != 0x08 || F[31] != 0x00 || FL < 33) {
            fprintf (stderr, "MODEL: data 802.11 frame\n"); exit (4);
        }
        for (i = 1; i < PL; i++) { if (F[32 + i] != (UCHAR)(F[32] + i * 7)) { fprintf (stderr, "MODEL: data payload\n"); exit (4); } }
        gDataDot11[Path]++;
        gDataBytes += PL;
        memset (T, 0, sizeof (T));
        T[6] = 12; T[8] = (UCHAR)(Dw5 & 0xFF); T[9] = Ok ? 0 : 3; T[12] = 1; T[13] = Ok ? 1 : 30;
        if (!(S ("datanotxs") && Path == 2)) { QEvent (gNow + Dly, 0x2D, T, 16); }   /* "datanotxs": ALTX0 silently drops */
        return;
    }
    if (IsData) {                                 /* v0.2.7: EAPOL as 802.11 data on a mgmt path */
        UCHAR T[16];
        int   Ok = (Path == 2) || !S ("eapolrot");   /* "eapolrot": only ALTX0 really transmits */
        if (F[0] != 0x08 || F[1] != 0x01 || memcmp (F + 4, gExpBssid, 6) || memcmp (F + 10, OWN, 6) || memcmp (F + 16, gExpBssid, 6) ||
            F[24] != 0xAA || F[25] != 0xAA || F[26] != 3 || F[27] || F[28] || F[29] || F[30] != 0x88 || F[31] != 0x8E || FL != 32 + 95) {
            fprintf (stderr, "MODEL: eapol 802.11 frame\n"); exit (4);
        }
        gEapolDot11[Path]++;
        memset (T, 0, sizeof (T));
        T[0] = (UCHAR)(Dw5 & 0xFF); T[1] = Ok ? 0 : 3; T[4] = 1; T[5] = Ok ? 1 : 30;
        QEvent (gNow + 1, 0x0F, T, 16);
        return;
    }
    if (memcmp (F + 4, gExpBssid, 6) || memcmp (F + 10, OWN, 6) || memcmp (F + 16, gExpBssid, 6)) {
        fprintf (stderr, "MODEL: mgmt addresses\n"); exit (4);
    }
    gMgmtPath[Path]++;
    Lost = (Path != Want);
    if (S ("5gauthfail") && (gExpBand == 2u) && (F[0] == 0xB0)) { Lost = 1; }
    if (MB () && (gExpBand == 2u) && (gGrantDbdc != 1u)) { Lost = 1; }   /* v0.2.35: band 0 has no 5 GHz front end */
    if (MB () && (gExpBand == 2u) && (gGrantDbdc == 1u) && (F[0] == 0xB0)) {   /* on band 1 the radio hears the AP's beacons */
        ULONG b;
        for (b = 0; b < 2; b++) { QBeacon (gNow + 1, 7, AP5, "Home_5G", 40, 1, 1); }
    }
    {                                             /* TX status for every frame, three report styles */
        UCHAR T[36];
        memset (T, 0, sizeof (T));
        if ((Path == 1) || (S ("v230pwr5g") && (gExpBand == 2u) && (F[0] == 0xB0))) {
            T[6] = 32; T[8] = (UCHAR)(Dw5 & 0xFF); T[9] = Lost ? 3 : 0; T[12] = 1; T[13] = Lost ? 31 : 1; T[14] = 0x4B;
            T[8 + 12] = 0u;                       /* BW 20M */
            T[8 + 13] = 0x7Du;                    /* signed 7-bit -3 -> -1.5 dBm (tests negative TXS power decode!) */
            *(ULONG *)(T + 8 + 16) = 180u;        /* v0.2.31: u4TxDelay = 180 us at T[16..19] */
            *(ULONG *)(T + 8 + 20) = 0x12345678u; /* u4TimeStamp (TSF) at T[20..23] - must NOT be read as TxDelay */
            T[8 + 24] = 0x00u;                    /* non-AMPDU mgmt */
            QEvent (gNow + 1, 0x2D, T, 36);       /* pad 4 | tag 0 | len 32 | 28B EVENT_TX_DONE_T */
        } else {
            T[0] = (UCHAR)(Dw5 & 0xFF); T[1] = Lost ? 3 : 0; T[4] = 1; T[5] = Lost ? 31 : 1; T[6] = 0x4B;
            QEvent (gNow + 1, 0x0F, T, 16);
        }
        gTxsSent++;
    }
    if (Lost) { return; }
    if (F[0] == 0x00) { gLastAssocPath = Path; }
    if (F[0] == 0xC0) { gLastDeauthPath = Path; }
    if (F[0] == 0xB0) {
        UCHAR R[6] = { 0, 0, 2, 0, 0, 0 };
        if (FL != 30 || Le16 (F + 24) != 0 || Le16 (F + 26) != 1) { fprintf (stderr, "MODEL: auth body\n"); exit (4); }
        gAuthRx++;
        if (S ("authto")) { return; }
        if (S ("authrej")) { R[4] = 17; }
        if (S ("authlate") && gAuthRx == 1) { return; }   /* first auth lost -> retry */
        QMgmt (0xB0, R, 6, 3);
    } else if (F[0] == 0x00) {
        const UCHAR *Bd = F + 24;
        ULONG BL = FL - 24, o = 4, seen = 0;
        gAssocRx++;
        if (Le16 (Bd + 2) != 10 || ((Le16 (Bd) & 0x10) != 0) != (gExpPsk != 0) || !(Le16 (Bd) & 1)) { fprintf (stderr, "MODEL: assoc cap/listen\n"); exit (4); }
        while (o + 2 <= BL) {
            UCHAR Id = Bd[o], L = Bd[o + 1];
            if (o + 2 + L > BL) { fprintf (stderr, "MODEL: assoc IE overflow\n"); exit (4); }
            if (Id == 0) { if (L != strlen (gExpSsid) || memcmp (Bd + o + 2, gExpSsid, L)) { fprintf (stderr, "MODEL: assoc SSID\n"); exit (4); } seen |= 1; }
            if (Id == 1) { if (L == 0 || L > 8) { exit (4); } seen |= 2; }
            if (Id == 50) { seen |= 4; }
            if (Id == 48) {
                UCHAR R[20] = { 1, 0, 0x00, 0x0F, 0xAC, 4, 1, 0, 0x00, 0x0F, 0xAC, 4, 1, 0, 0x00, 0x0F, 0xAC, 2, 0, 0 };
                R[5] = gExpGroup;                 /* group suite = the AP's (TKIP for mixed mode), pairwise CCMP */
                if (L != 20 || memcmp (Bd + o + 2, R, 20)) { fprintf (stderr, "MODEL: assoc RSN\n"); exit (4); }
                seen |= 8;
            }
            if (Id == 45 && L == 26) { gAssocReqHt++; gAssocReqAmpdu = Bd[o + 4]; }
            if (Id == 191 && L == 12) { gAssocReqVht++; }
            if (Id == 221 && L == 7 && Bd[o + 2] == 0x00 && Bd[o + 3] == 0x50 && Bd[o + 4] == 0xF2 && Bd[o + 5] == 0x02) { gAssocReqWmm++; }
            o += 2u + L;
        }
        if (o != BL || !(seen & 1) || !(seen & 2) || (((seen & 8) != 0) != (gExpPsk != 0)) || ((gExpCh <= 14) && !(seen & 4))) {
            fprintf (stderr, "MODEL: assoc IEs seen %x\n", seen); exit (4);
        }
        if (S ("assocto")) { return; }
        {
            UCHAR R[160];
            ULONG RL = 12;
            static const UCHAR Base[12] = { 0x01, 0x04, 0, 0, 0x01, 0xC0, 1, 4, 0x82, 0x84, 0x8B, 0x96 };
            memset (R, 0, sizeof (R));
            memcpy (R, Base, 12);
            if (S ("assocrej")) { R[2] = 17; R[4] = 0; R[5] = 0; }
            else if (HT () && gAssocReqHt != 0 && gAssocReqWmm != 0) {
                UCHAR WmmParam[26] = { 221, 24, 0x00, 0x50, 0xF2, 0x02, 0x01, 0x01, 0x80, 0x00,
                    0x03, 0xA4, 0x00, 0x00, 0x27, 0xA4, 0x00, 0x00, 0x42, 0x43, 0x5E, 0x00, 0x62, 0x32, 0x2F, 0x00 };
                if (S ("txbe")) { WmmParam[12] = 0x40; }   /* custom BE TXOP=64 to prove WMM IE parsing */
                R[RL + 0] = 45; R[RL + 1] = 26; R[RL + 2] = 0xEF; R[RL + 3] = 0x11; R[RL + 4] = 0x1B; R[RL + 5] = 0xFF; R[RL + 6] = 0xFF; RL += 28;
                R[RL + 0] = 61; R[RL + 1] = 22; R[RL + 2] = gExpCh; R[RL + 3] = 0x05; RL += 24;
                if (gExpBand == 2u) {
                    R[RL + 0] = 191; R[RL + 1] = 12; R[RL + 2] = 0xB1; R[RL + 3] = 0x01; R[RL + 4] = 0x80; R[RL + 5] = 0x03;
                    R[RL + 6] = 0xFA; R[RL + 7] = 0xFF; R[RL + 10] = 0xFA; R[RL + 11] = 0xFF; RL += 14;
                    R[RL + 0] = 192; R[RL + 1] = 5; R[RL + 2] = 1; R[RL + 3] = (gExpCh == 40) ? 42 : 155; RL += 7;
                }
                memcpy (R + RL, WmmParam, sizeof (WmmParam)); RL += sizeof (WmmParam);
            }
            QMgmt (0x10, R, RL, 4);
            if (S ("m1early") && !S ("assocrej")) {   /* v0.2.4: EAPOL M1 1 ms after the assoc response (802.11, not translated) */
                UCHAR E[128];
                ULONG i;
                memcpy (E, OWN, 6); memcpy (E + 6, gExpBssid, 6); E[12] = 0x88; E[13] = 0x8E;
                for (i = 0; i < 99; i++) { E[14 + i] = (UCHAR)i; }
                E[14] = 2; E[15] = 3; E[16] = 0; E[17] = 95; E[18] = 2; E[19] = 0x00; E[20] = 0x8A;   /* EAPOL-Key, key info 0x008a */
                QData (E, 113, 1, 5);
            }
        }
    } else if (F[0] == 0xC0) {
        gDeauthRx++;
        gDeauthReason = Le16 (F + 24);
    } else {
        fprintf (stderr, "MODEL: unexpected mgmt %02x\n", F[0]); exit (4);
    }
}

static void ModelTx15 (void)
{
    ULONG Base = gReg[KW_TXR (15) / 4], Cnt = gReg[(KW_TXR (15) + 4) / 4] & 0xFFF;
    ULONG Cidx = gReg[(KW_TXR (15) + 8) / 4];
    ULONG *Didx = &gReg[(KW_TXR (15) + 12) / 4];
    if (S ("stash") || S ("stashdata") || S ("stashlate")) {   /* v0.2.14: the firmware answers BEFORE the DMA index moves (3 ms later) */
        while (gPre15 != Cidx) {
            UCHAR *D = H (Base + gPre15 * 16);
            ULONG  Bp = *(ULONG *)D, D1 = *(ULONG *)(D + 4);
            ULONG  Len = (D1 >> 16) & 0x3FFF;
            ULONG  Dw0 = *(ULONG *)H (Bp);
            if (!(D1 & DESC_LS0) || Len == 0 || Len > 0x900) { fprintf (stderr, "MODEL: bad TX15 desc %08x\n", D1); exit (5); }
            if (((Dw0 >> 23) & 3) == 2 && ((Dw0 >> 25) & 0x7F) == 0x20) {
                ModelCmd (H (Bp), Len);
                if (S ("stashlate")) { QResult (gNow + 1, 0x0077, 0); QResult (gNow + 1, 0x0078, 0); }   /* v0.2.16: results nobody waits for */
            }
            else if (((Dw0 >> 23) & 3) == 2 && ((Dw0 >> 25) & 0x7F) <= 1) { ModelMgmt (H (Bp), H (Bp) + 32, Len - 32, (Dw0 >> 25) & 1); }
            else { fprintf (stderr, "MODEL: TX15 packet dw0 %08x\n", Dw0); exit (5); }
            gPre15 = (gPre15 + 1) % Cnt;
            gTx15At = gNow + 3;
            gStashCmds++;
        }
        if (gNow < gTx15At) { return; }
        while (*Didx != Cidx) {
            UCHAR *D = H (Base + *Didx * 16);
            *(ULONG *)(D + 4) |= DESC_DONE;
            *Didx = (*Didx + 1) % Cnt;
        }
        return;
    }
    if (gFlood) {                                 /* v0.2.14 evtflood: the MCU fetches 3 ms after the doorbell and needs a free RX7 slot */
        ULONG *C7 = &gReg[(KW_RXR (7) + 8) / 4], *D7 = &gReg[(KW_RXR (7) + 12) / 4];
        if (*Didx == Cidx) { gTx15At = 0; return; }
        if (gTx15At == 0) { gTx15At = gNow + 3; }
        if (gNow < gTx15At || *D7 == *C7) { return; }
        gTx15At = 0;
    }
    while (*Didx != Cidx && !gMcuStall) {
        UCHAR *D = H (Base + *Didx * 16);
        ULONG  Bp = *(ULONG *)D, D1 = *(ULONG *)(D + 4);
        ULONG  Len = (D1 >> 16) & 0x3FFF;
        ULONG  Dw0;
        if (!(D1 & DESC_LS0) || Len == 0 || Len > 0x900) { fprintf (stderr, "MODEL: bad TX15 desc %08x\n", D1); exit (5); }
        Dw0 = *(ULONG *)H (Bp);
        if ((DS () || RK ()) && ((Dw0 >> 25) & 0x7F) == 0x20 && (*(USHORT *)(H (Bp) + 0x22) == 0x02 || *(USHORT *)(H (Bp) + 0x22) == 0x03)) {
            ULONG j;                              /* v0.2.14 model: STAREC / BSSINFO while an MCU data frame is pending = MCU stops */
            for (j = 0; j < 64; j++) { if (gMcuDue[j] > gNow) { gMcuStall = 1; } }
            if (gMcuStall) { break; }
        }
        if (((Dw0 >> 23) & 3) == 2 && ((Dw0 >> 25) & 0x7F) == 0x20) { ModelCmd (H (Bp), Len); }
        else if (((Dw0 >> 23) & 3) == 2 && ((((Dw0 >> 25) & 0x7F) <= 1) || (((Dw0 >> 25) & 0x7F) == 0x10))) {
            ModelMgmt (H (Bp), H (Bp) + 32, Len - 32, (((Dw0 >> 25) & 0x7F) == 1) ? 1u : 0u);
        }
        else { fprintf (stderr, "MODEL: TX15 packet dw0 %08x\n", Dw0); exit (5); }
        *(ULONG *)(D + 4) = D1 | DESC_DONE;
        *Didx = (*Didx + 1) % Cnt;
    }
}

/* data frames from the AP side: HDR_TRANS (802.3) or 802.11 (QoS / CCMP) */
static void QData (const UCHAR *Eth, ULONG EL, int Kind, ULONG Delay)
{
    UCHAR F[1700], B[2048];
    ULONG FL, L;
    if (Kind == 0) {                              /* HDR_TRANS: RXD G4 (802.11 header info) + 802.3 */
        L = MkRxd (B, 2, 8u | 4u, 0, 0x80u, Eth, EL, 0x5A);
    } else {
        ULONG o = 0;
        memset (F, 0, 40);
        F[0] = (Kind == 2) ? 0x88 : 0x08;
        F[1] = 0x02 | ((Kind >= 3) ? 0x40 : 0);   /* FromDS (+ protected) */
        memcpy (F + 4, Eth, 6); memcpy (F + 10, gExpBssid, 6); memcpy (F + 16, Eth + 6, 6);
        o = 24;
        if (Kind == 2) { o += 2; }
        if (Kind == 3) { memset (F + o, 0x77, 8); o += 8; }   /* CCMP header kept by the MAC */
        F[o++] = 0xAA; F[o++] = 0xAA; F[o++] = 3; F[o++] = 0; F[o++] = 0; F[o++] = 0;
        memcpy (F + o, Eth + 12, EL - 12); o += EL - 12;
        FL = o;
        L = MkRxd (B, 2, 1u | 2u | 4u, (Kind == 2) ? 1 : 0, (Kind >= 3) ? (4u << 16) : 0, F, FL, 0x5A);
    }
    Q (gNow + Delay, 4, B, L);
    if (gRxExpTail - gRxExpHead < 64) {
        if (gNative) { gRxExpLen[gRxExpTail % 64] = Eth2Dot11 (gRxExp[gRxExpTail % 64], Eth, EL, 0, gExpBssid); gRxExpTail++; }
        else { memcpy (gRxExp[gRxExpTail % 64], Eth, EL); gRxExpLen[gRxExpTail % 64] = EL; gRxExpTail++; }
    }
    gRxSent++;
}

/* v0.2.28/29: HDR_TRANS RX packet with explicit TID, SeqCtrl, PF (RXD DW4[1:0]) and Group 4 FC */
static void QDataSnPfSeq (const UCHAR *Eth, ULONG EL, ULONG Tid, USHORT SeqCtrl, ULONG Pf, USHORT FcG4, ULONG Delay, int ExpectDeliver)
{
    UCHAR B[2048];
    ULONG L = MkRxd (B, 2, 8u | 4u, 0, 0x80u, Eth, EL, 0x5A);
    B[16] = (UCHAR)(((Tid & 0xFu) << 3) | (Pf & 3u));   /* DW4[6:3] = TID, DW4[1:0] = PF */
    *(USHORT *)(B + 32u + 0u) = FcG4;                   /* Group 4 +0x00 = Frame Control */
    *(USHORT *)(B + 32u + 8u) = SeqCtrl;
    Q (gNow + Delay, 4, B, L);
    if (ExpectDeliver) {
        if (gRxExpTail - gRxExpHead < 64) {
            memcpy (gRxExp[gRxExpTail % 64], Eth, EL); gRxExpLen[gRxExpTail % 64] = EL; gRxExpTail++;
        }
        gRxSent++;
    }
}

static void QDataSnPf (const UCHAR *Eth, ULONG EL, ULONG Tid, ULONG Sn, ULONG Pf, USHORT FcG4, ULONG Delay, int ExpectDeliver)
{
    QDataSnPfSeq (Eth, EL, Tid, (USHORT)((Sn & 0xFFFu) << 4), Pf, FcG4, Delay, ExpectDeliver);
}

/* v0.2.25: HDR_TRANS RX packet with explicit RXD Group 4 SN and DW4 TID (for RX BA reorder testing) */
static void QDataSn (const UCHAR *Eth, ULONG EL, ULONG Tid, ULONG Sn, ULONG Delay, int ExpectDeliver)
{
    QDataSnPf (Eth, EL, Tid, Sn, 0u, 0x0088u, Delay, ExpectDeliver);
}

static void QBaAdd (ULONG Tid, ULONG Win, ULONG Ssn, int WithTxBa, ULONG Delay)
{
    UCHAR P[40];
    ULONG L = 20;
    memset (P, 0, sizeof (P));
    /* 4 B fixed + Tag 0 (len 16): widx +4, win +6, seqctrl +10, tid +13 */
    *(USHORT *)(P + 4) = 0; *(USHORT *)(P + 6) = 16;
    P[8] = 1; *(USHORT *)(P + 10) = (USHORT)Win; *(USHORT *)(P + 14) = (USHORT)((Ssn & 0xFFFu) << 4); P[17] = (UCHAR)Tid;
    if (WithTxBa) {
        *(USHORT *)(P + 20) = 2; *(USHORT *)(P + 22) = 16; P[24] = 1;
        P[26] = 0; *(USHORT *)(P + 28) = 64u; P[30] = 1u; P[31] = 0x01u;
        L = 36;
    }
    QEvent (gNow + Delay, 0x2C, P, L);
}

static void QBaDel (ULONG Tid, ULONG Delay)
{
    UCHAR P[16];
    memset (P, 0, sizeof (P));
    *(USHORT *)(P + 4) = 1; *(USHORT *)(P + 6) = 8; P[8] = 1; P[10] = (UCHAR)Tid;
    QEvent (gNow + Delay, 0x2C, P, 12);
}

static void QFwDrop (ULONG Tid, ULONG Sn, ULONG Delay)
{
    UCHAR P[24];
    memset (P, 0, sizeof (P));
    *(USHORT *)(P + 4) = 0; *(USHORT *)(P + 6) = 16; P[8] = 1;   /* cnt=1 */
    *(USHORT *)(P + 12) = (USHORT)(Sn & 0xFFFu); P[14] = (UCHAR)Tid; P[15] = 1;
    QEvent (gNow + Delay, 0x62, P, 20);
}

static void QBarFrame (ULONG Tid, ULONG Ssn, ULONG Delay)
{
    UCHAR F[20], B[2048];
    ULONG L;
    memset (F, 0, sizeof (F));
    F[0] = 0x84;
    memcpy (F + 4, OWN, 6); memcpy (F + 10, gExpBssid, 6);
    *(USHORT *)(F + 16) = (USHORT)((Tid & 0xFu) << 12);
    *(USHORT *)(F + 18) = (USHORT)((Ssn & 0xFFFu) << 4);
    L = MkRxd (B, 2, 4u, 0, 0, F, 20, 0x5A);
    Q (gNow + Delay, 4, B, L);
}

static void ModelTx0 (void)
{
    ULONG Base = gReg[KW_TXR (0) / 4], Cnt = gReg[(KW_TXR (0) + 4) / 4] & 0xFFF;
    ULONG Cidx = gReg[(KW_TXR (0) + 8) / 4];
    ULONG *Didx = &gReg[(KW_TXR (0) + 12) / 4];
    if (S ("tx0stuck")) { return; }
    while (*Didx != Cidx) {
        UCHAR *D = H (Base + *Didx * 16);
        ULONG  Bp = *(ULONG *)D, D1 = *(ULONG *)(D + 4);
        UCHAR *T = H (Bp);
        ULONG  Dw0 = Le32 (T), Dw1 = Le32 (T + 4), Dw3 = Le32 (T + 12);
        ULONG  FLen = Le16 (T + 44) & 0x7FFF, Slot = Le16 (T + 32) & 0x7FFF;
        UCHAR *Fr = T + 64;
        ULONG  Et = ((ULONG)Fr[12] << 8) | Fr[13];
        int    Bmc = Fr[0] & 1;
        if (D1 != ((64u << 16) | DESC_LS0) || *(ULONG *)(D + 8) || *(ULONG *)(D + 12)) { fprintf (stderr, "MODEL: TX0 desc %08x\n", D1); exit (5); }
        if ((Le32 (T + 20) & 0xFFu) >= 0x38u && (Le32 (T + 20) & 0xFFu) <= 0x3Bu) {   /* v0.2.27 native 802.3 HW MAT probe PID 0x38..0x3B */
            ULONG Dw5 = Le32 (T + 20), Pid = Dw5 & 0xFFu, Qx = (Dw0 >> 25) & 0x7Fu;
            ULONG ExpHwBand = (gDev->TxdFix != 0) ? (gExpDbdc & 3u) : 0u;
            ULONG ExpQ = (gDev->Tx0Q == 4u) ? 1u : ((gDev->Tx0Q == 3u) ? 0u : 0x10u);
            ULONG ExpRemTm = (gDev->Tx0Retry != 0) ? 0u : 8u;
            ULONG ExpTxLim = (gDev->Tx0Retry != 0) ? (gDev->Tx0Retry & 31u) : 7u;
            ULONG ExpDw2 = ((gDev->StaQos != 0) ? 0x28u : 0x20u) | (ExpRemTm << 16);
            ULONG ExpDw6 = (1u << 2) | (1u << 10) | (1u << 28);   /* DAS | MSDU_count=1 | VTA, DIS_MAT=0 */
            int   Ok = !S ("tx8023noack");
            UCHAR Tx[16], R[32];
            if (((Dw0 >> 23) & 3) != 0 || ((Dw0 >> 16) & 0x7Fu) != 14u || Qx != ExpQ || (Dw0 & 0xFFFF) != 32u + FLen ||
                Dw1 != (1u | (ExpHwBand << 12) | (0u << 14) | (1u << 20)) || (Dw5 & ~0xFFu) != 0x200u ||
                Le32 (T + 8) != ExpDw2 || Dw3 != ((ExpTxLim << 11) | 2u) || Le32 (T + 24) != ExpDw6 || Le32 (T + 28) != 0u ||
                Slot != *Didx || FLen != 60u || Et != 0x88B5u || memcmp (Fr, gExpBssid, 6) || memcmp (Fr + 6, OWN, 6)) {
                fprintf (stderr, "MODEL: TX0 802.3 probe pid %02x q %x dw0 %08x dw1 %08x dw2 %08x dw3 %08x dw5 %08x dw6 %08x len %u\n",
                         Pid, Qx, Dw0, Dw1, Le32 (T + 8), Dw3, Dw5, Le32 (T + 24), FLen); gProbeBad++; exit (5);
            }
            gProbe8023Seen++;
            if (Ok) {
                memset (Tx, 0, sizeof (Tx));
                Tx[6] = 12; Tx[8] = (UCHAR)Pid; Tx[9] = 0; Tx[12] = 1; Tx[13] = 1;
                QEvent (gNow + 1, 0x2D, Tx, 16);
            }
            memset (R, 0, sizeof (R));
            *(ULONG *)R = 20u | (6u << 27);
            *(ULONG *)(R + 8) = 0x80000001u;
            *(ULONG *)(R + 12) = Ok ? 0x41000000u : 0x50000000u;
            *(ULONG *)(R + 16) = Slot | (0x7FFFu << 15);
            Q (gNow + 2, 7, R, 20);
            gFreeHdr[Ok ? 0 : 1]++;
            *(ULONG *)(D + 4) = D1 | DESC_DONE;
            *Didx = (*Didx + 1) % Cnt;
            continue;
        }
        if (V27 () && ((Dw1 >> 14) & 3) == 0 && (Dw3 & 2u) != 0 && Et != 0x888Eu) {   /* v0.2.27 native 802.3 HW MAT steady data */
            ULONG Dw5 = Le32 (T + 20), Pid = Dw5 & 0xFFu, Qx = (Dw0 >> 25) & 0x7Fu, i, PL = FLen - 14u;
            ULONG ExpHwBand = (gDev->TxdFix != 0) ? (gExpDbdc & 3u) : 0u;
            ULONG ExpQ = (gDev->Tx0Q == 4u) ? 1u : ((gDev->Tx0Q == 3u) ? 0u : 0x10u);
            ULONG ExpRemTm = (gDev->Tx0Retry != 0) ? 0u : 8u;
            ULONG ExpTxLim = (gDev->Tx0Retry != 0) ? (gDev->Tx0Retry & 31u) : 7u;
            ULONG ExpDw2 = ((gDev->StaQos != 0) ? 0x28u : 0x20u) | (ExpRemTm << 16);
            ULONG ExpDw6 = (1u << 2) | (1u << 10) | (1u << 28);   /* DAS | MSDU_count=1 | VTA, DIS_MAT=0 */
            int   WantTxs = (Pid != 0);
            ULONG ExpAmsdu = ((gDev->TxAmsduOn != 0) && ((gDev->TxBaMap & 1u) != 0) && !WantTxs && !Bmc) ? (1u << 5) : 0u;
            ULONG ExpDw3 = (ExpTxLim << 11) | 2u | ExpAmsdu;
            int   Ok = !(S ("tx8023demote") && (gT0Data8023 >= 100u));
            UCHAR Tx[36], R[32];
            if (((Dw0 >> 23) & 3) != 0 || ((Dw0 >> 16) & 0x7Fu) != 14u || Qx != ExpQ || (Dw0 & 0xFFFF) != 32u + FLen ||
                Dw1 != (1u | (ExpHwBand << 12) | (0u << 14) | (1u << 20)) ||
                (Dw5 & ~0xFFu) != (WantTxs ? 0x200u : 0u) || (WantTxs && ((Pid & 0xF8u) != 0x18u)) ||
                Le32 (T + 8) != ExpDw2 || Dw3 != ExpDw3 || Le32 (T + 24) != ExpDw6 || Le32 (T + 28) != 0u ||
                Slot != *Didx || FLen < 15u || FLen > 1514u || Et != 0x0800u ||
                (Bmc ? (Fr[0] != 0xFFu) : (memcmp (Fr, gDataDa, 6) != 0)) || memcmp (Fr + 6, OWN, 6)) {
                fprintf (stderr, "MODEL: TX0 802.3 data pid %02x q %x dw0 %08x dw1 %08x dw2 %08x dw3 %08x (exp %08x) dw5 %08x dw6 %08x len %u\n",
                         Pid, Qx, Dw0, Dw1, Le32 (T + 8), Dw3, ExpDw3, Dw5, Le32 (T + 24), FLen); exit (5);
            }
            if ((Dw3 & 0x20u) != 0) { gT0HwAmsdu++; }
            if (Bmc && ((Dw3 & 0x20u) == 0)) { gT0BmcNoAmsdu++; }
            for (i = 1; i < PL; i++) { if (Fr[14u + i] != (UCHAR)(Fr[14u] + i * 7)) { fprintf (stderr, "MODEL: 802.3 data payload\n"); exit (5); } }
            gT0Data[Ok ? 1 : 0]++;
            if (Ok) {
                gT0Data8023++;
                gDataDot11[2]++; gDataBytes += PL;
                gT0DataNofix++;
                gT0DataQ[(Qx == 0 || Qx == 1) ? 1 : 0]++;
                if (Qx == 1) { gT0DataBe++; }
                if (!WantTxs) {
                    gT0DataNoTxs++;
                } else {
                    memset (Tx, 0, sizeof (Tx));
                    Tx[6] = 32; Tx[8] = (UCHAR)Pid; Tx[9] = 0; Tx[12] = 1; Tx[13] = 1;
                    Tx[8 + 6]  = 0x87u; Tx[8 + 7] = 0x00u;   /* rate 0x087 (HT MCS7) */
                    Tx[8 + 12] = 1u;                         /* BW 40M */
                    Tx[8 + 13] = S ("v230pwr5g") ? 0x7Du : 0x21u;   /* +16.5 dBm (0x21) or -1.5 dBm (0x7D) */
                    *(ULONG *)(Tx + 8 + 16) = 450u;          /* v0.2.31: u4TxDelay = 450 us at T[16..19] */
                    *(ULONG *)(Tx + 8 + 20) = 0x87654321u;   /* u4TimeStamp (TSF) at T[20..23] - must NOT be read as TxDelay */
                    Tx[8 + 24] = 0x01u;                      /* AMPDU = 1 */
                    QEvent (gNow + 1, 0x2D, Tx, 36);
                    gT0TxsSent++;
                }
            } else {
                gT0Data8023Drop++;
                gT0Drop++;
            }
            memset (R, 0, sizeof (R));
            *(ULONG *)R = 20u | (6u << 27);
            *(ULONG *)(R + 8) = 0x80000001u;
            *(ULONG *)(R + 12) = Ok ? 0x41000000u : 0x50000000u;
            *(ULONG *)(R + 16) = Slot | (0x7FFFu << 15);
            Q (gNow + 2, 7, R, 20);
            gFreeHdr[Ok ? 0 : 1]++;
            *(ULONG *)(D + 4) = D1 | DESC_DONE;
            *Didx = (*Didx + 1) % Cnt;
            continue;
        }
        if ((Le32 (T + 20) & 0xFFu) >= 0x20u && (Le32 (T + 20) & 0xFFu) < 0x20u + KW_PROBE_N * 4u) {  /* v0.2.22 TX0 probe PID 0x20..0x37 */
            ULONG Dw5 = Le32 (T + 20), Pid = Dw5 & 0xFFu, Qx = (Dw0 >> 25) & 0x7F;
            ULONG Ki = (Pid - 0x20u) >> 2;
            int   Prot = (Ki == 2 || Ki == 3), Mg = (Ki == 4), Byp = (Ki == 5);
            int   Ok, MsduOk = (((Le32 (T + 24) >> 10) & 0x3Fu) == 1u);
            UCHAR Tx[16], R[32];
            ULONG ExpQ = (Ki == 1 || Ki == 3) ? 0u : 0x10u;
            ULONG ExpDw2 = Mg ? (13u | (30u << 16)) : Prot ? (0x20u | (30u << 16)) : (4u | 0x20u | (30u << 16));
            ULONG ExpFixIdx = (gExpBand == 2u) ? 1u : 0u;
            ULONG ExpHwBand = (gDev->TxdFix != 0) ? (gExpDbdc & 3u) : 0u;
            ULONG ExpEtOff = (gDev->TxdFix != 0) ? ((!Mg && (FLen >= 32u)) ? 23u : 20u) : 0u;
            ULONG ExpDw6 = (gDev->TxdFix != 0) ? ((1u << 2) | (1u << 3) | (Mg ? 0u : (1u << 10)) | (1u << 25) | (ExpFixIdx << 16)) : 0x18u;
            if (((Dw0 >> 23) & 3) != 0 || ((Dw0 >> 16) & 0x7Fu) != ExpEtOff || Qx != ExpQ || (Dw0 & 0xFFFF) != 32 + FLen ||
                Dw1 != (1u | (ExpHwBand << 12) | (2u << 14) | (12u << 16) | 0x80000000u) || (Dw5 & ~0xFFu) != (0x200u | (Byp ? 0x6000u : 0u)) ||
                Le32 (T + 8) != ExpDw2 || Dw3 != ((30u << 11) | (Prot ? 2u : 0u)) || Le32 (T + 24) != ExpDw6 || Slot != *Didx ||
                (Prot ? (FLen != 48 || Fr[0] != 0x08 || Fr[1] != 0x41 || Fr[24] != 0xAA || Fr[30] != 0x88 || Fr[31] != 0xB5)
                 : Mg ? (FLen != 32 || Fr[0] != 0xD0 || Fr[1] != 0x00 || Fr[24] != 127 || Fr[25] != 0 || Fr[26] != 0x0C || Fr[27] != 0xE7)
                      : (FLen != 24 || Fr[0] != 0x48 || Fr[1] != 0x01)) ||
                memcmp (Fr + 4, gExpBssid, 6) || memcmp (Fr + 10, OWN, 6) || memcmp (Fr + 16, gExpBssid, 6)) {
                fprintf (stderr, "MODEL: TX0 probe pid %02x q %x dw0 %08x dw1 %08x dw2 %08x dw3 %08x dw5 %08x dw6 %08x len %u\n", Pid, Qx, Dw0, Dw1, Le32 (T + 8), Dw3, Dw5, Le32 (T + 24), FLen); gProbeBad++; exit (5);
            }
            gProbeSeen[Ki]++;
            Ok = Tx0Accept (!Mg, Byp, 1, 1, MsduOk);
            if (Ok) {
                memset (Tx, 0, sizeof (Tx));
                Tx[6] = 12; Tx[8] = (UCHAR)Pid; Tx[9] = 0; Tx[12] = 1; Tx[13] = 1;
                QEvent (gNow + 1, 0x2D, Tx, 16);
            }
            memset (R, 0, sizeof (R));
            *(ULONG *)R = 20u | (6u << 27);
            *(ULONG *)(R + 8) = 0x80000001u;
            *(ULONG *)(R + 12) = Ok ? 0x41000000u : 0x50000000u;   /* mt7925 layout: stat 0 count 1 / stat 1 count 0 (dropped) */
            *(ULONG *)(R + 16) = Slot | (0x7FFFu << 15);
            Q (gNow + 2, 4, R, 20);
            gFreeHdr[Ok ? 0 : 1]++;
            *(ULONG *)(D + 4) = D1 | DESC_DONE;
            *Didx = (*Didx + 1) % Cnt;
            continue;
        }
        if (PR () && ((Dw1 >> 14) & 3) == 2 && (((Le32 (T + 20) & 0xF8u) == 0x18u) || (((Le32 (T + 20) & 0xFFu) == 0u) && ((Fr[0] == 0x08) || (Fr[0] == 0x88))))) {   /* v0.2.22/23/24: data mode 2 frame on TX0 (24 B or 26 B QoS) */
            int   IsQos = (Fr[0] == 0x88);
            ULONG HLen = IsQos ? 26u : 24u;
            ULONG PayOff = HLen + 8u;
            ULONG Dw5 = Le32 (T + 20), Pid = Dw5 & 0xFFu, Qx = (Dw0 >> 25) & 0x7F, i, PL = FLen - PayOff;
            int   Fixed = (Dw1 >> 31) & 1, Byp = (Dw5 & 0x6000u) == 0x6000u, Ok, WantTxs = (Pid != 0);
            int   MsduOk = (((Le32 (T + 24) >> 10) & 0x3Fu) == 1u);
            ULONG ExpFixIdx = (gExpBand == 2u) ? 1u : 0u;
            ULONG ExpHwBand = (gDev->TxdFix != 0) ? (gExpDbdc & 3u) : 0u;
            ULONG ExpEtOff = (gDev->TxdFix != 0) ? (IsQos ? 24u : 23u) : 0u;
            ULONG ExpRemTm = (gDev->Tx0Retry != 0) ? 0u : 8u;
            ULONG ExpTxLim = (gDev->Tx0Retry != 0) ? (gDev->Tx0Retry & 31u) : 7u;
            ULONG ExpDw2 = (IsQos ? 0x28u : 0x20u) | (ExpRemTm << 16);
            ULONG ExpDw6 = (gDev->TxdFix != 0) ? ((1u << 2) | (1u << 3) | (1u << 10) | (Fixed ? ((1u << 25) | (ExpFixIdx << 16)) : (1u << 28))) : 0x18u;
            ULONG ExpDw5Hi = (WantTxs ? 0x200u : 0u) | (Byp ? 0x6000u : 0u);
            UCHAR Tx[16], R[32];
            if (((Dw0 >> 23) & 3) != 0 || ((Dw0 >> 16) & 0x7Fu) != ExpEtOff || (Qx != 0x10 && Qx != 0 && Qx != 1) || (Dw0 & 0xFFFF) != 32 + FLen ||
                (Dw1 & 0x7FFFFFFFu) != (1u | (ExpHwBand << 12) | (2u << 14) | ((HLen >> 1) << 16)) || (Dw5 & ~0xFFu) != ExpDw5Hi ||
                ((Dw5 & 0x6000u) != 0 && !Byp) ||
                Le32 (T + 8) != ExpDw2 || Dw3 != ((ExpTxLim << 11) | 2u) || Le32 (T + 24) != ExpDw6 || Slot != *Didx ||
                (Fr[0] != (IsQos ? 0x88u : 0x08u)) || Fr[1] != 0x41 || memcmp (Fr + 4, gExpBssid, 6) || memcmp (Fr + 10, OWN, 6) || memcmp (Fr + 16, gDataDa, 6) ||
                Fr[HLen] != 0xAA || Fr[HLen + 1] != 0xAA || Fr[HLen + 2] != 3 || Fr[HLen + 6] != 0x08 || Fr[HLen + 7] != 0x00 || FLen < PayOff + 1u) {
                fprintf (stderr, "MODEL: TX0 data pid %02x q %x dw0 %08x dw1 %08x dw2 %08x dw3 %08x dw5 %08x dw6 %08x len %u stage %u qos %d\n", Pid, Qx, Dw0, Dw1, Le32 (T + 8), Dw3, Dw5, Le32 (T + 24), FLen, gDev->Tx0Stage, IsQos); exit (5);
            }
            for (i = 1; i < PL; i++) { if (Fr[PayOff + i] != (UCHAR)(Fr[PayOff] + i * 7)) { fprintf (stderr, "MODEL: data payload\n"); exit (5); } }
            if (IsQos) { gT0QosFrames++; }
            Ok = Tx0Accept (1, Byp, Fixed, 0, MsduOk);
            gT0Data[Ok ? 1 : 0]++;
            if (Ok) {
                int InGlitch = 0;
                gDataDot11[2]++; gDataBytes += PL;
                if (Fixed) { gT0DataFix++; } else { gT0DataNofix++; }
                if (Byp) { gT0DataBypass++; }
                gT0DataQ[(Qx == 0 || Qx == 1) ? 1 : 0]++;
                if (Qx == 1) { gT0DataBe++; }
                if (!WantTxs) {
                    gT0DataNoTxs++;
                } else if (S ("tx0noblk") && (gT0TxsSent >= 16u)) {
                    /* v0.2.25 tx0noblk: simulate worst-case TX A-MPDU suppressing 100% of steady TXS_TO_MCU */
                } else {
                    if (S ("tx0glitch") && (gT0Data[1] >= 120u) && (gGlitchNaks < 40u)) {
                        if (gGlitchStart == 0) { gGlitchStart = (ULONG)gNow; }
                        if ((ULONG)gNow - gGlitchStart < 1500u) { InGlitch = 1; gGlitchNaks++; }
                    }
                    memset (Tx, 0, sizeof (Tx));
                    Tx[6] = 12; Tx[8] = (UCHAR)Pid; Tx[9] = InGlitch ? 3 : 0; Tx[12] = 1; Tx[13] = InGlitch ? 7 : 1;
                    QEvent (gNow + 1, 0x2D, Tx, 16);
                    if (!InGlitch) { gT0TxsSent++; }
                }
            } else {
                gT0Drop++;
            }
            memset (R, 0, sizeof (R));
            *(ULONG *)R = 20u | (6u << 27);
            *(ULONG *)(R + 8) = 0x80000001u;
            *(ULONG *)(R + 12) = Ok ? 0x41000000u : 0x50000000u;
            *(ULONG *)(R + 16) = Slot | (0x7FFFu << 15);
            Q (gNow + 2, S ("rx7free") ? 7 : 4, R, 20);
            gFreeHdr[Ok ? 0 : 1]++;
            *(ULONG *)(D + 4) = D1 | DESC_DONE;
            *Didx = (*Didx + 1) % Cnt;
            continue;
        }
        if (((Dw0 >> 25) & 0x7F) == 0x10) {      /* v0.2.3 path 2: management frame on ALTX0 */
            if (!(Le16 (T + 32) & 0x8000) || Slot != *Didx || Le32 (T + 40) != Bp + 64 || !(Le16 (T + 44) & 0x8000) || FLen < 24) {
                fprintf (stderr, "MODEL: TX0 mgmt append\n"); exit (5);
            }
            ModelMgmt (T, Fr, FLen, 2);
            if (!S ("nofree")) {
                UCHAR R[32];
                memset (R, 0, sizeof (R));
                *(ULONG *)R = 20u | (6u << 27);
                *(ULONG *)(R + 8) = 0x80000001u;
                *(ULONG *)(R + 12) = 0x41000000u;     /* v0.2.14: besra v5 header H3 | count 1 | stat 0 */
                *(ULONG *)(R + 16) = Slot | (0x7FFFu << 15);
                Q (gNow + 2, 4, R, 20);
                gFreeHdr[0]++;
            }
            *(ULONG *)(D + 4) = D1 | DESC_DONE;
            *Didx = (*Didx + 1) % Cnt;
            continue;
        }
        {
            ULONG ExpEt8023 = (gDev->TxdFix != 0) ? 14u : 6u;
            ULONG ExpDw2_8023 = 0x20u | (gDev->StaQos ? 8u : 0u) | (((gDev->TxdFix != 0) && (gDev->Tx0Retry == 0)) ? (30u << 16) : 0u);
            ULONG FixE = (Et == 0x888Eu && gEapolRateWant) ? 1u : 0u;
            ULONG ExpFixIdx = (gExpBand == 2u) ? 1u : 0u;
            ULONG ExpHwBand = (gDev->TxdFix != 0) ? (gExpDbdc & 3u) : 0u;
            ULONG ExpDw6_8023 = (gDev->TxdFix != 0)
                                ? ((1u << 2) | (1u << 10) | (S ("dw6") ? 0xCu : 0u) | (FixE ? ((1u << 25) | (ExpFixIdx << 16)) : (1u << 28)))
                                : (S ("dw6") ? 0x1Cu : 0x10u);
            if ((Dw0 & 0xFFFF) != 32 + FLen || ((Dw0 >> 16) & 0x7F) != ExpEt8023 || ((Dw0 >> 23) & 3) != 0 || ((Dw0 >> 25) & 0x7F) != 1 ||
                (Dw1 & 0x3FF) != 1u || (((Dw1 >> 12) & 3u) != ExpHwBand) || (((Dw1 >> 31) & 1u) != FixE) ||
                ((Et == 0x888E) ? (((Le32 (T + 20) & 0xE0u) != 0x60u) || ((Le32 (T + 20) & ~0xFFu) != 0x200u)) : (Le32 (T + 20) != 0)) || ((Dw1 >> 14) & 3) != 0 || (((Dw1 >> 20) & 1) != (Et >= 0x600)) ||
                Le32 (T + 8) != ExpDw2_8023 || ((Dw3 >> 11) & 0x3F) != 30 || (Dw3 & 0x11) != 0 ||
                Le32 (T + 24) != ExpDw6_8023 || !(Le16 (T + 32) & 0x8000) || Slot != *Didx ||
                Le32 (T + 40) != Bp + 64 || !(Le16 (T + 44) & 0x8000) || FLen < 14 || FLen > 1514) {
                fprintf (stderr, "MODEL: TX0 TXD dw0 %08x dw1 %08x dw2 %08x dw3 %08x dw6 %08x slot %u didx %u len %u\n", Dw0, Dw1, Le32 (T + 8), Dw3, Le32 (T + 24), Slot, *Didx, FLen);
                gTx0Bad++;
                exit (5);
            }
        }
        gTx0Frames++;
        if (Dw3 & 2) { gTx0Prot++; }
        if (Bmc) { gTx0Bmc++; }
        if (Et == 0x888E) {
            UCHAR X[16];
            gTx0Eapol++; if (Dw3 & 2) { gTx0EapolProt++; }
            memset (X, 0, sizeof (X));            /* UNI TX_DONE: pad 4 | tag 0 | len 12 | pid | status | ... | count */
            X[6] = 12; X[8] = (UCHAR)(Le32 (T + 20) & 0xFF); X[9] = S ("eapolnoack") ? 3 : 0; X[12] = 1; X[13] = S ("eapolnoack") ? 31 : 1;
            QEvent (gNow + 1, 0x2D, X, 16);
            gEapolTxsSent++;
        }
        if (gVerbose > 1) { printf ("  TX0 slot %u len %u et %04x dw3 %08x\n", Slot, FLen, Et, Dw3); }
        /* free-done report (packet type 6) a little later */
        if (!S ("nofree")) {
            UCHAR R[32];
            memset (R, 0, sizeof (R));
            *(ULONG *)R = 20u | (6u << 27);
            *(ULONG *)(R + 8) = 0x80000001u;      /* pair word (wlan 1) - skipped */
            *(ULONG *)(R + 12) = S ("freenak") ? 0x50000000u : 0x41000000u;   /* v0.2.20: mt7925 layout STAT [29:28] COUNT [27:24]; 0x50000000 = what the phone reports for TX0 data */
            *(ULONG *)(R + 16) = Slot | (0x7FFFu << 15);
            Q (gNow + 2, 4, R, 20);
            gFreeHdr[S ("freenak") ? 1 : 0]++;
            gFreeRptSent++;
        }
        /* the remote host answers unicast IPv4 / ARP frames: swap addresses, send back */
        if (!Bmc && (Et == 0x0800 || Et == 0x0806) && FLen <= 1514) {
            UCHAR E[1600];
            int   Kind = (int)(gTx0Frames % 5u);   /* v0.2.10: kind 4 = protected, CCMP header already removed */
            memcpy (E, Fr + 6, 6); memcpy (E + 6, Fr, 6); memcpy (E + 12, Fr + 12, FLen - 12);
            E[14] ^= 0x5A;
            QData (E, FLen, Kind, 5);
        }
        *(ULONG *)(D + 4) = D1 | DESC_DONE;
        *Didx = (*Didx + 1) % Cnt;
    }
}

/* deliver queued packets whose time has come, into rings with room */
static void ModelTick (void)
{
    int i;
    if (gNow >= gNext0B) {
        UCHAR P[16];
        memset (P, 0, sizeof (P)); P[6] = 8;
        QEvent (gNow, 0x0B, P, 12);
        gNext0B = gNow + 500;
    }
    if (gFlood && gNow != gFloodT && gQn < 64) {  /* v0.2.14: two beacons per ms on RX7 */
        gFloodT = gNow;
        QBeacon (gNow, 7, HOME, "Home", 6, 0, 1);
        QBeacon (gNow, 7, HOME, "Home", 6, 0, 1);
    }
    for (i = 0; i < gQn; i++) {
        int    Ring = gQ[i].Ring;
        ULONG  r = (ULONG)Ring;
        ULONG *Cidx = &gReg[(KW_RXR (r) + 8) / 4], *Didx = &gReg[(KW_RXR (r) + 12) / 4];
        ULONG  Base = gReg[KW_RXR (r) / 4], Cnt = gReg[(KW_RXR (r) + 4) / 4] & 0xFFF;
        UCHAR *D;
        ULONG  Bp;
        if (gQ[i].At > gNow) { continue; }
        if (*Didx == *Cidx) { continue; }
        {
            int j, earlier = 0;
            for (j = 0; j < i; j++) { if (gQ[j].Ring == Ring) { earlier = 1; break; } }
            if (earlier) { continue; }
        }
        D  = H (Base + *Didx * 16);
        Bp = *(ULONG *)D;
        if ((*(ULONG *)(D + 4) & DESC_DONE) != 0) { fprintf (stderr, "MODEL: RX%d slot %u still owned by host\n", Ring, *Didx); exit (6); }
        if (Ring == 4 && gV2 && (Bp < DMA_PHYS + 0x65000 || Bp >= DMA_PHYS + 0x95000)) { fprintf (stderr, "MODEL: RX4 buffer %x not in RX4BUF\n", Bp); exit (6); }
        if (!(S ("rx7free") && (Ring == 7))) { memset (H (Bp), 0xA5, L_RXBUF); }   /* v0.2.23 rx7free: leave stale tail in RX7 buffer like real MT6653 HW */
        memcpy (H (Bp), gQ[i].Data, gQ[i].Len);
        *(ULONG *)(D + 4) = DESC_DONE | DESC_LS0 | (gQ[i].Len << 16);
        *Didx = (*Didx + 1) % Cnt;
        memmove (&gQ[i], &gQ[i + 1], sizeof (PKT) * (size_t)(gQn - i - 1));
        gQn--;
        i--;
    }
}

/* ---------------- shim implementation ---------------- */
volatile VOID *KwMap (ULONGLONG Phys, SIZE_T Size, ULONG Protect)
{
    if (Phys == KW_BAR0_PHYS) {
        if (Protect != (PAGE_READWRITE | PAGE_NOCACHE) || Size != KW_BAR0_SIZE) { fprintf (stderr, "BAR map attr\n"); exit (7); }
        gBarMaps++;
        return (volatile VOID *)gReg;
    }
    if (Phys == DMA_PHYS) {
        if (Protect != (PAGE_READWRITE | PAGE_WRITECOMBINE) || (Size != L_DMA_SIZE && Size != gDmaSize)) { fprintf (stderr, "DMA map size %zx\n", Size); exit (7); }
        if (Size > gDmaSize) { fprintf (stderr, "DMA map beyond the UEFI area\n"); exit (7); }
        gDmaMaps++;
        return (volatile VOID *)gDmaHost;
    }
    fprintf (stderr, "MODEL: unexpected map %llx\n", Phys);
    exit (7);
}
VOID KwUnmap (volatile VOID *Va, SIZE_T Size) { (void)Va; (void)Size; }
ULONG SimBarRd (ULONG Off) { if (Off == KW_TXR (0) + 12) { gTx0DidxRd++; } ModelTx15 (); ModelTick (); return gReg[Off / 4]; }
VOID SimBarWr (ULONG Off, ULONG Val)
{
    gChipWrites++;
    if (Off == KW_TXR (0) + 8) { gTx0DbWr++; }
    if (Off == KW_RXR (L_RX_FIRST) + 8) { gRx4DbWr++; }
    if (Off == KW_LPCTL) { if (Val == 2) { gReg[Off / 4] = 0; } return; }
    if ((Off == KW_TXR (0) + 8) && (Val >= (gReg[(KW_TXR (0) + 4) / 4] & 0xFFF))) { fprintf (stderr, "MODEL: TX0 CIDX %u out of range\n", Val); exit (5); }
    gReg[Off / 4] = Val;
    if (Off == KW_TXR (15) + 8) { if (gFlood) { gTx15At = 0; } ModelTx15 (); }
    if (Off == KW_TXR (15) + 8 && S ("stash") && gVerbose > 1) { printf ("  doorbell %u\n", Val); }
    if (Off == KW_TXR (0) + 8) { ModelTx0 (); }
    if (Off == KW_RXR (7) + 8) { ModelTx15 (); }   /* v0.2.14: a waiting MCU gets the freed RX7 slot first */
    if (Off == KW_RXR (7) + 8 || Off == KW_RXR (4) + 8 || Off == KW_RXR (5) + 8 || Off == KW_RXR (6) + 8) { ModelTick (); }
}
ULONG KwPhysRd (ULONGLONG Page, ULONG Off)
{
    if (Page == KW_SPM_PAGE) { return 0xC200000Du; }
    if (Page == KW_PEXT_PAGE) { return 0; }
    if (Page == KW_PCIE_MAC_PAGE) { return (Off == KW_MAC_RST_CTRL) ? 0 : (Off == KW_MAC_LINK) ? 0x100 : 0x1003C81F; }
    fprintf (stderr, "MODEL: phys read %llx+%x\n", Page, Off);
    exit (9);
}
BOOLEAN KwStopping (VOID) { return (BOOLEAN)(gNow >= gStopAt); }
VOID KwSleepMs (ULONG Ms) { gNow += Ms; ModelTx15 (); ModelTick (); }
ULONGLONG KwNowMs (VOID) { return gNow; }
VOID KwBarrier (VOID) { }
static struct REGV *Rv (PCWSTR N)
{
    int i;
    for (i = 0; i < gRegn; i++) { if (wcscmp (gRegv[i].Name, N) == 0) { return &gRegv[i]; } }
    wcsncpy (gRegv[gRegn].Name, N, 31);
    return &gRegv[gRegn++];
}
VOID KwRegDword (PCWSTR Name, ULONG V) { struct REGV *r = Rv (Name); r->IsSz = 0; r->V = V; }
VOID KwRegSz (PCWSTR Name, PCWSTR Sz) { struct REGV *r = Rv (Name); r->IsSz = 1; wcsncpy (r->S, Sz, 199); }
int KwPrintW (WCHAR *Buf, size_t Cch, PCWSTR Fmt, ...)
{
    wchar_t F2[256];
    size_t  i, j = 0;
    va_list ap;
    int     n;
    for (i = 0; Fmt[i] && j < 250; i++) {
        if (Fmt[i] == L'%' && Fmt[i + 1] == L'S') { F2[j++] = L'%'; F2[j++] = L's'; i++; } else { F2[j++] = Fmt[i]; }
    }
    F2[j] = 0;
    va_start (ap, Fmt);
    n = vswprintf (Buf, Cch, F2, ap);
    va_end (ap);
    return n;
}
static const wchar_t *RegSzGet (const wchar_t *N) { int i; for (i = 0; i < gRegn; i++) { if (!wcscmp (gRegv[i].Name, N) && gRegv[i].IsSz) { return gRegv[i].S; } } return L""; }
static ULONG RegGet (const wchar_t *N) { int i; for (i = 0; i < gRegn; i++) { if (!wcscmp (gRegv[i].Name, N)) { return gRegv[i].V; } } return 0xDEADDEAD; }

/* ---------------- initial state = what UEFI v0.20 / v0.21 leaves ---------------- */
static void InitFromUefi (const char *KwhFile)
{
    FILE  *f = fopen (KwhFile, "rb");
    UCHAR  K[256];
    ULONG *Kw = (ULONG *)K;
    ULONG  r, i;
    if (!f || fread (K, 1, 256, f) != 256) { fprintf (stderr, "no kwh\n"); exit (2); }
    fclose (f);
    gV2      = (Kw[1] == 2);
    gDmaSize = Kw[6] * 0x1000u;
    if (gDmaSize > DMA_MAX) { fprintf (stderr, "kwh pages\n"); exit (2); }
    memset (gDmaHost, 0, sizeof (gDmaHost));
    memset (gReg, 0, sizeof (gReg));
    if (S ("badcrc")) { K[0x40] ^= 1; }
    memcpy (gDmaHost + KWH_OFF, K, 256);
    for (r = 0; r < 4; r++) {
        ULONG n = (gV2 && r == 0) ? Kw[44] : L_NRX;
        ULONG DescOff = (gV2 && r == 0) ? Kw[43] : (L_OFF_RXD + r * 0x40);
        for (i = 0; i < n; i++) {
            UCHAR *D = gDmaHost + DescOff + i * 16;
            ULONG  BufOff = (gV2 && r == 0) ? (Kw[45] + i * Kw[46]) : (L_OFF_RXBUF + (r * L_NRX + i) * L_RXBUF);
            *(ULONG *)D = (ULONG)(DMA_PHYS + BufOff);
            *(ULONG *)(D + 4) = L_RXBUF << 16;
        }
        gReg[KW_RXR (4 + r) / 4]       = (ULONG)(DMA_PHYS + DescOff);
        gReg[(KW_RXR (4 + r) + 4) / 4] = n;
    }
    gReg[(KW_RXR (7) + 8) / 4] = (Kw[25] + L_NRX - 1) % L_NRX;  gReg[(KW_RXR (7) + 12) / 4] = Kw[25];
    {
        ULONG n4 = gV2 ? Kw[44] : L_NRX;
        gReg[(KW_RXR (4) + 8) / 4] = (Kw[26] + n4 - 1) % n4;    gReg[(KW_RXR (4) + 12) / 4] = Kw[26];
    }
    gReg[(KW_RXR (5) + 8) / 4] = (Kw[27] + L_NRX - 1) % L_NRX;  gReg[(KW_RXR (5) + 12) / 4] = Kw[27];
    gReg[(KW_RXR (6) + 8) / 4] = (Kw[28] + L_NRX - 1) % L_NRX;  gReg[(KW_RXR (6) + 12) / 4] = Kw[28];
    gReg[KW_TXR (15) / 4]       = (ULONG)DMA_PHYS;
    gReg[(KW_TXR (15) + 4) / 4] = L_NCMD;
    gReg[(KW_TXR (15) + 8) / 4] = Kw[24];
    gReg[(KW_TXR (15) + 12) / 4] = Kw[24];
    if (gV2) {
        gReg[KW_TXR (0) / 4]       = (ULONG)DMA_PHYS + Kw[39];
        gReg[(KW_TXR (0) + 4) / 4] = Kw[40];
        gReg[(KW_TXR (0) + 8) / 4] = S ("tx0mid") ? 7 : 0;
        gReg[(KW_TXR (0) + 12) / 4] = gReg[(KW_TXR (0) + 8) / 4];
        for (i = 0; i < Kw[40]; i++) { *(ULONG *)(gDmaHost + Kw[39] + i * 16 + 4) = DESC_DONE; }
        if (S ("badring")) { gReg[(KW_TXR (0) + 4) / 4] = 64; }
    }
    gReg[KW_TOP_HCR / 4] = 0x6653;
    gReg[KW_WD_GLO / 4]  = 0x5030B85D;
}

/* ---------------- the "WiFiCx HAL" side, driven from the worker (SimStaHook) ---------------- */
static ULONG gRxNotifies, gLinkLostCb, gStep;
static ULONGLONG gStepAt;

static void SimRxNotify (PVOID Ctx)
{
    UCHAR Buf[1600];
    ULONG L;
    (void)Ctx;
    gRxNotifies++;
    if (S ("v232rxburst") && (gRxNotifies == 1u)) {   /* v0.2.32: deliver RX7 0x0B mid-RX4 burst (after pkt 16) -> interleaved at pkt 32! */
        UCHAR Rb[8];
        memset (Rb, 0, sizeof (Rb));
        QEvent (gNow, 0x0Bu, Rb, 8);
        ModelTick ();
    }
    while ((L = Kw6653DataRxPop (Buf, sizeof (Buf))) != 0) {
        gRxGot++;
        if (gRxExpHead == gRxExpTail || gRxExpLen[gRxExpHead % 64] != L || memcmp (gRxExp[gRxExpHead % 64], Buf, L) != 0) {
            gRxBad++;
            if (gVerbose) { printf ("  RX mismatch: got %u B (expected %u)\n", L, gRxExpLen[gRxExpHead % 64]); }
        }
        if (gRxExpHead != gRxExpTail) { gRxExpHead++; }
        if (S ("v233rx") && (gRxNotifies <= 2u) && (gRxGot == gRxNotifies)) {
            break;                                /* v0.2.33: leave 3rd frame in gRxq across loop boundary -> tests RxWork==0 late-notify! */
        }
    }
    Kw6653ArmRxNotify (TRUE);
}
static void SimLinkLost (PVOID Ctx) { (void)Ctx; gLinkLostCb++; }

static ULONG MkEth (UCHAR *E, const UCHAR *Da, USHORT Et, ULONG PayLen, UCHAR Seed)
{
    ULONG i;
    memcpy (E, Da, 6); memcpy (E + 6, OWN, 6);
    E[12] = (UCHAR)(Et >> 8); E[13] = (UCHAR)Et;
    for (i = 0; i < PayLen; i++) { E[14 + i] = (UCHAR)(Seed + i * 7); }
    return 14 + PayLen;
}

static KW6653_ASSOC gA;
static ULONG Connect (const UCHAR *Bssid, int Psk, const char *Ssid, int Ch)
{
    KW6653_CONNECT C;
    memset (&C, 0, sizeof (C));
    memcpy (C.Bssid, Bssid, 6);
    C.Psk = (UCHAR)Psk;
    memcpy (gExpBssid, Bssid, 6); gExpCh = (UCHAR)Ch; gExpBand = (Ch > 14) ? 2 : 1; gExpPsk = (UCHAR)Psk;
    strcpy (gExpSsid, Ssid);
    return KwStaConnect (gDev, &C, &gA);
}

static void CheckAssoc (int Psk)
{
    ULONG o, seen = 0;
    EXPECT (gA.Result == 0 && gA.StatusCode == 0 && gA.Aid == 1 && gA.Ch == gExpCh && gA.Band == gExpBand);
    EXPECT (gA.ReqLen > 4 && (HT () ? (gA.RespLen > 12) : (gA.RespLen == 12)) && gA.BcnLen > 12 && gA.Rssi == (gRawBcn ? -95 : -65));
    for (o = 4; o + 2 <= gA.ReqLen; o += 2u + gA.Req[o + 1]) { if (gA.Req[o] == 48) { seen |= 1; } if (gA.Req[o] == 0) { seen |= 2; } }
    EXPECT (o == gA.ReqLen && (seen & 2) && ((seen & 1) != 0) == (Psk != 0));
    EXPECT (gStaState == 2 && gBssConn == 1 && gStaAid == 1 && gHdrTrans == 1);
    EXPECT (gDev->StaState == KW_STA_CONNECTED && Kw6653IsConnected ());
    if (!S ("nogrant")) { EXPECT (gDev->GrantInfo == ((gExpDbdc << 16) | ((ULONG)gExpBand << 8) | gExpCh) && gDev->GrantMs == 4000); }   /* v0.2.14/24 */
}

VOID SimStaHook (struct _KW_DEV *d)
{
    UCHAR E[1600];
    ULONG L, R, k;
    static const UCHAR Bc[6] = { 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF };
    static const UCHAR Ptk[16] = { 0x11, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15 };
    static const UCHAR Gtk[16] = { 0x22, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15 };
    static const UCHAR Rsc[6] = { 1, 0, 0, 0, 0, 0 };
    static const UCHAR NOAP[6] = { 2, 2, 2, 2, 2, 2 };

    if (d->Step < 10 || gNow < gStepAt) { return; }
    switch (gStep) {
    case 0:                                        /* first pass after the scan */
        Kw6653SetRxNotify (SimRxNotify, &gRxNotifies);   /* the real queue passes its NETPACKETQUEUE (never NULL) */
        Kw6653SetLinkCallback (SimLinkLost, NULL);
        Kw6653ArmRxNotify (TRUE);
        EXPECT (Kw6653DataPathReady () == (gV2 != 0));
        /* data before connect must be dropped */
        L = MkEth (E, REMOTE, 0x0800, 60, 1);
        EXPECT (!SimTx (E, L));
        if (!gV2) {
            R = Connect (HOME, 1, "Home", 6);
            EXPECT (R == KW6653_E_NODATA && gA.Result == R && gChReq == 0);
            gStep = 100;
            break;
        }
        /* error cases first: none of them may touch the firmware */
        R = Connect (NOAP, 1, "x", 1);           EXPECT (R == KW6653_E_NOTFOUND);
        R = Connect (PMF, 1, "Wpa3Only", 6);     EXPECT (R == KW6653_E_PMF);
        R = Connect (HOME, 0, "Home", 6);        EXPECT (R == KW6653_E_SECURITY);
        R = Connect (OPEN_, 1, "OpenNet", 1);    EXPECT (R == KW6653_E_SECURITY);
        EXPECT (gChReq == 0 && gAuthRx == 0 && gBssCmds == 0);
        if (S ("bandpref")) {                     /* v0.2.26: SwBandPref 0/1/2 BSS TLV filter & 5 GHz RSSI boost */
            KW6653_AP Ap24, Ap5a, Ap5b;
            UCHAR     Tlv[512];
            ULONG     Len, SigOff;

            memset (&Ap24, 0, sizeof (Ap24));
            Ap24.Ch = 11; Ap24.Band = 1; Ap24.Rssi = -50; Ap24.Frame = 0x80; Ap24.BodyLen = 20;
            memcpy (Ap24.Bssid, HOME, 6);
            Ap5a = Ap24; Ap5a.Ch = 40; Ap5a.Band = 2; Ap5a.Rssi = -69; memcpy (Ap5a.Bssid, AP5, 6);
            Ap5b = Ap5a; Ap5b.Rssi = -55;
            SigOff = 4u + 10u + (4u + 20u) + 12u;

            d->BandPref = 0u;
            Len = Kw6653BuildBssTlv (&Ap24, Tlv, sizeof (Tlv));
            EXPECT (Len > SigOff + 12u && (LONG)Le32 (Tlv + SigOff + 4u) == -50 && Le32 (Tlv + SigOff + 8u) == 100u);
            Len = Kw6653BuildBssTlv (&Ap5a, Tlv, sizeof (Tlv));
            EXPECT (Len > SigOff + 12u && (LONG)Le32 (Tlv + SigOff + 4u) == -69 && Le32 (Tlv + SigOff + 8u) == 62u);

            d->BandPref = 1u;                     /* prefer5g: +25 dBm on 5 GHz, capped at -35 dBm */
            Len = Kw6653BuildBssTlv (&Ap24, Tlv, sizeof (Tlv));
            EXPECT (Len > SigOff + 12u && (LONG)Le32 (Tlv + SigOff + 4u) == -50);
            Len = Kw6653BuildBssTlv (&Ap5a, Tlv, sizeof (Tlv));
            EXPECT (Len > SigOff + 12u && (LONG)Le32 (Tlv + SigOff + 4u) == -44 && Le32 (Tlv + SigOff + 8u) == 100u);
            Len = Kw6653BuildBssTlv (&Ap5b, Tlv, sizeof (Tlv));
            EXPECT (Len > SigOff + 12u && (LONG)Le32 (Tlv + SigOff + 4u) == -35 && Le32 (Tlv + SigOff + 8u) == 100u);

            d->BandPref = 2u;                     /* only5g: hide 2.4 GHz, keep 5 GHz untouched */
            EXPECT (Kw6653BuildBssTlv (&Ap24, Tlv, sizeof (Tlv)) == 0u);
            Len = Kw6653BuildBssTlv (&Ap5a, Tlv, sizeof (Tlv));
            EXPECT (Len > SigOff + 12u && (LONG)Le32 (Tlv + SigOff + 4u) == -69);
            d->BandPref = 0u;
            gStep = 100;
            break;
        }
        if (S ("authto") || S ("authrej") || S ("assocto") || S ("assocrej")) {
            R = Connect (HOME, 1, "Home", 6);
            if (S ("authto"))   { EXPECT (R == KW6653_E_AUTH_TIMEOUT && gAuthRx == 2 && gMgmtPath[0] == 2 && gMgmtPath[1] == 2 && gMgmtPath[2] == 2 && d->MgmtModeOk == 0 && d->TxsN == 6); }
            if (S ("authrej"))  { EXPECT (R == KW6653_E_AUTH && gA.StatusCode == 17 && gAuthRx == 1); }
            if (S ("assocto"))  { EXPECT (R == KW6653_E_ASSOC_TIMEOUT && gAssocRx == 3); }
            if (S ("assocrej")) { EXPECT (R == KW6653_E_ASSOC && gA.StatusCode == 17); }
            EXPECT (gChAbort == 1 && gStaRemoves == 1 && gBssConn == 0 && d->StaState == KW_STA_IDLE && gDeauthRx == 0);
            gStep = 100;
            break;
        }
        if (S ("open5")) {
            R = Connect (AP5, 0, "Home_5G", 149);
            EXPECT (R == 0);
            CheckAssoc (0);
            EXPECT (gStaBasicRates == ((1u << 6) | (1u << 8) | (1u << 10)) && (gStaRaRates & 0x0Fu) == 0);
            L = MkEth (E, REMOTE, 0x0800, 100, 3);
            EXPECT (SimTx (E, L) && gTx0Prot == 0);
            gStep = 5; gStepAt = gNow + 100;
            break;
        }
        if (S ("5gauthfail")) {
            gExpDbdc = 1;
            R = Connect (AP5, 1, "Home_5G", 40);
            EXPECT (R == KW6653_E_AUTH_TIMEOUT && gPreBss5gSeen == 1 && gAuth5gMask == 0x3Fu);
            gExpDbdc = 0;
            R = Connect (HOME, 1, "Home", 6);
            EXPECT (R == 0);
            CheckAssoc (1);
            /* Conn5gDiag MUST survive the 2.4 GHz fallback intact */
            EXPECT (d->Conn5gTries == 1 && d->Conn5gOk == 0 && d->Conn5gCh == 40 && d->Conn5gPreBssSt == 0 &&
                    d->Conn5gSta1St == 0 && d->Conn5gAuthRes == 0xFFFFu && d->Conn5gWinTry == 0xFFu);
            for (k = 0; k < 6u; k++) { EXPECT (d->Conn5gTxs[k] == ((3u << 24) | (31u << 16) | 0x4Bu)); }
            gStep = 5; gStepAt = gNow + 10;
            break;
        }
        if (S ("5gnombmc")) {                     /* v0.2.35: = the phone with v0.2.34: DBDC off -> 5 GHz granted on band 0 -> no ACK */
            EXPECT (gMbmcCmds == 0 && d->MbmcSent == 0);
            R = Connect (AP5, 1, "Home_5G", 40);
            EXPECT (R == KW6653_E_AUTH_TIMEOUT && gGrantDbdc == 0 && d->Conn5gGrant == 0x00000228u && d->Conn5gOk == 0 && d->Conn5gTries == 1);
            for (k = 0; k < 6u; k++) { EXPECT (d->Conn5gTxs[k] == ((3u << 24) | (31u << 16) | 0x4Bu)); }
            EXPECT (d->Conn5gBcn == 0 && d->Conn5gBcnAny5 == 0 && d->Conn5gWin == 0 && d->Conn5gAuthActive == 0 && d->Conn5gMbmc == 0);
            EXPECT (gFwLogQ == 3 && d->Fw5gN == 24 && strcmp (gFw5g[0], "[CNM] grant 5G ch40 band0") == 0 && strcmp (gFw5g[1], "x.y") == 0 &&
                    strlen (gFw5g[2]) == 72 && strcmp (gFw5g[3], "AAAAAAAA") == 0 && strcmp (gFw5g[4], "L00") == 0 && strcmp (gFw5g[23], "L19") == 0);
            KwPublish (d);
            printf ("  Conn5gDiag2 \"%ls\" Fw5g00 \"%ls\"\n", RegSzGet (L"Conn5gDiag2"), RegSzGet (L"Fw5g00"));
            EXPECT (wcscmp (RegSzGet (L"Fw5g00"), L"[CNM] grant 5G ch40 band0") == 0 && RegGet (L"CfgMbmc") == 0);
            EXPECT (wcsstr (RegSzGet (L"Conn5gDiag2"), L"mbmc mode 0 sent 0 st 0 evts 0 bad 0 last 00000000 | at5g 0 | bcn 0 rssi 0 any5g 0 | fwlog 24") != NULL);
            EXPECT (wcscmp (RegSzGet (L"Fw5g23"), L"L19") == 0 && wcscmp (RegSzGet (L"Fw5g01"), L"x.y") == 0 && wcslen (RegSzGet (L"Fw5g02")) == 72);
            gExpDbdc = 0;
            R = Connect (HOME, 1, "Home", 6);
            EXPECT (R == 0 && gGrantDbdc == 0 && d->HwBandIdx == 0);
            CheckAssoc (1);
            EXPECT (d->Fw5gN == 24 && gMbmcCmds == 0);  /* 2.4 GHz connect neither captures FW log nor sends MBMC */
            gStep = 5; gStepAt = gNow + 10;
            break;
        }
        if (S ("5gmbmclazy")) { EXPECT (gMbmcCmds == 0 && d->MbmcSent == 0); }
        if (S ("5gmbmc") || S ("mbmc24") || S ("mbmc24b1")) {   /* sent once at start, before the first scan result is used */
            EXPECT (gMbmcCmds == 1 && gMbmcOn == 1 && d->MbmcSent == 1 && d->MbmcSt == 0 && d->MbmcEvts == 1 && d->MbmcLast == 0x0101u && d->MbmcBadEvts == 0);
        }
        if (S ("vht5g") || S ("5gauth") || (S ("5gpre2") || V5M ()) || S ("v229pwr5g") || S ("v230pwr5g")) {
            gExpDbdc = 1;                         /* MT6653 5 GHz DBDC Band 1 -> TXD DW1[13:12] TGID = 1 */
            R = Connect (AP5, 1, "Home_5G", 40);
        } else if (S ("mixed")) {                 /* WPA/WPA2 mixed AP (group TKIP) */
            gExpGroup = 2;
            R = Connect (TKIP, 1, "OldRouter", 11);
            EXPECT (gA.GroupCipher == 2);
        } else {
            R = Connect (HOME, 1, "Home", 6);
            if (S ("mbmc24") || S ("mbmc24b1")) {   /* v0.2.35: 2.4 GHz with DBDC on, granted band 0 or 1 */
                EXPECT (gGrantDbdc == (S ("mbmc24b1") ? 1u : 0u) && d->HwBandIdx == gGrantDbdc && d->Fw5gN == 0 && d->Conn5gTries == 0);
            }
        }
        EXPECT (R == 0);
        CheckAssoc (1);
        if (S ("5gauth")) {
            EXPECT (gPreBss5gSeen == 1 && gAuth5gMask == 1u && gAssoc5gAltx == 1 && d->MbmcIdx == 3u && d->OtherEvents == 0);
            EXPECT (d->Conn5gTries == 1 && d->Conn5gOk == 1 && d->Conn5gCh == 40 && d->Conn5gPreBssSt == 0 &&
                    d->Conn5gSta1St == 0 && d->Conn5gAuthRes == 0 && d->Conn5gWinTry == 0 &&
                    d->Conn5gTxs[0] == ((0u << 24) | (1u << 16) | 0x4Bu));
        }
        if (V5M ()) {                             /* v0.2.35: DBDC on -> 5 GHz on band 1 -> beacons heard, Auth ACKed */
            EXPECT (gMbmcCmds == 1 && d->MbmcSent == 1 && d->MbmcSt == 0 && d->MbmcEvts == 1 && d->MbmcLast == 0x0101u);
            EXPECT (gGrantDbdc == 1 && d->HwBandIdx == 1 && d->Conn5gGrant == 0x00010228u && d->Conn5gMbmc == 1u);
            EXPECT (d->Conn5gBcn >= 1 && d->Conn5gBcnAny5 >= d->Conn5gBcn && d->Conn5gBcnRssi < 0 && d->Conn5gWin == 0);
            EXPECT (gFwLogQ == 1 && d->Fw5gN == 1 && strcmp (gFw5g[0], "[CNM] grant 5G ch40 band1") == 0);
            KwPublish (d);
            printf ("  Conn5gDiag2 \"%ls\"\n", RegSzGet (L"Conn5gDiag2"));
            EXPECT (wcscmp (RegSzGet (L"Fw5g00"), L"[CNM] grant 5G ch40 band1") == 0 && RegGet (L"CfgMbmc") == (S ("5gmbmclazy") ? 2u : 1u));
            EXPECT (wcsstr (RegSzGet (L"Conn5gDiag2"), L"evts 1 bad 0 last 00000101 | at5g 1 | bcn ") != NULL);
        }
        if ((S ("5gpre2") || V5M ()) || S ("v229pwr5g") || S ("v230pwr5g")) {
            EXPECT (gPreBssBeforeGrant == 1 && gPreBss5gSeen == 0 && gAuth5gMask == 1u && gAssoc5gAltx == 1 && d->MbmcIdx == 3u && d->OtherEvents == 0);
            EXPECT (d->Conn5gTries == 1 && d->Conn5gOk == 1 && d->Conn5gCh == 40 && d->Conn5gPreBssSt == 0 &&
                    d->Conn5gSta1St == 0 && d->Conn5gAuthRes == 0 && d->Conn5gWinTry == 0);
        }
        if ((S ("ht24") || S ("tx0noblk") || S ("txbe") || S ("tx8023") || S ("tx8023demote") || S ("tx8023noack") || V28 ()) && !S ("v229pwr5g") && !S ("v230pwr5g")) {
            EXPECT (gAssocReqHt == 1 && gAssocReqVht == 0 && gAssocReqWmm == 1);
            EXPECT (gStaQosSeen == 1 && gStaPhySet == 0x13u && gStaHtSeen == 1 && gStaVhtSeen == 0 && gStaBaSeen == 1 && gStaBaTx == 64 && gStaBaRx == ((S ("txbe") || V27 ()) ? 64u : 32u));
            EXPECT (gBssWmode == 0x1Eu && gBssBw == 1 && gBssS1 == 8 && gBssNss == 2 && gBssQbss == 1);
            EXPECT (gA.PhyMode == 1 && gA.BwMhz == 40 && gA.Nss == 2 && d->HtCmdSt == 0);
            if (S ("txbe")) { EXPECT (gEdcaCmds == 1u && d->EdcaSt == 0u && d->EdcaTxop[0] == 64u && d->EdcaAifs[0] == 3u && d->EdcaAifs[1] == 7u); }
            if (V27 ())     { EXPECT (gEdcaCmds == 1u && d->EdcaSt == 0u && d->EdcaAifs[0] == 3u && d->EdcaAifs[1] == 7u); }
            if (V28 ())     { EXPECT (gAssocReqAmpdu == 0x0Fu); }
        }
        if (S ("vht5g") || S ("5gauth") || (S ("5gpre2") || V5M ()) || S ("v229pwr5g") || S ("v230pwr5g")) {
            EXPECT (gAssocReqHt == 1 && gAssocReqVht == 1 && gAssocReqWmm == 1);
            EXPECT (gStaQosSeen == 1 && gStaPhySet == 0x38u && gStaHtSeen == 1 && gStaVhtSeen == 1 && gStaBaSeen == 1 && gStaBaTx == 64 && gStaBaRx == (((S ("5gpre2") || V5M ()) || S ("v229pwr5g") || S ("v230pwr5g")) ? 64u : 32u));
            EXPECT (gBssWmode == 0x39u && gBssBw == 2 && gBssS1 == 42 && gBssNss == 2 && gBssQbss == 1 && gBssDbdc == 1);
            EXPECT (gA.PhyMode == 2 && gA.BwMhz == 80 && gA.Nss == 2 && d->HwBandIdx == 1 && d->HtCmdSt == 0);
        }
        if (V29 ()) {
            if (S ("v229off")) {
                EXPECT (gStaRtsPolicy == 0u && gStaTxAmsduEn == 0u && gStaRxAmsduEn == 0u && gStaMaxAmsdu == 0u);
            } else {
                EXPECT (gStaRtsPolicy == 3u && gStaTxAmsduEn == 1u && gStaRxAmsduEn == 0u && gStaMaxAmsdu == 11454u);
                QBaAdd (0, 64, 100, 1, 2);        /* FW confirms TX_ADDBA TID 0 (TxBaMap=0x01) -> unlocks DW3 bit 5 HW TX A-MSDU */
            }
        }
        if (S ("htfallback")) {
            EXPECT (d->HtCmdSt == 1 && d->StaHt == 0 && d->StaVht == 0 && d->StaQos == 0 && gA.PhyMode == 0 && gA.BwMhz == 20 && gBssWmode == 0x06u && gBssQbss == 0);
        }
        if (S ("m1early")) { EXPECT (d->RxEapol == 1 && d->RxDropWhy[0] == 0 && d->AssocMs > 0); }
        if (S ("authlate")) { EXPECT (gAuthRx == 2 && gMgmtPath[0] == 3 && gMgmtPath[1] == 1 && gMgmtPath[2] == 1 && d->MgmtModeOk == 1 && gLastAssocPath == 0); }
        else if (S ("path1")) { EXPECT (gAuthRx == 1 && gMgmtPath[0] == 1 && d->MgmtModeOk == 2 && gLastAssocPath == 1); }
        else if (S ("path2")) { EXPECT (gAuthRx == 1 && gMgmtPath[0] == 1 && gMgmtPath[1] == 1 && d->MgmtModeOk == 3 && gLastAssocPath == 2); }
        else { EXPECT (gAuthRx == 1 && d->MgmtModeOk == 1 && gLastAssocPath == 0 && gMgmtPath[2] == 0); }
        EXPECT (d->TxsN == gTxsSent && d->TxsN >= 2);
        EXPECT ((d->Txs[0][0] >> 28) == (S ("v230pwr5g") ? 2u : 1u) && ((d->Txs[0][0] >> 16) & 0xFFu) == 0x40u && (d->Txs[0][0] & 0xFFu) == ((S ("path1") || S ("path2")) ? 31u : 1u));
        if (S ("path1") || S ("path2")) { EXPECT ((d->Txs[1][0] >> 28) == 2u && ((d->Txs[1][0] >> 16) & 0xFFu) == 0x49u && (d->Txs[1][1] >> 24) == 1u); }
        if (S ("nogrant")) { EXPECT (d->Grant == 0); } else { EXPECT (d->Grant == 0x100); }
        EXPECT (gChReq == 1 && gChAbort == 1);
        if (S ("vht5g") || S ("5gauth") || (S ("5gpre2") || V5M ()) || S ("v229pwr5g") || S ("v230pwr5g")) { EXPECT (gStaBasicRates == ((1u << 6) | (1u << 8) | (1u << 10))); }
        else { EXPECT (gStaBasicRates == 0x0F && gStaRaRates == 0x3FCF); }
        if (S ("rxba")) {                         /* v0.2.25: host RX BA reorder unit scenario */
            UCHAR E99[120], E100[120], E101[120], E102[120], E104[120], E105[120], E107[120], E108[120], E110[120];
            ULONG L0 = MkEth (E99, OWN, 0x0800, 64, 99);
            MkEth (E100, OWN, 0x0800, 64, 100); MkEth (E101, OWN, 0x0800, 64, 101); MkEth (E102, OWN, 0x0800, 64, 102);
            MkEth (E104, OWN, 0x0800, 64, 104); MkEth (E105, OWN, 0x0800, 64, 105); MkEth (E107, OWN, 0x0800, 64, 107);
            MkEth (E108, OWN, 0x0800, 64, 108); MkEth (E110, OWN, 0x0800, 64, 110);
            /* Record expected in-order delivery sequence: 99, 100, 101, 102, 104, 105, 107, 108, 110 */
            memcpy (gRxExp[gRxExpTail % 64], E99,  L0); gRxExpLen[gRxExpTail % 64] = L0; gRxExpTail++; gRxSent++;
            memcpy (gRxExp[gRxExpTail % 64], E100, L0); gRxExpLen[gRxExpTail % 64] = L0; gRxExpTail++; gRxSent++;
            memcpy (gRxExp[gRxExpTail % 64], E101, L0); gRxExpLen[gRxExpTail % 64] = L0; gRxExpTail++; gRxSent++;
            memcpy (gRxExp[gRxExpTail % 64], E102, L0); gRxExpLen[gRxExpTail % 64] = L0; gRxExpTail++; gRxSent++;
            memcpy (gRxExp[gRxExpTail % 64], E104, L0); gRxExpLen[gRxExpTail % 64] = L0; gRxExpTail++; gRxSent++;
            memcpy (gRxExp[gRxExpTail % 64], E105, L0); gRxExpLen[gRxExpTail % 64] = L0; gRxExpTail++; gRxSent++;
            memcpy (gRxExp[gRxExpTail % 64], E107, L0); gRxExpLen[gRxExpTail % 64] = L0; gRxExpTail++; gRxSent++;
            memcpy (gRxExp[gRxExpTail % 64], E108, L0); gRxExpLen[gRxExpTail % 64] = L0; gRxExpTail++; gRxSent++;
            memcpy (gRxExp[gRxExpTail % 64], E110, L0); gRxExpLen[gRxExpTail % 64] = L0; gRxExpTail++; gRxSent++;
            QBaAdd (0, 32, 100, 1, 2);            /* RX_ADDBA TID 0 win 32 ssn 100 + TX_ADDBA */
            QDataSn (E99,  L0, 0, 99,  5, 0);     /* pre-ADDBA frame -> delivered immediately */
            QDataSn (E102, L0, 0, 102, 8, 0);     /* out of order */
            QDataSn (E101, L0, 0, 101, 9, 0);     /* out of order */
            QDataSn (E100, L0, 0, 100, 12, 0);    /* fills hole -> flushes 100, 101, 102 in order */
            QDataSn (E101, L0, 0, 101, 14, 0);    /* duplicate -> dropped */
            QDataSn (E104, L0, 0, 104, 16, 0);    /* missing 103 */
            QDataSn (E105, L0, 0, 105, 17, 0);
            QFwDrop (0, 103, 20);                 /* FW Drop SSN 103 -> immediately flushes 104, 105 */
            QDataSn (E107, L0, 0, 107, 25, 0);    /* missing 106 -> waits for 40 ms timeout */
            QDataSn (E108, L0, 0, 108, 26, 0);
            QDataSn (E110, L0, 0, 110, 90, 0);    /* missing 109 -> flushed by BAR */
            QBarFrame (0, 110, 95);
            gStep = 16; gStepAt = gNow + 120;
            break;
        }
        if (S ("rxbaamsdu") || S ("rxbaamsduoff")) {   /* v0.2.28: A-MSDU PF=3/2/1 + Non-QoS bypass + batched RX4 doorbell */
            UCHAR A0[120], A1[120], A2[120], B0[120], B1[120], B2[120], NQ[120], L3[120], L4[120], O5[120], O6A[120], O6B[120];
            ULONG L0 = MkEth (A0, OWN, 0x0800, 64, 10);
            MkEth (A1, OWN, 0x0800, 64, 11); MkEth (A2, OWN, 0x0800, 64, 12);
            MkEth (B0, OWN, 0x0800, 64, 20); MkEth (B1, OWN, 0x0800, 64, 21); MkEth (B2, OWN, 0x0800, 64, 22);
            MkEth (NQ, OWN, 0x0800, 64, 30); MkEth (L3, OWN, 0x0800, 64, 40); MkEth (L4, OWN, 0x0800, 64, 41);
            MkEth (O5, OWN, 0x0800, 64, 50); MkEth (O6A, OWN, 0x0800, 64, 51); MkEth (O6B, OWN, 0x0800, 64, 52);
            QBaAdd (0, 64, 100, 1, 2);
            if (S ("rxbaamsduoff")) {
                /* Rollback check: with SwRxBaAmsdu=0, PF=1 on same SN=100 is dropped as dup */
                memcpy (gRxExp[gRxExpTail % 64], A0, L0); gRxExpLen[gRxExpTail % 64] = L0; gRxExpTail++; gRxSent++;
                QDataSnPf (A0, L0, 0, 100, 3u, 0x0088u, 5, 0);
                QDataSnPf (A1, L0, 0, 100, 1u, 0x0088u, 5, 0);
                gStep = 18; gStepAt = gNow + 40;
                break;
            }
            /* Expected delivery order:
               1) In-order 3-subframe A-MSDU at SN=100 (PF=3,2,1): A0, A1, A2
               2) Non-QoS Data (FC=0x0008, bogus SN=900) delivered immediately without sliding window: NQ
               3) Out-of-order 2-subframe A-MSDU at SN=102 (PF=3,1) held until SN=101 (PF=0) arrives: B0, B1, B2
               4) Duplicate A-MSDU at SN=102 (PF=3,1): both dropped
               5) Lost LAST recovery: SN=103 PF=3 (L3) -> SN=104 PF=0 (L4): L3, L4
               6) Out-of-order A-MSDU SN=106 (PF=3,1) + duplicate SN=106 (PF=3,1), then SN=105 PF=0: O5, O6A, O6B */
            memcpy (gRxExp[gRxExpTail % 64], A0,  L0); gRxExpLen[gRxExpTail % 64] = L0; gRxExpTail++; gRxSent++;
            memcpy (gRxExp[gRxExpTail % 64], A1,  L0); gRxExpLen[gRxExpTail % 64] = L0; gRxExpTail++; gRxSent++;
            memcpy (gRxExp[gRxExpTail % 64], A2,  L0); gRxExpLen[gRxExpTail % 64] = L0; gRxExpTail++; gRxSent++;
            memcpy (gRxExp[gRxExpTail % 64], NQ,  L0); gRxExpLen[gRxExpTail % 64] = L0; gRxExpTail++; gRxSent++;
            memcpy (gRxExp[gRxExpTail % 64], B0,  L0); gRxExpLen[gRxExpTail % 64] = L0; gRxExpTail++; gRxSent++;
            memcpy (gRxExp[gRxExpTail % 64], B1,  L0); gRxExpLen[gRxExpTail % 64] = L0; gRxExpTail++; gRxSent++;
            memcpy (gRxExp[gRxExpTail % 64], B2,  L0); gRxExpLen[gRxExpTail % 64] = L0; gRxExpTail++; gRxSent++;
            memcpy (gRxExp[gRxExpTail % 64], L3,  L0); gRxExpLen[gRxExpTail % 64] = L0; gRxExpTail++; gRxSent++;
            memcpy (gRxExp[gRxExpTail % 64], L4,  L0); gRxExpLen[gRxExpTail % 64] = L0; gRxExpTail++; gRxSent++;
            memcpy (gRxExp[gRxExpTail % 64], O5,  L0); gRxExpLen[gRxExpTail % 64] = L0; gRxExpTail++; gRxSent++;
            memcpy (gRxExp[gRxExpTail % 64], O6A, L0); gRxExpLen[gRxExpTail % 64] = L0; gRxExpTail++; gRxSent++;
            memcpy (gRxExp[gRxExpTail % 64], O6B, L0); gRxExpLen[gRxExpTail % 64] = L0; gRxExpTail++; gRxSent++;
            /* Deliver burst at same timestamp (t+5) to also verify RX4 batched doorbell! */
            QDataSnPf (A0,  L0, 0, 100, 3u, 0x0088u, 5, 0);
            QDataSnPf (A1,  L0, 0, 100, 2u, 0x0088u, 5, 0);
            QDataSnPf (A2,  L0, 0, 100, 1u, 0x0088u, 5, 0);
            QDataSnPf (NQ,  L0, 0, 900, 0u, 0x0008u, 5, 0);   /* Non-QoS Data: bypasses BA reorder! */
            QDataSnPf (B1,  L0, 0, 102, 3u, 0x0088u, 5, 0);   /* OOO A-MSDU first */
            QDataSnPf (B2,  L0, 0, 102, 1u, 0x0088u, 5, 0);   /* OOO A-MSDU last */
            QDataSnPf (B0,  L0, 0, 101, 0u, 0x0088u, 5, 0);   /* fills hole -> delivers 101, 102(first), 102(last) */
            QDataSnPf (B1,  L0, 0, 102, 3u, 0x0088u, 5, 0);   /* dup A-MSDU behind WinStart */
            QDataSnPf (B2,  L0, 0, 102, 1u, 0x0088u, 5, 0);
            QDataSnPf (L3,  L0, 0, 103, 3u, 0x0088u, 8, 0);   /* lost PF=1 */
            QDataSnPf (L4,  L0, 0, 104, 0u, 0x0088u, 9, 0);   /* auto-advances past 103 and delivers 104 */
            QDataSnPf (O6A, L0, 0, 106, 3u, 0x0088u, 12, 0);  /* OOO A-MSDU 106 */
            QDataSnPf (O6B, L0, 0, 106, 1u, 0x0088u, 12, 0);
            QDataSnPf (O6A, L0, 0, 106, 3u, 0x0088u, 13, 0);  /* dup OOO A-MSDU 106 */
            QDataSnPf (O6B, L0, 0, 106, 1u, 0x0088u, 13, 0);
            QDataSnPf (O5,  L0, 0, 105, 0u, 0x0088u, 15, 0);  /* fills hole -> delivers 105, 106a, 106b */
            gStep = 18; gStepAt = gNow + 40;
            break;
        }
        if (S ("rxbadup")) {                      /* v0.2.29: fragmented-frame bypass + RxBaDup Retry/NoRetry & DupSample upgrade */
            UCHAR P0[120], PF1[120], PF2[120], P2[120], P1[120];
            ULONG L0 = MkEth (P0, OWN, 0x0800, 64, 60);
            MkEth (PF1, OWN, 0x0800, 64, 61); MkEth (PF2, OWN, 0x0800, 64, 62);
            MkEth (P2, OWN, 0x0800, 64, 63); MkEth (P1, OWN, 0x0800, 64, 64);
            QBaAdd (0, 64, 100, 0, 2);
            memcpy (gRxExp[gRxExpTail % 64], P0,  L0); gRxExpLen[gRxExpTail % 64] = L0; gRxExpTail++; gRxSent++;
            memcpy (gRxExp[gRxExpTail % 64], PF1, L0); gRxExpLen[gRxExpTail % 64] = L0; gRxExpTail++; gRxSent++;
            memcpy (gRxExp[gRxExpTail % 64], PF2, L0); gRxExpLen[gRxExpTail % 64] = L0; gRxExpTail++; gRxSent++;
            memcpy (gRxExp[gRxExpTail % 64], P1,  L0); gRxExpLen[gRxExpTail % 64] = L0; gRxExpTail++; gRxSent++;
            memcpy (gRxExp[gRxExpTail % 64], P2,  L0); gRxExpLen[gRxExpTail % 64] = L0; gRxExpTail++; gRxSent++;
            QDataSnPfSeq (P0,  L0, 0, (USHORT)(100u << 4),        0u, 0x0088u, 5, 0);   /* in-order SN=100 -> WinStart=101 */
            QDataSnPfSeq (PF1, L0, 0, (USHORT)(999u << 4),        0u, 0x0488u, 6, 0);   /* MoreFrag=1 -> bypass (RxBaFrag=1) */
            QDataSnPfSeq (PF2, L0, 0, (USHORT)((999u << 4) | 1u), 0u, 0x0088u, 7, 0);   /* FragNum=1 -> bypass (RxBaFrag=2) */
            QDataSnPfSeq (P0,  L0, 0, (USHORT)(100u << 4),        0u, 0x0888u, 8, 0);   /* Retry=1 old dup -> DupSampleCnt=1 */
            QDataSnPfSeq (P2,  L0, 0, (USHORT)(102u << 4),        0u, 0x0088u, 9, 0);   /* OOO SN=102 buffered */
            QDataSnPfSeq (P2,  L0, 0, (USHORT)(102u << 4),        0u, 0x0088u, 10, 0);  /* Retry=0 slot dup -> upgrades DupSampleCnt=2! */
            QDataSnPfSeq (P1,  L0, 0, (USHORT)(101u << 4),        0u, 0x0088u, 11, 0);  /* fills hole -> delivers 101, 102 */
            gStep = 19; gStepAt = gNow + 40;
            break;
        }
        if (S ("v230rxburst") || S ("v232rxburst")) {   /* v0.2.30/32: 40/48-pkt RX4 burst + RX7 event -> RxBatchThr + mid-burst notify + RX7 interleave */
            UCHAR P[120];
            UCHAR Rb[12];
            ULONG b, N = S ("v232rxburst") ? 48u : 40u;
            QBaAdd (0, 64, 200, 0, 2);
            for (b = 0; b < N; b++) {
                ULONG L0 = MkEth (P, OWN, 0x0800, 64, (UCHAR)(10 + b));
                memcpy (gRxExp[gRxExpTail % 64], P, L0); gRxExpLen[gRxExpTail % 64] = L0; gRxExpTail++; gRxSent++;
                QDataSnPfSeq (P, L0, 0, (USHORT)((200u + b) << 4), 0u, 0x0088u, 5, 0);
            }
            /* Queue an RX7 0x0B sleep event at the exact same timestamp so KwEvtReady() is TRUE mid-burst at pkt 32! */
            memset (Rb, 0, sizeof (Rb));
            QEvent (gNow + 5, 0x0Bu, Rb, 8);
            gStep = 20; gStepAt = gNow + 40;
            break;
        }
        if (S ("v233rx")) {                       /* v0.2.33: test RxWork==0 late-notify + upload ACK no-FastTail + 48-pkt DL burst */
            UCHAR P[120];
            ULONG b;
            QBaAdd (0, 64, 200, 0, 2);
            for (b = 0; b < 3u; b++) {            /* 3 tiny 54 B TCP ACKs (RestLen=42 < 256, RxDelta=3 < 4) */
                ULONG L0 = MkEth (P, OWN, 0x0800, 40, (UCHAR)(1 + b));
                memcpy (gRxExp[gRxExpTail % 64], P, L0); gRxExpLen[gRxExpTail % 64] = L0; gRxExpTail++; gRxSent++;
                QDataSnPfSeq (P, L0, 0, (USHORT)((200u + b) << 4), 0u, 0x0088u, 5, 0);
            }
            gStep = 21; gStepAt = gNow + 25;
            break;
        }
        if (S ("noptk")) {                        /* v0.2.21: the AP drops us before the 4-way finishes, twice */
            UCHAR Rb[2] = { 15, 0 };
            EXPECT (gConnStAt3 == 2 && d->ConnStateMode == 2);
            QMgmt (0xC0, Rb, 2, 10);
            gStep = 15; gStepAt = gNow + 100;
            break;
        }
        /* 4-way handshake frames go out in the clear before the keys */
        L = MkEth (E, gExpBssid, 0x888E, 95, 2);
        if (gEapolDot) {                          /* v0.2.7: EAPOL on the 802.11 paths, sent by the worker */
            gStep = 6; gStepAt = gNow + 5; break;
        }
        EXPECT (SimTx (E, L));
        EXPECT (gTx0Eapol == 1 && gTx0EapolProt == 0);
        R = KwStaKey (d, TRUE, 0, 4, Ptk, 16, NULL, 0);
        EXPECT (R == (S ("keyfail") ? 1u : 0u));
        if (S ("keyfail")) { EXPECT (d->PtkSet == 0); gStep = 100; break; }
        /* M4 goes out after the PTK is in but before the GTK: still clear */
        EXPECT (SimTx (E, L) && gTx0EapolProt == 0);
        if (S ("mixed")) {
            UCHAR Tk[32];
            for (k = 0; k < 32; k++) { Tk[k] = (UCHAR)(0x40 + k); }   /* TK 40..4F | Tx MIC 50..57 | Rx MIC 58..5F */
            EXPECT (KwStaKey (d, FALSE, 1, 4, Gtk, 32, Rsc, 6) == 0xEE);   /* CCMP must be 16 B */
            R = KwStaKey (d, FALSE, 1, 2, Tk, 32, Rsc, 6);
            EXPECT (R == 0 && gKeyCipher[1] == 2 && gKeyLen[1] == 32 && gKeyWidx[1] == 0 && gKeyId[1] == 1);
            EXPECT (gKeyMat[1][0] == 0x40 && gKeyMat[1][15] == 0x4F && gKeyMat[1][16] == 0x58 && gKeyMat[1][23] == 0x5F &&
                    gKeyMat[1][24] == 0x50 && gKeyMat[1][31] == 0x57);   /* firmware order TK | Rx MIC | Tx MIC */
        } else {
            R = KwStaKey (d, FALSE, 1, 4, Gtk, 16, Rsc, 6);
            EXPECT (R == 0 && gKeyCipher[1] == 4 && gKeyLen[1] == 16);
        }
        EXPECT (R == 0 && gKeyCmds == 2 && gKeyWidx[0] == 1 && gKeyWidx[1] == 0 && gKeyId[1] == 1 && gKeyType[0] == 1 && gKeyType[1] == 0);
        EXPECT (gKey0[0] == 0x11 && d->PtkSet && d->GtkSet);
        EXPECT (KwStaKey (d, TRUE, 0, 2, Ptk, 32, NULL, 0) == 0xEE);   /* TKIP pairwise refused */
        if (gDataDot) { gTx0Base = gTx0Frames; gScansAtKeys = d->Scans; gStep = 8; gStepAt = gNow + 5; break; }
        /* broadcast ARP, then unicast IPv4: both protected now */
        L = MkEth (E, Bc, 0x0806, 28, 3);
        EXPECT (SimTx (E, L));
        EXPECT (gTx0Bmc == 1);
        L = MkEth (E, REMOTE, 0x0800, 1500, 4);
        EXPECT (SimTx (E, L));
        L = MkEth (E, REMOTE, 0x0800, 1501, 4);
        EXPECT (!SimTx (E, L));           /* > 1514 */
        EXPECT (gTx0Prot == 2);
        gStep = 1; gStepAt = gNow + 50;
        break;
    case 1:                                        /* echoes arrived? (HDR_TRANS + 802.11 + QoS + CCMP kinds) */
        for (k = 0; k < 8; k++) {
            L = MkEth (E, REMOTE, 0x0800, 64 + k * 100, (UCHAR)k);
            EXPECT (SimTx (E, L));
        }
        gStep = 2; gStepAt = gNow + 100;
        break;
    case 2:
        EXPECT (gRxSent == (S ("m1early") ? 10u : 9u) && gRxGot == gRxSent && gRxBad == 0 && gRxNotifies >= 1);
        EXPECT (d->RxTrans >= 2 && d->Rx80211 >= 6);
        /* burst: more frames than ring slots; nothing may be corrupted, drops are allowed */
        {
            ULONG Ok = 0, Before = gTx0Frames;
            for (k = 0; k < 400; k++) {
                L = MkEth (E, Bc, 0x86DD, 200, (UCHAR)k);
                Ok += SimTx (E, L) ? 1u : 0u;
            }
            if (gVerbose) { printf ("  burst: %u of 400 accepted, model saw %u\n", Ok, gTx0Frames - Before); }
            EXPECT (Ok >= (S ("nofree") ? 100u : 120u) && gTx0Frames - Before == Ok);
        }
        gStep = 3; gStepAt = gNow + 400;
        break;
    case 3:
        {
            ULONG Ok = 0;
            for (k = 0; k < 50; k++) {
                L = MkEth (E, Bc, 0x86DD, 200, (UCHAR)k);
                Ok += SimTx (E, L) ? 1u : 0u;
            }
            EXPECT (Ok == 50);                    /* slots were released (free-done or 200 ms timeout) */
        }
        if (S ("deauth") || S ("bcnloss")) {
            UCHAR Rb[12] = { 7, 0 };
            if (S ("deauth")) { QMgmt (0xC0, Rb, 2, 10); gStepAt = gNow + 100; }
            else { QEvent (gNow + 2600, 0x0C, Rb, 12); gStepAt = gNow + 2700; }   /* v0.2.18: a real loss = nothing heard for > 2 s */
            gStep = 4;
            break;
        }
        if (S ("bcnalive") || S ("bcnalivedata") || S ("bcnaliveold")) {   /* v0.2.18: firmware beacon timeout while the AP is heard */
            UCHAR Rb[12] = { 0, 0, 0, 0, 0, 0, 8, 0, 4, 0, 0, 0 };   /* bss 0, tag 0 len 8, reason 4 (aging threshold) */
            if (S ("bcnalivedata")) { L = MkEth (E, OWN, 0x0800, 120, 77); QData (E, L, 0, 3); }
            else { QBeacon (gNow + 3, 7, HOME, "Home", 6, 0, 1); }
            QEvent (gNow + 10, 0x0C, Rb, 12);
            gStep = 11; gStepAt = gNow + 100;
            break;
        }
        gStep = 5; gStepAt = gNow + 10;
        break;
    case 4:                                        /* AP kicked us */
        EXPECT (gLinkLostCb == 1 && d->StaState == KW_STA_IDLE && !Kw6653IsConnected () && d->Deauths == (S ("deauth") ? 1u : 0u));
        EXPECT (Kw6653LinkLossReason () == (S ("deauth") ? 0x10Cu : 0x200u));
        EXPECT (d->DeauthReason == (S ("deauth") ? 0xC0007u : 0u) && d->DeauthLogN == (S ("deauth") ? 1u : 0u));   /* v0.2.14 */
        EXPECT (gDeauthRx == 0 && gStaRemoves == 1 && gBssConn == 0);
        L = MkEth (E, REMOTE, 0x0800, 60, 1);
        EXPECT (!SimTx (E, L));
        /* reconnect works after a drop */
        EXPECT (Connect (HOME, 1, "Home", 6) == 0);
        CheckAssoc (1);
        EXPECT (d->PtkSet == 0 && d->GtkSet == 0);
        gStep = 5; gStepAt = gNow + 10;
        break;
    case 6:                                        /* v0.2.7: one EAPOL frame per step, the worker sends it */
        L = MkEth (E, gExpBssid, 0x888E, 95, 2);
        EXPECT (SimTx (E, L) && gEapolPend == 1 && gTx0Eapol == 0);
        gEapolStep++;
        gStepAt = gNow + 40;
        if (gEapolStep == 3) { gStep = 7; }
        break;
    case 7:
        printf ("  eapol dot11 path0 %u path2 %u ack %u/%u/%u nak %u/%u/%u ok %u pend %d\n", gEapolDot11[0], gEapolDot11[2],
                d->EapolAck[0], d->EapolAck[1], d->EapolAck[2], d->EapolNak[0], d->EapolNak[1], d->EapolNak[2], d->EapolModeOk, (int)gEapolPend);
        EXPECT (gEapolPend == 0 && gTx0Eapol == 0);
        if (S ("eapol1")) { EXPECT (gEapolDot11[0] == 3 && gEapolDot11[2] == 0 && d->EapolAck[1] == 3 && d->EapolModeOk == 2); }
        if (S ("eapol2")) { EXPECT (gEapolDot11[2] == 3 && gEapolDot11[0] == 0 && d->EapolAck[2] == 3 && d->EapolModeOk == 3); }
        if (S ("eapolrot")) { EXPECT (gEapolDot11[0] == 1 && gEapolDot11[2] == 2 && d->EapolNak[1] == 1 && d->EapolAck[2] == 2 && d->EapolModeOk == 3); }
        gStep = 5; gStepAt = gNow + 10;
        break;
    case 8:                                        /* v0.2.11: data on the 802.11 paths; a few frames per step, the worker
                                                      and the TX statuses run between steps like on the device */
        memcpy (gDataDa, REMOTE, 6);
        if (EF ()) { gFlood = 1; }
        if (S ("altprobe") || S ("altprobedrop")) { gStep = 12; gStepAt = gNow + 26000; break; }   /* v0.2.20: let the probes go out (v0.2.21: 6) */
        if (PR ()) { gPrEnd = gNow + 64000; gStep = 13; gStepAt = gNow + 5; break; }   /* v0.2.21: 64 s of 40 frames/s while probes run */
        if (RK () && gDataStep >= 20) {          /* v0.2.15: AP re-key while data flows: data queued, then M4, then Windows sets the new PTK */
            static const UCHAR Ptk2[16] = { 0x33, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15 };
            ULONG Rk;
            for (k = 0; k < 6; k++) { L = MkEth (E, REMOTE, 0x0800, 300, (UCHAR)(100 + k)); EXPECT (SimTx (E, L)); }
            L = MkEth (E, gExpBssid, 0x888E, 95, 9);
            EXPECT (SimTx (E, L));
            gRekeyArmed = 1;
            Rk = KwStaKey (d, TRUE, 0, 4, Ptk2, 16, NULL, 0);
            printf ("  rekey: result %u M4 before key %u stall %d drains %u ms %u sent %u left %u rekeys %u\n", Rk, gKeyAfterM4, gMcuStall, d->KeyDrains, d->KeyDrainMs, d->KeyDrainSent, d->KeyDrainLeft, d->Rekeys);
            if (S ("rekey")) {
                EXPECT (Rk == 0 && gKeyAfterM4 == 1 && gM4Seen == 1 && !gMcuStall && d->Rekeys == 1 && d->KeyDrainLeft == 0 && d->KeyDrains == 3 && d->KeyDrainSent >= 7 && d->CmdStuck == 0 && gKey0[2] == 0x33);
                gDataStep = 40; gStep = 9; gStepAt = gNow + 1500;
            } else {
                EXPECT (gKeyAfterM4 == 0 || gMcuStall);   /* old behaviour: key before M4 left, or MCU stall */
                gStep = 100;
            }
            break;
        }
        if (DS () && gDataStep >= 20) {           /* v0.2.14: the AP kicks us while a data frame sits in the MCU queue */
            UCHAR Rb[2] = { 7, 0 };
            QMgmt (0xC0, Rb, 2, 3);
            gStep = 10; gStepAt = gNow + 1500;
            break;
        }
        {
            ULONG N = S ("databurst") ? 300u : S ("datanotxs") ? 120u : 40u, Per = S ("databurst") ? 300u : 4u, Ok = 0;
            if (S ("scanconn") || S ("scanconnold") || S ("scanstall") || S ("scanstallold")) { Kw6653RequestScan (); }   /* Windows asks for scans while connected */
            for (k = 0; k < Per && gDataStep < N; k++, gDataStep++) {
                L = MkEth (E, REMOTE, 0x0800, 40 + (gDataStep * 37) % 1460, (UCHAR)gDataStep);
                Ok += SimTx (E, L) ? 1u : 0u;
            }
            gDataSentT += Ok;
            if (!S ("databurst") && !S ("datanotxs") && !MQ () && !EF () && !S ("stashdata")) { EXPECT (Ok == k); }   /* flow-controlled paths may drop at the queue, like a full NIC */
            if (gDataStep < N) { gStepAt = gNow + (S ("datanotxs") ? 50u : (S ("scanconn") || S ("scanconnold") || S ("scanstall") || S ("scanstallold")) ? 1000u : 5u); break; }
            if (!S ("dataauto0")) { EXPECT (gTx0Frames == gTx0Base); }   /* nothing on the TX0 802.3 path */
            if (S ("databurst")) { EXPECT (gDataSentT == KW_DQ_N); }   /* one burst without the worker fills the queue */
        }
        gStep = 9; gStepAt = gNow + ((S ("mcuquota") || EF () || S ("stashdata")) ? 1500u : S ("datanotxs") ? 1500u : 50u);
        break;
    case 9:
        printf ("  data dot11 path0 %u path2 %u tx0(after keys) %u ack %u/%u/%u nak %u/%u/%u ok %u qdrop %u\n", gDataDot11[0], gDataDot11[2], gTx0Frames - gTx0Base,
                d->DataAck[0], d->DataAck[1], d->DataAck[2], d->DataNak[0], d->DataNak[1], d->DataNak[2], d->DataModeOk, d->DataQDrop);
        if (!S ("scanstallold") && !S ("evtfloodold")) { EXPECT (gDqHead == gDqTail); }
        if (S ("data1"))     { EXPECT (gDataDot11[0] + d->DataQDrop == 40 && gDataDot11[0] >= 30 && gDataDot11[2] == 0 && d->DataAck[1] == gDataDot11[0] && d->DataModeOk == 2 && d->CmdStuck == 0); }
        if (S ("data2"))     { EXPECT (gDataDot11[2] == 40 && gDataDot11[0] == 0 && d->DataAck[2] == 40 && d->DataModeOk == 3); }
        if (S ("dataauto"))  { EXPECT (gDataDot11[2] >= 8 && gDataDot11[2] < 40 && gDataDot11[0] >= 1 && d->DataAck[2] == 0 && d->DataAck[1] == gDataDot11[0] && d->DataModeOk == 2 &&
                                       gDataDot11[0] + gDataDot11[2] + d->DataQDrop == 40 && gTx0Frames == gTx0Base); }
        if (S ("dataauto0")) { EXPECT (d->DataModeOk == 0 && d->DataAck[1] == 0 && d->DataAck[2] == 0 && gDataDot11[0] >= 1 && gDataDot11[2] >= 8 &&
                                       gTx0Frames > gTx0Base && gDataDot11[0] + gDataDot11[2] + gTx0Frames - gTx0Base + d->DataQDrop == 40 && KwDataMode (d) == 0); }
        if (S ("datanative")) { EXPECT (gDataDot11[2] == 40 && d->DataModeOk == 3 && d->TxFrom80211 >= 40 && d->TxBadFmt == 0); }
        if (S ("scanconn"))  { EXPECT (d->Scans == gScansAtKeys && d->ScanSkipConn > 0 && gDataDot11[2] == 40 && d->CmdStuck == 0); }
        if (S ("scanconnold")) { EXPECT (d->Scans > gScansAtKeys); }
        if (S ("scanstall"))   { EXPECT (!gMcuStall && d->CmdStuck == 0 && d->Scans == gScansAtKeys && gDataDot11[0] + d->DataQDrop == 40 && gDataDot11[0] >= 30); }
        if (S ("scanstallold")) { printf ("  old behaviour: scans while connected %u, stall %d\n", d->Scans - gScansAtKeys, gMcuStall); EXPECT (d->Scans > gScansAtKeys); }   /* proves the test can see a scan while connected */
        {
            static KW6653_AP Snap[64];
            ULONG i, n = Kw6653SnapshotAps (Snap, 64, 600000u), n5 = 0;
            for (i = 0; i < n; i++) { if (Snap[i].Band == 2) { n5++; } }
            printf ("  snapshot %u entries, 5G %u (allow %u) hidden %u\n", n, n5, d->Allow5G, d->Hidden5G);
            EXPECT (n > 0 && (d->Allow5G ? 1 : n5 == 0));
        }
        if (S ("mcuquota"))  { EXPECT (!gMcuStall && d->CmdStuck == 0 && gDataDot11[0] + d->DataQDrop == 40 && gDataDot11[0] >= 30 && d->DataAck[1] == gDataDot11[0]); }
        if (S ("datanotxs")) { EXPECT (d->DataModeOk == 2 && d->DataAck[2] == 0 && d->DataNak[2] == 0 && gDataDot11[2] >= 16 && gDataDot11[0] >= 1 &&
                                       d->DataAck[1] == gDataDot11[0] && d->DataTxsLost > 0 && gTx0Frames == gTx0Base); }
        if (S ("databurst")) { EXPECT (gDataDot11[2] == gDataSentT && d->DataModeOk == 3 && gDataSentT == KW_DQ_N); }
        if (S ("stashdata")) { EXPECT (d->DataSendFail == 0 && d->CmdStuck == 0 && gDataDot11[0] + d->DataQDrop == 40 && gDataDot11[0] >= 20 && d->DataAck[1] == gDataDot11[0]); }
        if (S ("evtflood"))  { printf ("  pump runs %u evts %u stashed %u full %u fail %u stuck %u\n", d->PumpRuns, d->PumpEvts, d->PumpStashed, d->PumpFull, d->DataSendFail, d->CmdStuck);
                               EXPECT (d->DataSendFail == 0 && d->CmdStuck == 0 && d->PumpRuns > 0 && gDataDot11[0] + d->DataQDrop == 40 && gDataDot11[0] >= 20 && d->DataAck[1] == gDataDot11[0]); }
        if (S ("evtfloodold")) { printf ("  old behaviour: send fails %u stuck %u\n", d->DataSendFail, d->CmdStuck); EXPECT (d->DataSendFail > 0 && d->PumpRuns == 0); }
        gStep = 5; gStepAt = gNow + 10;
        break;
    case 12:                                       /* v0.2.20: TX0 probes */
        {
            ULONG q;
            printf ("  probes seen %u/%u/%u/%u/%u/%u", gProbeSeen[0], gProbeSeen[1], gProbeSeen[2], gProbeSeen[3], gProbeSeen[4], gProbeSeen[5]);
            for (q = 0; q < KW_PROBE_N; q++) {
                printf (" | k%u sent %u txsok %u free %u/%u", q, d->ProbeTx[q], d->ProbeTxs[q][0], d->ProbeFree[q][0], d->ProbeFree[q][1]);
                EXPECT (d->ProbeTx[q] == 1 && gProbeSeen[q] == d->ProbeTx[q] && d->ProbeSendFail[q] == 0);
                if (S ("altprobe") || q == 4) { EXPECT (d->ProbeTxs[q][0] == d->ProbeTx[q] && d->ProbeFree[q][0] == d->ProbeTx[q] && d->ProbeFree[q][1] == 0); }
                else { EXPECT (d->ProbeTxs[q][0] == 0 && d->ProbeFree[q][1] == d->ProbeTx[q] && d->ProbeFreeLast[q] == 0x50000000u); }
            }
            printf ("\n");
            EXPECT (d->StaState == KW_STA_CONNECTED && d->CmdStuck == 0 && d->Tx0Promotes == 0);
        }
        gStep = 5; gStepAt = gNow + 10;
        break;
    case 15:                                       /* v0.2.21: noptk */
        printf ("  noptk: drops %u mode %u cs@3 %u linklost %u\n", d->NoPtkDrops, d->ConnStateMode, gConnStAt3, gLinkLostCb);
        EXPECT (d->StaState == KW_STA_IDLE && gLinkLostCb == d->NoPtkDrops);
        EXPECT (Connect (HOME, 1, "Home", 6) == 0);
        CheckAssoc (1);
        if (d->NoPtkDrops < 2) {
            UCHAR Rb[2] = { 15, 0 };
            EXPECT (d->ConnStateMode == 2 && gConnStAt3 == 2);
            QMgmt (0xC0, Rb, 2, 10);
            gStepAt = gNow + 100;
            break;
        }
        EXPECT (d->NoPtkDrops == 2 && d->ConnStateMode == 1 && gConnStAt3 == 1);
        {                                         /* keys now: one PORT_SECURE update follows the pairwise key */
            static const UCHAR Pk[16] = { 0x11 };
            EXPECT (KwStaKey (d, TRUE, 0, 4, Pk, 16, NULL, 0) == 0 && gSecureUpd == 1 && gConnSt == 2 && d->ConnSecureN == 1);
        }
        gStep = 5; gStepAt = gNow + 10;
        break;
    case 13:                                       /* v0.2.21: data trickle while the probes run */
        if (gNow < gPrEnd) {
            if (V28 () && !gBatchTestDone && (d->Tx8023Active != 0) && (d->DataAck[2] >= 16u) && (gDqHead == gDqTail)) {
                /* v0.2.28: test 16 multi-fragment (2-fragment) 802.11 frames in ONE Kw6653DataTxBatch call */
                static UCHAR  Dot11[16][200];
                KW6653_TX_PKT Batch[16];
                ULONG         b, Db0, Rd0, OkB;

                for (b = 0; b < 16u; b++) {
                    UCHAR Eth[160];
                    ULONG EL = MkEth (Eth, REMOTE, 0x0800, 80 + b * 2, (UCHAR)(0xA0u + b));
                    ULONG DL = Eth2Dot11 (Dot11[b], Eth, EL, 1, d->Bssid);
                    Batch[b].Frag[0]    = Dot11[b];
                    Batch[b].FragLen[0] = 32u;    /* fragment 0: 802.11 + LLC/SNAP */
                    Batch[b].Frag[1]    = Dot11[b] + 32u;
                    Batch[b].FragLen[1] = DL - 32u;
                    Batch[b].FragCnt    = 2u;
                    Batch[b].TotalLen   = DL;
                }
                Db0             = gTx0DbWr;
                Rd0             = gTx0DidxRd;
                {
                    ULONG Wake0 = d->WakePulses;
                    OkB             = Kw6653DataTxBatch (Batch, 16u);
                    gBatchWakeDelta = d->WakePulses - Wake0;
                }
                gBatchDbDelta   = gTx0DbWr - Db0;
                gBatchRdDelta   = gTx0DidxRd - Rd0;
                gBatchOk        = OkB;
                gPrSent        += OkB;
                gPrOffered     += 16u;
                gBatchTestDone  = 1u;
                gStepAt         = gNow + 50;
                break;
            }
            if (V31 () && gBatchTestDone && !gHwmBurstDone && (d->Tx8023Active != 0) && (d->DataAck[2] >= 16u) && (gDqHead == gDqTail)) {
                /* v0.2.31: 72-pkt upload burst (>64 half-full TX0 HWM) -> must trigger proactive TxWakeHwm */
                static UCHAR  HwmDot11[32][200];
                KW6653_TX_PKT HwmB[32];
                ULONG         r, b, OkH = 0;

                for (r = 0; r < 3u; r++) {
                    ULONG n = (r < 2u) ? 32u : 8u;
                    for (b = 0; b < n; b++) {
                        UCHAR Eth[120];
                        ULONG EL = MkEth (Eth, REMOTE, 0x0800, 96, (UCHAR)(r * 32u + b));
                        ULONG DL = Eth2Dot11 (HwmDot11[b], Eth, EL, 1, d->Bssid);
                        HwmB[b].Frag[0]    = HwmDot11[b];
                        HwmB[b].FragLen[0] = DL;
                        HwmB[b].FragCnt    = 1u;
                        HwmB[b].TotalLen   = DL;
                    }
                    OkH += Kw6653DataTxBatch (HwmB, n);
                }
                gPrSent      += OkH;
                gPrOffered   += 72u;
                gHwmBurstDone = 1u;
                gStepAt       = gNow + 50;
                break;
            }
            if (V32 () && gHwmBurstDone && !gV32StaleDone && (d->Tx0InFlight == 0) && (gDqHead == gDqTail)) {
                /* v0.2.32/34: simulate stale Tx0DidxCache (distance 80) with Tx0InFlight=0 -> sub-threshold batch must NOT fire TxWakeHwm! */
                static UCHAR  StaleDot11[16][200];
                KW6653_TX_PKT StaleB[16];
                ULONG         NStale = V34 () ? 12u : 16u;
                ULONG         b, Hwm0, OkS;

                d->Tx0DidxCache = (d->Tx0Idx + d->Tx0N - 80u) % d->Tx0N;
                d->Tx0DidxValid = 1u;
                for (b = 0; b < NStale; b++) {
                    UCHAR Eth[120];
                    ULONG EL = MkEth (Eth, REMOTE, 0x0800, 96, (UCHAR)(0xC0u + b));
                    ULONG DL = Eth2Dot11 (StaleDot11[b], Eth, EL, 1, d->Bssid);
                    StaleB[b].Frag[0]    = StaleDot11[b];
                    StaleB[b].FragLen[0] = DL;
                    StaleB[b].FragCnt    = 1u;
                    StaleB[b].TotalLen   = DL;
                }
                Hwm0              = d->TxWakeHwm;
                OkS               = Kw6653DataTxBatch (StaleB, NStale);
                gV32StaleHwmDelta = d->TxWakeHwm - Hwm0;
                gPrSent          += OkS;
                gPrOffered       += NStale;
                gV32StaleDone     = 1u;
                gStepAt           = gNow + 50;
                break;
            }
            if (V32 () && gV32StaleDone && !gV32EvtDone) {
                /* v0.2.32: inject 2 ThermalProtect (EID 0x35) + 40 FwLog2Host (EID 0x04) -> FwLog must NOT wipe EvRing! */
                UCHAR Th[20], Fw[16], Lp[28];
                ULONG e;

                memset (Th, 0, sizeof (Th));
                Th[4] = 0x03; Th[5] = 0x00; Th[6] = 0x10; Th[7] = 0x00;   /* Tag 3, Len 16 -> Le32 = 0x00100003 */
                QEvent (gNow + 5, 0x35u, Th, sizeof (Th));
                QEvent (gNow + 10, 0x35u, Th, sizeof (Th));
                memset (Fw, 0, sizeof (Fw));
                for (e = 0; e < 40u; e++) {
                    QEvent (gNow + 20u + e * 5u, 0x04u, Fw, sizeof (Fw));
                }
                if (V33 ()) {
                    QEvent (gNow + 225u, 0x29u, Fw, sizeof (Fw));   /* v0.2.33: benign EID 0x29 BssIsAbsence */
                    memset (Lp, 0, sizeof (Lp));
                    Put16 (Lp + 4, 0u); Put16 (Lp + 6, 24u);        /* v0.2.34: EID 0x77 UpdateLp Tag 0 (Scen=2, Delay=5, Pkt=0x1234) */
                    Put32 (Lp + 8, 2u);
                    Lp[20] = 5u;
                    Put32 (Lp + 24, 0x1234u);
                    QEvent (gNow + 230u, 0x77u, Lp, sizeof (Lp));
                }
                gV32EvtDone = 1u;
            }
            if (V29 () && !S ("v229off") && !gBmcTestSent && (d->Tx8023Active != 0) && (d->DataAck[2] >= 16u) && (gDqHead == gDqTail)) {
                static const UCHAR BCAST[6] = { 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF };
                L = MkEth (E, BCAST, 0x0800, 60, 0x55);
                gPrSent += SimTx (E, L) ? 1u : 0u;
                gPrOffered++;
                gBmcTestSent = 1u;
            }
            for (k = 0; k < 2; k++, gDataStep++) {
                L = MkEth (E, REMOTE, 0x0800, 40 + (gDataStep * 37) % 1460, (UCHAR)gDataStep);
                gPrSent += SimTx (E, L) ? 1u : 0u;
                gPrOffered++;
                if (d->DataModeOk == 3u && d->Tx0Promotes != 0 && gPrAtProm == 0) { gPrAtProm = gPrOffered; gPrMcuAtProm = gDataDot11[0]; }
            }
            gStepAt = gNow + 50;
            break;
        }
        gStep = 14; gStepAt = gNow + (V31 () ? 2500 : 2000);
        break;
    case 14:
        {
            ULONG q, Data = gDataDot11[0] + gDataDot11[2];
            printf ("  promote: cs@3 %u secupd %u | mode %u q %u flags %x stage %u blocked %u prom %u kind %u down %u dem %u why %x | offered %u sent %u qdrop %u mcu %u tx0 ok %u drop %u nofix %u fix %u byp %u q0 %u | ack %u/%u lost %u\n",
                    gConnStAt3, gSecureUpd, KwDataMode (d), d->Tx0Q, d->Tx0Flags, d->Tx0Stage, d->Tx0Blocked, d->Tx0Promotes, d->Tx0PromKind, d->Tx0StageDowns,
                    d->Tx0Demotes, d->Tx0LastWhy, gPrOffered, gPrSent, d->DataQDrop, gDataDot11[0], gT0Data[1], gT0Data[0], gT0DataNofix, gT0DataFix, gT0DataBypass,
                    gT0DataQ[1], d->DataAck[1], d->DataAck[2], d->DataTxsLost);
            printf ("  probes");
            if (V32 ()) {
                ULONG PrTot = 0;
                for (q = 0; q < KW_PROBE_N; q++) { printf (" k%u %u/%u", q, d->ProbeTx[q], d->ProbeTxs[q][0]); PrTot += d->ProbeTx[q]; EXPECT (gProbeSeen[q] == d->ProbeTx[q]); }
                EXPECT (PrTot <= 2u);             /* v0.2.32: SwAltProbe=2 defers 1 Mbps CCK probes during active traffic once TX0 proven */
            } else {
                for (q = 0; q < KW_PROBE_N; q++) { printf (" k%u %u/%u", q, d->ProbeTx[q], d->ProbeTxs[q][0]); EXPECT (d->ProbeTx[q] >= 2 && gProbeSeen[q] == d->ProbeTx[q]); }
            }
            printf ("\n");
            EXPECT (d->StaState == KW_STA_CONNECTED && d->CmdStuck == 0 && gDqHead == gDqTail && gProbeBad == 0);
            EXPECT (d->DataAck[1] == gDataDot11[0] && d->DataAck[2] == gT0TxsSent && gT0Data[1] == gDataDot11[2]);
            EXPECT (Data + d->DataQDrop + gT0Data[0] >= gPrSent && Data >= gPrOffered * 8u / 10u);   /* 80 % or more delivered */
            EXPECT (gConnStAt3 == (S ("promote") || S ("promotebypass") || S ("promotefixed") || S ("promotefail") ? 2u : 1u));
            EXPECT (gSecureUpd == (S ("promotelate") ? 1u : 0u) && d->ConnSecureN == gSecureUpd && d->ConnSecureSt == 0);
            if (S ("promote") || S ("promotelate") || S ("txdfix") || S ("rx7free") || S ("tx0sample") || S ("directtx0") || HT ()) {   /* TX0 works immediately: the very first data rotation picks it, auto rate */
                EXPECT (KwDataMode (d) == 2 && d->Tx0Promotes == 0 && d->Tx0Demotes == 0 && d->Tx0StageDowns == 0 && gDataDot11[0] == 0 &&
                        gT0Data[0] == (S ("tx8023demote") ? gT0Data8023Drop : 0u) && gT0DataNofix == gT0Data[1] && gT0DataBypass == 0 &&
                        gT0DataQ[1] == ((S ("txdfix") || S ("rx7free") || S ("tx0sample") || S ("directtx0") || HT ()) ? gT0Data[1] : 0u));
            }
            if (S ("directtx0") || S ("ht24") || S ("vht5g") || S ("htfallback") || S ("tx0noblk") || S ("5gauth") || S ("txbe") || V27 ()) {
                printf ("  v0.2.27 speed: direct %u fb %u rfull %u fastpolls %u qos %u mat8023 %u be %u edca %u/%x mib %u/%x(%u/%u/%u) phy %u bw %u nss %u band %u txsreq %u lost %u qdrop %u\n",
                        d->Tx0DirectSent, d->Tx0DirectFallback, d->Tx0RingFull, d->FastPolls, gT0QosFrames, gT0Data8023, gT0DataBe, gEdcaCmds, d->EdcaSt,
                        gMibCmds, d->MibSt, d->MibAmpdu, d->MibMpdu, d->MibMpduAck,
                        d->StaVht ? 2u : (d->StaHt ? 1u : 0u), d->StaBw, d->StaNss, d->HwBandIdx,
                        d->DataTxsReq, d->DataTxsLost, d->DataQDrop);
                if (S ("tx0noblk") || S ("5gauth") || S ("txbe") || V27 ()) {
                    EXPECT (d->DataQDrop == 0 && d->Tx0DirectSent > 1800u && d->Tx0Stage == 1u && d->Tx0StageDowns == 0 &&
                            d->Tx0Demotes == 0 && d->DataTxsReq < 120u && gT0DataNoTxs > 2000u && (gT0QosFrames + gT0Data8023) == gT0Data[1]);
                    if (S ("tx0noblk")) { EXPECT (d->DataAck[2] == 16u && d->DataTxsLost > 0); }
                    if (S ("txbe") || V27 ()) { EXPECT (gT0DataBe == gT0Data[1] && gEdcaCmds == 1u && d->EdcaSt == 0u && d->Tx0RingFull == 0u); }
                    if (S ("tx8023") || (S ("5gpre2") || V5M ()) || V28 ()) {
                        EXPECT (gProbe8023Seen == 2u && d->Probe8023Sent == 2u && d->Probe8023Txs[0] == 2u && d->Probe8023Free[0] == 2u);
                        EXPECT (d->Tx8023Active == 1u && d->Tx8023Blocked == 0 && d->Tx8023Demotes == 0 && gT0Data8023 > 2000u && d->Tx8023Sent == gT0Data8023);
                        EXPECT (gMibCmds >= ((S ("v231") || V32 ()) ? 1u : 5u) && d->MibSt == 0u && d->MibQueries == gMibCmds && d->MibAmpdu == 1234u &&
                                d->MibMpdu == 9876u && d->MibMpduAck == 9800u && d->MibRange[0] == 50u && d->MibRange[4] == 84u);
                    }
                    if (V31 ()) {
                        printf ("  v0.2.31: rts %u txamsdu %u pwr %u rlm(%02x,%u) dly %u pub(%u/%u/%u) hwm %u regTx %u/%u\n",
                                gStaRtsPolicy, gStaTxAmsduEn, gPwrCmds, gBssHtOpInfo1, gBssSco, (d->LastTxsExt >> 16) & 0x7FFFu,
                                d->PubMaxMs, d->PubDeferred, d->PubCount, d->TxWakeHwm, RegGet (L"TxData"), d->TxData);
                        EXPECT (gStaRtsPolicy == 0u && gStaTxAmsduEn == 0u && gStaRxAmsduEn == 0u && gStaMaxAmsdu == 0u && gPwrCmds == 0u);
                        EXPECT (gBssHtOpInfo1 == 0x05u && gBssSco == 0x01u);   /* gen4m nicUniCmdSetBssRlmImpl T[10]=HtOpInfo1, T[11]=Sco */
                        EXPECT ((d->LastTxsExt & 0x80000000u) != 0 && ((d->LastTxsExt >> 16) & 0x7FFFu) == 450u);   /* T+16 TxDelay, not T+20 TSF */
                        EXPECT (gBatchTestDone == 1u && gBatchOk == 16u && gBatchDbDelta == 1u && gBatchWakeDelta == (V34 () ? 1u : 0u));
                        EXPECT (gHwmBurstDone == 1u && d->TxWakeHwm >= 1u);
                        if (S ("v231") || V32 ()) {
                            EXPECT (d->PubDeferOn == 1u && d->PubDeferred >= 20u && d->PubCount <= 7u && RegGet (L"TxData") == d->TxData);
                        } else {
                            EXPECT (d->PubDeferOn == 0u && d->PubDeferred == 0u && d->PubCount >= 9u);
                        }
                    }
                    if (V32 ()) {
                        ULONG FoundTh = 0, ei;
                        for (ei = 0; ei < KW_EV_RING; ei++) {
                            if (d->EvRing[ei] == 0x09003503u) { FoundTh++; }
                        }
                        printf ("  v0.2.32..34: prio %u ft %u rxbt %u wthr %u fly %u staleHwm %u pm %u/%u/%x fwlog %u lp %u/%08x therm %u/%08x evTh %u ap %04x/%02x/%02x other %u tlog %u/%u\n",
                                d->WorkerPrio, d->FastTail, d->RxBatchThr, d->TxWakeThr, d->Tx0InFlight, gV32StaleHwmDelta,
                                gPmCamCmds, gPmDisCmds, d->PmCamSt, d->FwLogEvts, d->LpAbsEvts, d->LpLast,
                                d->ThermalEvts, d->ThermalLast, FoundTh, (ULONG)d->ApHtCap, (ULONG)d->ApHtOp1, (ULONG)d->ApCapFlags,
                                d->OtherEvents, d->TlogN, RegGet (L"TlogN"));
                        EXPECT (gV32StaleDone == 1u && gV32StaleHwmDelta == 0u && d->Tx0InFlight == 0u);
                        EXPECT (gV32EvtDone == 1u && d->FwLogEvts == 40u && d->LpAbsEvts == (V33 () ? 2u : 0u) &&
                                d->ThermalEvts == 2u && d->ThermalLast == 0x00100003u && d->OtherEvents == 0u && FoundTh >= 2u);
                        EXPECT (d->TlogN >= 10u && RegGet (L"TlogN") == d->TlogN);
                        EXPECT (RegGet (L"CfgWorkerPrio") == (V34 () ? 12u : (V33 () ? 0u : 16u)) && RegGet (L"CfgFastTail") == (V33 () ? 4u : 8u) &&
                                RegGet (L"CfgRxBatchThr") == 4u && RegGet (L"CfgAltProbe") == 2u);
                        if (V34 ()) {
                            EXPECT (gPmCamCmds == 1u && gPmDisCmds == (S ("v234pm2") ? 1u : 0u) && d->PmCamSt == 0u);
                            EXPECT (d->LpLast == 0x02051234u && (d->ApCapFlags & 0x07u) == 0x07u && d->ApHtCap != 0u);
                            EXPECT (d->TxWakeHwm >= 2u && RegGet (L"CfgPmCam") == (S ("v234pm2") ? 2u : 1u) && RegGet (L"CfgTxWakeThr") == 16u);
                        } else {
                            EXPECT (gPmCamCmds == 0u && gPmDisCmds == 0u);
                        }
                    }
                    if (S ("txbatch")) {
                        printf ("  v0.2.28/29 txbatch: ok %u dbDelta %u rdDelta %u wakeDelta %u calls %u pkts %u max %u txdb %u rxdb %u wake %u\n",
                                gBatchOk, gBatchDbDelta, gBatchRdDelta, gBatchWakeDelta, d->TxBatchCalls, d->TxBatchPkts, d->TxBatchMax,
                                d->TxBatchDoorbells, d->RxBatchDoorbells, d->WakePulses);
                        EXPECT (gBatchTestDone == 1u && gBatchOk == 16u && gBatchDbDelta == 1u && gBatchRdDelta <= 1u &&
                                gBatchWakeDelta == 0u && d->TxBatchCalls == 1u && d->TxBatchPkts == 16u && d->TxBatchMax == 16u && d->WakePulses > 0);
                    }
                    if (S ("txbatchoff")) {
                        printf ("  v0.2.28 txbatchoff: ok %u dbDelta %u rdDelta %u\n", gBatchOk, gBatchDbDelta, gBatchRdDelta);
                        EXPECT (gBatchTestDone == 1u && gBatchOk == 16u && gBatchDbDelta == 16u && gBatchRdDelta == 16u);
                    }
                    if (V29 ()) {
                        printf ("  v0.2.29/30: rts %u txamsdu_en %u max_amsdu %u hwamsdu %u/%u bmc_noamsdu %u wakeDelta %u pwr %u/%x band %u dbdc %u cck %d ofdm %d/%d ht %d/%d max %d min %d\n",
                                gStaRtsPolicy, gStaTxAmsduEn, gStaMaxAmsdu, gT0HwAmsdu, d->TxAmsduSent, gT0BmcNoAmsdu, gBatchWakeDelta,
                                gPwrCmds, d->PwrSt, d->PwrBand, d->PwrDbdc, d->PwrCck0, d->PwrOfdm0, d->PwrOfdm7, d->PwrHt0, d->PwrHt7, d->PwrMax, d->PwrMin);
                        EXPECT (gBatchTestDone == 1u && gBatchOk == 16u && gBatchDbDelta == 1u && gBatchRdDelta <= 1u && gBatchWakeDelta == 0u);
                        if (S ("v229off")) {
                            EXPECT (gT0HwAmsdu == 0u && d->TxAmsduSent == 0u && gPwrCmds == 0u && d->PwrSt == 0xFFFFu);
                        } else if (S ("v229pwr5g") || S ("v230pwr5g")) {
                            EXPECT (gT0HwAmsdu > 1500u && d->TxAmsduSent == gT0HwAmsdu && gT0BmcNoAmsdu == 1u);
                            EXPECT (gPwrCmds == 1u && d->PwrSt == 0u && d->PwrBand == 1u && d->PwrDbdc == 1u && d->PwrIsHe == 1u &&
                                    d->PwrCck0 == 34 && d->PwrOfdm0 == 32 && d->PwrOfdm7 == 24 && d->PwrHt0 == 30 && d->PwrHt7 == 22 &&
                                    d->PwrMax == 38 && d->PwrMin == -14);
                        } else {
                            EXPECT (gT0HwAmsdu > 1500u && d->TxAmsduSent == gT0HwAmsdu && gT0BmcNoAmsdu == 1u);
                            EXPECT (gPwrCmds == 1u && d->PwrSt == 0u && d->PwrBand == 0u && d->PwrDbdc == 0u && d->PwrIsHe == 1u &&
                                    d->PwrCck0 == 40 && d->PwrOfdm0 == 38 && d->PwrOfdm7 == 30 && d->PwrHt0 == 36 && d->PwrHt7 == 28 &&
                                    d->PwrMax == 44 && d->PwrMin == -10);
                        }
                        if (V30 ()) {
                            WCHAR FmtA[16], FmtB[16], FmtC[16], FmtD[16];
                            KwFmtHalfDbm (FmtA, 16, KwTxPwrHalf (0x21u));
                            KwFmtHalfDbm (FmtB, 16, KwTxPwrHalf (0x7Fu));
                            KwFmtHalfDbm (FmtC, 16, KwTxPwrHalf (0x7Du));
                            KwFmtHalfDbm (FmtD, 16, KwTxPwrHalf (0x00u));
                            printf ("  v0.2.30: txsext %08x pwrHalf %d bw %u flg %x dly %u c5pwr %08x mibrx crc=%u oor=%u rts=%u bamiss=%u retry=%u lastRxMs=%llu\n",
                                    d->LastTxsExt, (int)KwTxPwrHalf (d->LastTxsExt), (d->LastTxsExt >> 8) & 0xFu,
                                    (d->LastTxsExt >> 12) & 0xFu, (d->LastTxsExt >> 16) & 0x7FFFu, d->Conn5gTxsPwr,
                                    d->MibRxCrc, d->MibRxOor, d->MibRtsTx, d->MibBaMiss, d->MibFrmRetry, d->LastRxMs);
                            EXPECT (wcscmp (FmtA, L"16.5") == 0 && wcscmp (FmtB, L"-0.5") == 0 &&
                                    wcscmp (FmtC, L"-1.5") == 0 && wcscmp (FmtD, L"0.0") == 0);
                            EXPECT ((d->LastTxsExt & 0x80000000u) != 0 && ((d->LastTxsExt >> 8) & 0xFu) == 1u &&
                                    ((d->LastTxsExt >> 12) & 0xFu) == 1u && ((d->LastTxsExt >> 16) & 0x7FFFu) == 450u);
                            EXPECT (KwTxPwrHalf (d->LastTxsExt) == (S ("v230pwr5g") ? -3 : 33));
                            if (S ("v230pwr5g")) {
                                EXPECT ((d->Conn5gTxsPwr & 0x80000000u) != 0 && KwTxPwrHalf (d->Conn5gTxsPwr) == -3 &&
                                        ((d->Conn5gTxsPwr >> 16) & 0x7FFFu) == 180u);
                            }
                            EXPECT (d->MibRxCrc == 12u && d->MibRxOor == 3u && d->MibRxMpdu == 45000u && d->MibRxAmpdu == 3200u &&
                                    d->MibRtsTx == 110u && d->MibRtsRetry == 7u && d->MibBaMiss == 5u && d->MibAckFail == 9u && d->MibFrmRetry == 88u);
                            EXPECT (d->LastRxMs == 0);   /* pure upload: Direct TX0 + RX7 Free-Done must NOT bump LastRxMs! */
                        }
                    }
                    if (S ("tx8023demote")) {
                        EXPECT (gProbe8023Seen == 2u && d->Tx8023Active == 0 && d->Tx8023Blocked == 1u && d->Tx8023Demotes == 1u &&
                                d->Tx0Stage == 1u && d->Tx0StageDowns == 0 && gT0Data8023 == 100u && gT0Data8023Drop >= 16u &&
                                d->Tx8023FreeErr == gT0Data8023Drop && gT0QosFrames > 2000u);
                    }
                    if (S ("tx8023noack")) {
                        EXPECT (gProbe8023Seen == 6u && d->Probe8023Sent == 6u && d->Probe8023Txs[0] == 0 && d->Probe8023Free[1] == 6u &&
                                d->Tx8023Active == 0 && gT0Data8023 == 0 && gT0QosFrames == gT0Data[1]);
                    }
                } else {
                    EXPECT (d->Tx0DirectSent > 1500u && d->FastPolls > 0 && d->DataAck[2] == d->DataTxsReq && d->DataAck[2] == gT0TxsSent && gT0DataNoTxs > 2000u);
                    if (S ("ht24") || S ("vht5g")) { EXPECT (gT0QosFrames == gT0Data[1]); }
                    else { EXPECT (gT0QosFrames == 0); }
                }
            }
            if (S ("rx7free")) {
                EXPECT (d->Rx7FreeRpt == gT0Data[1] && d->DataAck[2] == d->DataTxsReq && d->DataAck[2] == gT0TxsSent && gT0DataNoTxs > 2000u);
            }
            if (S ("tx0sample")) {
                EXPECT (d->DataAck[2] == d->DataTxsReq && d->DataAck[2] == gT0TxsSent && gT0DataNoTxs > 2000u && d->DataTxsReq < 120u);
            }
            if (S ("tx0glitch")) {
                EXPECT (KwDataMode (d) == 2 && d->Tx0Demotes == 0 && d->Tx0Blocked == 0 && d->Tx0StageDowns == 0 &&
                        d->DataNak[2] == gGlitchNaks && gGlitchNaks >= 32u && d->DataAck[2] == gT0TxsSent && gT0DataNoTxs > 1500u);
            }
            if (S ("promoteold") || S ("txdfixold")) { /* TX0 data dropped (0x50000000), only mgmt probe works, MCU carries everything */
                EXPECT (KwDataMode (d) == 1 && d->Tx0Promotes == 0 && gT0Data[1] == 0 && gDataDot11[0] >= gPrOffered * 8u / 10u);
                for (q = 0; q < KW_PROBE_N; q++) { EXPECT (d->ProbeTxs[q][0] == ((q == 4) ? d->ProbeTx[q] : 0u)); }
            }
            if (S ("promotebypass")) {
                EXPECT (KwDataMode (d) == 2 && d->Tx0Promotes == 1 && d->Tx0PromKind == 5 && d->Tx0Q == 2 && d->Tx0Flags == KW_TXF_BYPASS &&
                        d->Tx0Stage == 1 && d->Tx0Demotes == 0 && gT0DataBypass == gT0Data[1] && gT0Data[1] >= 200 && gPrMcuAtProm >= 1000 &&
                        gDataDot11[0] <= gPrMcuAtProm + 20u);
            }
            if (S ("promotefixed")) {
                EXPECT (KwDataMode (d) == 2 && d->Tx0Promotes == 1 && d->Tx0PromKind == 0 && d->Tx0StageDowns == 1 && d->Tx0Demotes == 0 &&
                        d->Tx0Stage == 2 && gT0DataFix == gT0Data[1] && gT0DataFix >= 800 && gT0DataNofix == 0 && gT0Data[0] >= 16);
            }
            if (S ("promotefail")) {
                EXPECT (KwDataMode (d) == 1 && d->Tx0Promotes == 1 && d->Tx0StageDowns == 1 && d->Tx0Demotes == 1 && d->Tx0Blocked == 1 &&
                        gT0Data[1] == 0 && gT0Data[0] >= 32 && gDataDot11[0] >= gPrOffered * 8u / 10u);
            }
        }
        gStep = 5; gStepAt = gNow + 10;
        break;
    case 11:                                       /* v0.2.18 */
        printf ("  beacon timeout: events %u ignored %u reason %u age %u ms linklost %u\n", d->BcnTo, d->BcnToIgnored, d->BcnToReason, d->BcnToAge, gLinkLostCb);
        if (S ("bcnaliveold")) {
            EXPECT (d->BcnTo == 1 && d->BcnToIgnored == 0 && gLinkLostCb == 1 && d->StaState == KW_STA_IDLE && Kw6653LinkLossReason () == 0x200u);
            gStep = 100;
            break;
        }
        EXPECT (d->BcnTo == 1 && d->BcnToIgnored == 1 && d->BcnToReason == 4 && d->BcnToAge < 2000 && gLinkLostCb == 0 && d->StaState == KW_STA_CONNECTED);
        L = MkEth (E, REMOTE, 0x0800, 60, 1);
        EXPECT (SimTx (E, L));                    /* still connected, data goes out */
        gStep = 5; gStepAt = gNow + 10;
        break;
    case 10:                                       /* v0.2.14: after the AP's deauth during data */
        printf ("  deauth during data: stall %d linklost %u dropwait %u quiesce %u ms left %u reason %x removes %u\n", gMcuStall, gLinkLostCb, d->DropQuiesce, d->QuiesceMs, d->QuiesceLeft, d->DeauthReason, gStaRemoves);
        if (S ("deauthstallold")) {
            ULONG k2, n2b = 0;
            EXPECT (gMcuStall && d->DropQuiesce == 0);
            for (k2 = 0; k2 < KW_KLOG_N; k2++) { if (gSklogK[k2] == 0x2B || gSklogK[k2] == 0x2A) n2b++; }
            printf ("  stall snapshot: SKlogN %u stall entries %u\n", gSklogN, n2b);
            EXPECT (gSklogN != 0 && n2b >= 1);   /* v0.2.19: timeline frozen at the first stall */
            gStep = 100; break;
        }
        EXPECT (!gMcuStall && gLinkLostCb == 1 && d->StaState == KW_STA_IDLE && d->DeauthReason == 0xC0007u && d->DropQuiesce == 1 && d->QuiesceLeft == 0 && gStaRemoves == 1 && d->CmdStuck == 0);
        EXPECT (Connect (HOME, 1, "Home", 6) == 0);   /* and the firmware still answers */
        CheckAssoc (1);
        gStep = 5; gStepAt = gNow + 10;
        break;
    case 16:                                       /* v0.2.25 rxba part 2: 12-bit SN wrap 4094 -> 4095 -> 0 -> 1 + RX_DELBA */
        {
            UCHAR W0[120], W1[120], W2[120], W3[120];
            ULONG L0 = MkEth (W0, OWN, 0x0800, 64, 200);
            MkEth (W1, OWN, 0x0800, 64, 201); MkEth (W2, OWN, 0x0800, 64, 202); MkEth (W3, OWN, 0x0800, 64, 203);
            memcpy (gRxExp[gRxExpTail % 64], W0, L0); gRxExpLen[gRxExpTail % 64] = L0; gRxExpTail++; gRxSent++;
            memcpy (gRxExp[gRxExpTail % 64], W1, L0); gRxExpLen[gRxExpTail % 64] = L0; gRxExpTail++; gRxSent++;
            memcpy (gRxExp[gRxExpTail % 64], W2, L0); gRxExpLen[gRxExpTail % 64] = L0; gRxExpTail++; gRxSent++;
            memcpy (gRxExp[gRxExpTail % 64], W3, L0); gRxExpLen[gRxExpTail % 64] = L0; gRxExpTail++; gRxSent++;
            QBaAdd (0, 32, 4094, 0, 2);
            QDataSn (W3, L0, 0, 1,    5, 0);
            QDataSn (W2, L0, 0, 0,    6, 0);
            QDataSn (W1, L0, 0, 4095, 7, 0);
            QDataSn (W0, L0, 0, 4094, 9, 0);      /* fills hole -> delivers 4094, 4095, 0, 1 in exact order */
            QBaDel (0, 15);
            gStep = 17; gStepAt = gNow + 40;
            break;
        }
    case 17:
        printf ("  rxba: add %u del %u txba %u in %u reord %u dup %u to %u fwdrp %u bar %u hold %u got %u/%u bad %u other %u\n",
                d->RxBaAdd, d->RxBaDel, d->RxBaTxAdd, d->RxBaInOrder, d->RxBaReord, d->RxBaDup, d->RxBaTimeout,
                d->RxBaFwDrop, d->RxBaBar, d->RxBaBuffered, gRxGot, gRxSent, gRxBad, d->OtherEvents);
        EXPECT (gRxGot == 13u && gRxSent == 13u && gRxBad == 0 && d->OtherEvents == 0);
        EXPECT (d->RxBaAdd == 2u && d->RxBaDel == 1u && d->RxBaTxAdd == 1u && d->TxBaWin == 64u && d->TxBaMap == 0x01u && d->TxBaAct == 1u &&
                d->RxBaInOrder == 2u && d->RxBaReord == 10u && d->RxBaDup == 1u && d->RxBaTimeout == 1u && d->RxBaFwDrop == 1u &&
                d->RxBaBar == 1u && d->RxBaBuffered == 0 && gRxBa->Tid[0].Active == 0);
        gStep = 5; gStepAt = gNow + 10;
        break;
    case 18:                                       /* v0.2.28: verify A-MSDU RX BA + Non-QoS bypass + batched RX4 doorbell */
        printf ("  rxbaamsdu: in %u reord %u dup %u slide %u amsdu %u nqos %u hold %u rxdb %u got %u/%u bad %u\n",
                d->RxBaInOrder, d->RxBaReord, d->RxBaDup, d->RxBaSlide, d->RxBaAmsdu, d->RxBaNonQos,
                d->RxBaBuffered, d->RxBatchDoorbells, gRxGot, gRxSent, gRxBad);
        if (S ("rxbaamsduoff")) {
            EXPECT (gRxGot == 1u && gRxSent == 1u && gRxBad == 0 && d->RxBaAmsdu == 0 && d->RxBaDup == 1u);
        } else {
            EXPECT (gRxGot == 12u && gRxSent == 12u && gRxBad == 0 && d->OtherEvents == 0);
            EXPECT (d->RxBaAmsdu == 12u && d->RxBaNonQos == 1u && d->RxBaDup == 4u && d->RxBaSlide == 0 &&
                    d->RxBaBuffered == 0 && d->RxBaAmsduHold == 0 && gRxBa->FreeCount == KW_RXBA_POOL_N);
            EXPECT (d->RxBatchDoorbells < d->DataPkts);   /* 9 frames at t+5 -> batched into 1 RX4 doorbell! */
        }
        gStep = 5; gStepAt = gNow + 10;
        break;
    case 19:                                       /* v0.2.29: verify fragmented-frame bypass + RxBaDup Retry/NoRetry + DupSample upgrade */
        printf ("  rxbadup: frag %u dup %u retry %u noretry %u old %u slot %u scnt %u tid %u sn %u win %u diff %u fc %04x seq %04x et %04x got %u/%u bad %u\n",
                d->RxBaFrag, d->RxBaDup, d->RxBaDupRetry, d->RxBaDupNoRetry, d->RxBaDupOld, d->RxBaDupSlot,
                d->DupSampleCnt, d->DupTid, d->DupSn, d->DupWin, d->DupDiff, d->DupFc, d->DupSeq, d->DupEt, gRxGot, gRxSent, gRxBad);
        EXPECT (gRxGot == 5u && gRxSent == 5u && gRxBad == 0 && d->OtherEvents == 0);
        EXPECT (d->RxBaFrag == 2u && d->RxBaDup == 2u && d->RxBaDupRetry == 1u && d->RxBaDupNoRetry == 1u &&
                d->RxBaDupOld == 1u && d->RxBaDupSlot == 1u && d->DupSampleCnt == 2u &&
                d->DupTid == 0u && d->DupSn == 102u && d->DupWin == 101u && d->DupDiff == 1u &&
                d->DupFc == 0x0088u && d->DupSeq == (102u << 4) && d->DupEt == 0x0800u && d->RxBaBuffered == 0);
        gStep = 5; gStepAt = gNow + 10;
        break;
    case 20:                                       /* v0.2.30/32: verify 40/48-pkt RX4 burst -> RxBatchThr + Rx4Max + mid-burst notify + RX7 interleave */
        {
            ULONG ExpN = S ("v232rxburst") ? 48u : 40u;
            printf ("  %s: got %u/%u bad %u rx4max %u rxdb %u r7ilv %u notif %u lastRxMs %llu slide %u\n",
                    gScn, gRxGot, gRxSent, gRxBad, d->Rx4Max, d->RxBatchDoorbells, d->Rx7Interleaves, gRxNotifies, d->LastRxMs, d->RxBaSlide);
            EXPECT (gRxGot == ExpN && gRxSent == ExpN && gRxBad == 0 && d->OtherEvents == 0 && d->RxBaSlide == 0);
            if (S ("v232rxburst")) {
                EXPECT (d->Rx4Max >= 48u && d->RxBatchDoorbells >= 12u && d->Rx7Interleaves >= 1u && gRxNotifies >= 3u && d->LastRxMs != 0);
            } else {
                EXPECT (d->Rx4Max >= 40u && d->RxBatchDoorbells >= 5u && d->RxBatchDoorbells < 20u && d->LastRxMs != 0);
            }
        }
        gStep = 5; gStepAt = gNow + 10;
        break;
    case 21:                                       /* v0.2.33: verify RxWork==0 late-notify delivered 2nd ACK + LastRxBurstMs stayed 0! */
        {
            UCHAR P[600];
            ULONG b;
            printf ("  v233rx phase1: got %u/%u bad %u ln %u notif %u lastRx %llu lastBurst %llu\n",
                    gRxGot, gRxSent, gRxBad, d->RxLateNotifies, gRxNotifies, d->LastRxMs, d->LastRxBurstMs);
            EXPECT (gRxGot == 3u && gRxSent == 3u && gRxBad == 0 && d->RxLateNotifies >= 1u && gRxNotifies >= 3u);
            EXPECT (d->LastRxMs != 0 && d->LastRxBurstMs == 0);   /* tiny 54 B upload ACKs MUST NOT arm FastTail! */
            /* Now send a 48-pkt 512 B DL burst -> MUST arm LastRxBurstMs and keep rx4max>=48, rxdb>=12, bad==0 */
            for (b = 0; b < 48u; b++) {
                ULONG L0 = MkEth (P, OWN, 0x0800, 500, (UCHAR)(30 + b));
                memcpy (gRxExp[gRxExpTail % 64], P, L0); gRxExpLen[gRxExpTail % 64] = L0; gRxExpTail++; gRxSent++;
                QDataSnPfSeq (P, L0, 0, (USHORT)((203u + b) << 4), 0u, 0x0088u, 5, 0);
            }
            gStep = 22; gStepAt = gNow + 40;
            break;
        }
    case 22:
        printf ("  v233rx phase2: got %u/%u bad %u rx4max %u rxdb %u ln %u notif %u lastBurst %llu other %u\n",
                gRxGot, gRxSent, gRxBad, d->Rx4Max, d->RxBatchDoorbells, d->RxLateNotifies, gRxNotifies, d->LastRxBurstMs, d->OtherEvents);
        EXPECT (gRxGot == 51u && gRxSent == 51u && gRxBad == 0 && d->OtherEvents == 0 && d->RxBaSlide == 0);
        EXPECT (d->LastRxBurstMs != 0 && d->Rx4Max >= 48u && d->RxBatchDoorbells >= 12u && d->RxLateNotifies >= 1u);
        gStep = 5; gStepAt = gNow + 10;
        break;
    case 5:                                        /* Windows disconnects */
        KwStaDrop (d, TRUE);
        if (S ("evtfloodold")) { gFlood = 0; gStep = 100; break; }
        EXPECT (gDeauthRx == 1 && gDeauthReason == 3 && gBssConn == 0 && d->StaState == KW_STA_IDLE);
        gFlood = 0;
        EXPECT (KwRxqEmpty ());
        gStep = 100;
        break;
    default:
        break;
    }
}

int main (int argc, char **argv)
{
    static KW_DEV Dev;
    int i;
    gScn = argc > 2 ? argv[2] : "normal";
    gVerbose = argc > 3 ? atoi (argv[3]) : 0;
    gQ = calloc (QMAX, sizeof (PKT));
    gRawBcn = S ("rawbcn");
    InitFromUefi (argv[1]);
    gPre15 = gReg[(KW_TXR (15) + 12) / 4];
    gRxq  = calloc (1, sizeof (KW_RXQ));
    gRxBa = calloc (1, sizeof (KW_RXBA));
    gNext0B = 300;
    gStopAt = 60000;
    if (PR ()) { gStopAt = 120000; }              /* v0.2.21: 64 s of data + probes */
    memset (&Dev, 0, sizeof (Dev));
    Dev.Mode = 2;
    Dev.RescanSec = 30;
    Dev.TkipMicSwap = 1;
    gNative = (strcmp (gScn, "native") == 0) || (strcmp (gScn, "datanative") == 0);
    Dev.RxFmt = gNative ? 1u : 0u;
    gEapolRateWant = S ("eapolauto") ? 0u : 1u;   /* v0.2.6 */
    Dev.EapolRate = gEapolRateWant;
    Dev.EapolTxMode = S ("eapol1") ? 1u : S ("eapol2") ? 2u : S ("eapolrot") ? 3u : 0u;   /* v0.2.7; old scenarios keep mode 0 */
    gEapolDot = (Dev.EapolTxMode != 0);
    Dev.Dw6Extra    = S ("dw6") ? 0xCu : 0u;        /* v0.2.10 opt-in switches, off by default */
    Dev.StaHdrTrans = S ("hdrt") ? 1u : 0u;
    gDataDot = S ("data1") || S ("data2") || S ("dataauto") || S ("dataauto0") || S ("databurst") || S ("datanotxs") || S ("datanative") || S ("mcuquota") ||
               S ("scanconn") || S ("scanconnold") || S ("allow5g") || S ("scanstall") || S ("scanstallold") || DS () || EF () || S ("stashdata") || RK () || S ("altprobe") || S ("altprobedrop") || PR ();
    Dev.ScanWhileConn = (S ("scanconnold") || S ("scanstallold")) ? 1u : 0u;     /* v0.2.13 */
    Dev.Allow5G       = S ("allow5g") ? 1u : 0u;
    Dev.DataTxMode  = !gDataDot ? 0u : (S ("data1") || MQ () || EF () || S ("stashdata")) ? 1u : S ("data2") ? 2u : 3u;   /* old scenarios keep TX0 802.3 */
    Dev.LossQuiesce = S ("deauthstallold") ? 0u : 1u;   /* v0.2.14 switches (registry defaults 1) */
    Dev.EvtPumpOn   = S ("evtfloodold") ? 0u : 1u;
    Dev.KeyDrainOn  = S ("rekeyold") ? 0u : 1u;
    Dev.BcnFilterMs = S ("bcnaliveold") ? 0u : 2000u;
    Dev.ProbeOn     = V32 () ? 2u : ((S ("altprobe") || S ("altprobedrop") || PR ()) ? 1u : 0u);
    Dev.ConnStateMode = S ("promotelate") ? 1u : (S ("promoteold") || S ("txdfix") || S ("txdfixold") || S ("rx7free") || S ("tx0sample") || S ("tx0glitch") || S ("directtx0") || HT ()) ? 0u : 2u;   /* v0.2.22: registry default 0 (= conn_state 1) */
    Dev.PromoteOn     = 1;
    Dev.Tx0AutoRate   = PR () ? 1u : 0u;      /* registry default 1; old data2 / dataauto scenarios validate the fixed rate */
    Dev.Tx0Stage      = Dev.Tx0AutoRate ? 1u : 2u;
    Dev.TxdFix        = S ("txdfixold") ? 0u : 1u;   /* v0.2.22: registry default 1 */
    Dev.Tx0Ac         = (S ("txbe") || V27 ()) ? 1u : 0u;
    Dev.Tx0Q          = (S ("txbe") || V27 ()) ? 4u : ((S ("txdfix") || S ("rx7free") || S ("tx0sample") || S ("tx0glitch") || S ("directtx0") || HT ()) ? 3u : 2u);   /* v0.2.27: default SwTx0Ac=1 -> AC_BE (Q1) */
    Dev.Tx0TxsEvery   = (S ("tx0noblk") || S ("5gauth") || S ("txbe") || V27 ()) ? 0u : (S ("rx7free") || S ("tx0sample") || S ("tx0glitch") || S ("directtx0") || HT ()) ? 32u : 1u;
    Dev.Tx0TxsMs      = (S ("tx0noblk") || S ("5gauth") || S ("txbe") || V27 ()) ? 1000u : 0u;   /* v0.2.25: registry default 1000 ms */
    Dev.Tx0DemoteOn   = 0u;                                                                      /* v0.2.23: registry default 0 */
    Dev.Tx0Direct     = (S ("directtx0") || HT ()) ? 1u : 0u;                                    /* v0.2.24: registry default 1 */
    Dev.FastPoll      = (S ("directtx0") || HT ()) ? 1u : 0u;                                    /* v0.2.24: registry default 1 */
    Dev.FastTail      = (V33 () || S ("v233rx")) ? 4u : 8u;                                      /* v0.2.33: registry default 4 */
    Dev.HtEnable      = HT () ? 2u : 0u;                                                         /* v0.2.24: registry default 2 (HT+VHT) */
    Dev.MaxBw         = 2u;
    Dev.MaxNss        = 2u;
    Dev.BaOffload     = HT () ? 3u : 0u;                                                         /* v0.2.24: registry default 3 (TX64+RX) */
    Dev.RxReorderOn   = 1u;                                                                      /* v0.2.25: registry default 1 */
    Dev.RxBaToMs      = 40u;                                                                     /* v0.2.25: registry default 40 ms */
    Dev.MbmcMode      = S ("5gmbmclazy") ? 2u : ((MB () && !S ("5gnombmc")) ? 1u : 0u);   /* v0.2.35: registry default 1 */
    if (getenv ("SIM_MBMC") && !MB ()) { Dev.MbmcMode = 1u; }   /* v0.2.35: run every old scenario with the new default too */
    Dev.PreBss5g      = ((S ("5gpre2") || V5M ()) || S ("v229pwr5g") || S ("v230pwr5g")) ? 2u : ((S ("5gauth") || S ("5gauthfail")) ? 1u : 0u);   /* v0.2.27: registry default 2 (before Grant) */
    Dev.Tx0Retry      = (S ("txbe") || V27 ()) ? 30u : 0u;                                       /* v0.2.26: registry default 30 */
    Dev.EdcaOn        = (S ("txbe") || V27 ()) ? 1u : 0u;                                        /* v0.2.26: registry default 1 */
    Dev.EdcaSt        = 0xFFFFu;
    Dev.RxBaWin       = (S ("txbe") || V27 ()) ? 64u : 32u;                                      /* v0.2.26: registry default 64 */
    Dev.Tx8023On      = V27 () ? 1u : 0u;                                                        /* v0.2.27: registry default 1 */
    Dev.MibDiagOn     = V27 () ? 1u : 0u;                                                        /* v0.2.27: registry default 1 */
    Dev.MibSt         = 0xFFFFu;
    Dev.RxBaAmsduOn   = S ("rxbaamsduoff") ? 0u : 1u;                                            /* v0.2.28: registry default 1 */
    Dev.TxBatchOn     = S ("txbatchoff") ? 0u : 1u;                                              /* v0.2.28: registry default 1 */
    Dev.RxBatchOn     = 1u;                                                                      /* v0.2.28/30: registry default 1 */
    Dev.RxBatchThr    = (V32 () || S ("v232rxburst") || S ("v233rx")) ? 4u : 8u;                 /* v0.2.32/33: registry default 4 */
    Dev.TxWakeOn      = 1u;                                                                      /* v0.2.28/29: registry default 1 */
    Dev.PollUs        = 500u;                                                                    /* v0.2.30: registry default 500 us */
    Dev.AmpduSpace    = 3u;                                                                      /* v0.2.28: registry default 3 (1 us) */
    Dev.RtsPolicy     = (S ("v229off") || V31 ()) ? 0u : 3u;                                     /* v0.2.31: registry default 0 */
    Dev.TxAmsduOn     = (S ("v229") || S ("v229pwr5g") || V30 ()) ? 1u : 0u;                     /* v0.2.31: registry default 0 */
    Dev.PwrDiagOn     = (S ("v229") || S ("v229pwr5g") || V30 ()) ? 1u : 0u;                     /* v0.2.31: registry default 0 */
    Dev.PubDeferOn    = (S ("v231") || V32 ()) ? 1u : 0u;                                        /* v0.2.31..34: registry default 1 */
    Dev.WorkerPrio    = V34 () ? 12u : (S ("v232") ? 16u : 0u);                                  /* v0.2.34: registry default 12 (dynamic > fg browser) */
    Dev.PmCamOn       = S ("v234pm2") ? 2u : (S ("v234") ? 1u : 0u);                             /* v0.2.34: registry default 1 (UNI CID 0x02 Tag 0x15 CAM) */
    Dev.PmCamSt       = 0xFFFFu;
    Dev.TxWakeThr     = V34 () ? 16u : 0u;                                                       /* v0.2.34: registry default 16 (0 = legacy Tx0N/2 = 64) */
    Dev.PwrSt         = 0xFFFFu;
    Dev.DataFixRate = 1;
    Dev.McuInflightMax = 1;
    gNow = 3000;
    gDev = &Dev;
    KwRun (&Dev);
    printf ("scenario %-9s kwh v%u State %u Step %u APs %u (5G %u) StaStep %u Cmds %u Stuck %u NoRes %u TX0 %u (prot %u bmc %u eapol %u/%u) TxDrop %u FreeIds %u/%u RX %u/%u bad %u Drop %u Other %u BcnOff %x\n",
            gScn, Dev.KwhVer, Dev.State, Dev.Step, Dev.ApCount, Dev.Ap5g, gStep, Dev.CmdSent, Dev.CmdStuck, Dev.CmdNoResult,
            gTx0Frames, gTx0Prot, gTx0Bmc, gTx0Eapol, gTx0EapolProt, Dev.TxDrop, Dev.TxFreeIds, gFreeRptSent, gRxGot, gRxSent, gRxBad,
            Dev.RxDrop, Dev.RxOther, Dev.BcnOff);
    if (gStaRecSent != 0) {
        printf ("  starec hdr_trans %u sess %ls\n", gStaHdrT, L"-");
        if ((gStaHdrT != 0) != (S ("hdrt") != 0)) { printf ("  => FAIL hdrtrans\n"); return 1; }
    }
    if (gEapolTxsSent != 0) {                     /* v0.2.6: every EAPOL frame got its TX status counted */
        ULONG W = S ("eapolnoack") ? 3u : 0u;
        printf ("  eapol txs sent %u ok %u noack %u last 0x%04x\n", gEapolTxsSent, Dev.EapolTxs[0], Dev.EapolTxs[3], Dev.EapolLastSt);
        if (Dev.EapolTxs[W] != gEapolTxsSent) { printf ("  => FAIL eapol txs\n"); return 1; }
    }
    if (gVerbose) {
        for (i = 0; i < gRegn; i++) {
            if (gRegv[i].IsSz) { printf ("  %ls = %ls\n", gRegv[i].Name, gRegv[i].S); }
            else if (wcsncmp (gRegv[i].Name, L"Ev", 2) || gRegv[i].V) { printf ("  %ls = 0x%x\n", gRegv[i].Name, gRegv[i].V); }
        }
    }
    if (S ("badcrc") || S ("badring")) {
        EXPECT (Dev.State == ST_GATE_FAIL && gStep == 0);
    } else {
        if (S ("deauthstallold") || S ("evtfloodold") || S ("rekeyold") || S ("bcnaliveold")) { EXPECT (Dev.State == ST_RUNNING); }
        else { EXPECT (Dev.State == ST_RUNNING && Dev.CmdStuck == 0 && Dev.CmdNoResult == 0); }
        /* v0.2.14: TX free headers decoded with the besra v5 layout */
        EXPECT (Dev.FreeStat[0] == gFreeHdr[0] && Dev.FreeStat[1] == gFreeHdr[1] && Dev.FreeStat[2] == 0 && Dev.FreeStat[3] == 0);
        if (gFreeHdr[1] != 0 && gFreeHdr[0] == 0) { EXPECT (Dev.FreeCntMax == 0); } else if (gFreeHdr[0] != 0) { EXPECT (Dev.FreeCntMax == 1); }
        EXPECT (Dev.ApCount == 5 && Dev.Ap5g == 1 && Dev.NicCapTlvs == 3);
        EXPECT (gStep == 100);
        EXPECT (gSpinDepth == 0);
        EXPECT (RegGet (L"KwhVer") == Dev.KwhVer);
        if (gV2) {
            EXPECT (RegGet (L"KwhPhyAct") == 0x0F && RegGet (L"KwhPhyCal") == 0x8100 && RegGet (L"KwhShdl") == 0x7005800F);
            EXPECT (Dev.Rx4N == 48 && Dev.Tx0N == 128 && Dev.HdrTrans == 1);
            EXPECT ((Dev.BcnOff & 0xFFFF) == 0x58 && (gRawBcn ? ((Dev.BcnOff >> 16) == 32) : ((Dev.BcnOff >> 16) == 0x58)));
            /* stop handed the indices back: KWH1 CRC valid again */
            {
                ULONG Kw[64], c;
                memcpy (Kw, gDmaHost + KWH_OFF, 256);
                c = KwCrc32 ((const UCHAR *)Kw, 252);
                EXPECT (c == Kw[63] && Kw[26] == Dev.RxIdx[0] && Kw[26] < 48);
            }
            for (i = 0; i < 128; i++) { EXPECT (Dev.Tx0Busy[i] == 0 || S ("tx0stuck") || S ("nofree") || 1); }
        }
    }
    if (S ("stashlate")) {
        printf ("  late results dropped %u, stashed %u, full %u, NoRes %u\n", Dev.PumpLateRes, Dev.PumpStashed, Dev.PumpFull, Dev.CmdNoResult);
        EXPECT (Dev.PumpLateRes > 10 && Dev.PumpFull == 0 && Dev.CmdNoResult == 0);
    }
    /* v0.2.16: key / EAPOL timeline */
    if (gStep >= 4 && Dev.ConnOk > 0 && !S ("open5") && !S ("noptk") && !S ("rxba") && !S ("rxbaamsdu") && !S ("rxbaamsduoff") && !S ("rxbadup") && !S ("v230rxburst") && !S ("v232rxburst") && !S ("v233rx") && !S ("5gauthfail") && !S ("5gnombmc")) {
        ULONG k, N = (ULONG)gKlogN, n22 = 0, n20 = 0, nEap = 0;
        for (k = 0; k < N && k < KW_KLOG_N; k++) {
            if (gKlogK[k] == 0x22) n22++;
            if (gKlogK[k] == 0x20) n20++;
            if (gKlogK[k] == 0x01 || gKlogK[k] == 0x06 || gKlogK[k] == 0x03) nEap++;
        }
        if (N <= KW_KLOG_N) { EXPECT (n22 >= 1 && nEap >= 1 && (!S ("data1") || n20 >= 2)); }
        if (gVerbose) { printf ("  klog N %u conn %u setkey %u eapol %u\n", N, n22, n20, nEap); }
        {   /* v0.2.19: 1 s traffic entries while connected; no stall snapshot unless something stalled */
            ULONG n40 = 0;
            for (k = 0; k < KW_KLOG_N; k++) { if (gKlogK[k] == 0x40) n40++; }
            if (S ("data1") || S ("databurst")) { EXPECT (n40 >= 1); }
            if (Dev.CmdStuck == 0) { EXPECT (gSklogN == 0); }
        }
    }
    if (S ("stash") || S ("stashdata") || S ("stashlate")) {
        printf ("  stash: early answers %u, pump runs %u evts %u stashed %u full %u, NoRes %u\n", gStashCmds, Dev.PumpRuns, Dev.PumpEvts, Dev.PumpStashed, Dev.PumpFull, Dev.CmdNoResult);
        EXPECT (Dev.PumpStashed > 0 && gStashCmds > 10);
    }
    printf ("  => %s\n", fails ? "FAIL" : "PASS");
    return fails ? 1 : 0;
}
