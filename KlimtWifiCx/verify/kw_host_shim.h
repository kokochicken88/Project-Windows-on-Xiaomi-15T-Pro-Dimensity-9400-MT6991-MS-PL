/* SPDX-License-Identifier: MS-PL
 * Copyright (c) 2026 Ko_KO_CHICKEN */
/* Host-side shim for kw6653_v0_2.c (v0.1 shim + spin locks / interlocked): replaces the kernel layer with a fake MT6653/WFDMA model. */
#ifndef KW_HOST_SHIM_H
#define KW_HOST_SHIM_H
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <stdarg.h>
#include <wchar.h>
#ifdef _MSC_VER
#include <intrin.h>
#endif

typedef unsigned char      UCHAR;
typedef char               CHAR;
typedef unsigned short     USHORT;
typedef unsigned int       ULONG;
typedef unsigned long long ULONGLONG;
typedef long long          LONGLONG;
typedef unsigned char      BOOLEAN;
typedef size_t             SIZE_T;
typedef void               VOID;
typedef void              *PVOID;
typedef wchar_t            WCHAR;
typedef int                NTSTATUS;
typedef int                LONG;
typedef const wchar_t     *PCWSTR;
#define TRUE  1
#define FALSE 0
#define PAGE_SIZE          0x1000u
#define PAGE_READWRITE     0x04u
#define PAGE_NOCACHE       0x200u
#define PAGE_WRITECOMBINE  0x400u
#define RtlZeroMemory(d, n)       memset ((d), 0, (n))
#define RtlCopyMemory(d, s, n)    memcpy ((d), (s), (n))
static inline SIZE_T RtlCompareMemory (const void *a, const void *b, SIZE_T n)
{
    SIZE_T i;
    for (i = 0; i < n && ((const UCHAR *)a)[i] == ((const UCHAR *)b)[i]; i++) {
    }
    return i;
}

/* model API (sim_main.c) */
volatile VOID *KwMap (ULONGLONG Phys, SIZE_T Size, ULONG Protect);
VOID           KwUnmap (volatile VOID *Va, SIZE_T Size);
struct _KW_DEV;
ULONG          SimBarRd (ULONG Off);
VOID           SimBarWr (ULONG Off, ULONG Val);
ULONG          KwPhysRd (ULONGLONG Page, ULONG Off);
BOOLEAN        KwStopping (VOID);
VOID           KwSleepMs (ULONG Ms);
static inline VOID KwYield (VOID) { KwSleepMs (1); }
ULONGLONG      KwNowMs (VOID);
VOID           KwBarrier (VOID);
VOID           KwRegDword (PCWSTR Name, ULONG V);
VOID           KwRegSz (PCWSTR Name, PCWSTR S);
static inline VOID KwRegBeginPublish (VOID) { }
static inline VOID KwRegEndPublish (VOID) { }
int            KwPrintW (WCHAR *Buf, size_t Cch, PCWSTR Fmt, ...);
#define KwRd(d, Off)       SimBarRd (Off)
#define KwWr(d, Off, Val)  SimBarWr ((Off), (Val))
static inline VOID KwLockAps (VOID) { }
static inline VOID KwUnlockAps (VOID) { }
#ifdef _MSC_VER
#define InterlockedExchange(p, v) _InterlockedExchange ((volatile long *)(p), (long)(v))
#define InterlockedIncrement(p) _InterlockedIncrement ((volatile long *)(p))
#define InterlockedExchangeAdd(p, v) _InterlockedExchangeAdd ((volatile long *)(p), (long)(v))
#define InterlockedDecrement(p) _InterlockedDecrement ((volatile long *)(p))
#define InterlockedCompareExchange(p, x, c) _InterlockedCompareExchange ((volatile long *)(p), (long)(x), (long)(c))
#else
#define InterlockedExchange(p, v) __atomic_exchange_n ((p), (v), __ATOMIC_SEQ_CST)
#define InterlockedIncrement(p) __atomic_add_fetch ((p), 1, __ATOMIC_SEQ_CST)
#define InterlockedExchangeAdd(p, v) __atomic_fetch_add ((p), (v), __ATOMIC_SEQ_CST)
#define InterlockedDecrement(p) __atomic_sub_fetch ((p), 1, __ATOMIC_SEQ_CST)
#define InterlockedCompareExchange(p, x, c) __sync_val_compare_and_swap ((p), (c), (x))
#endif
typedef ULONG KSPIN_LOCK;
typedef UCHAR KIRQL;
extern int gSpinDepth;
#define KeAcquireSpinLock(l, i) do { (void)(l); *(i) = 0; if (gSpinDepth++ != 0) { fprintf (stderr, "SIM: nested spin lock\n"); exit (11); } } while (0)
#define KeReleaseSpinLock(l, i) do { (void)(l); (void)(i); gSpinDepth--; } while (0)
VOID SimStaHook (struct _KW_DEV *d);
#endif
