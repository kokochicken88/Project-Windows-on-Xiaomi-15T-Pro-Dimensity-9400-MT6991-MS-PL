// Copyright (c) Microsoft Corporation. All rights reserved

#include "pch.hpp"
#include "netvadapter.h"
#include "txqueue.h"
#if defined(_KERNEL_MODE)
#include "../../../wlan/wificx/drivercode/kw6653.h"

// klimt v0.2: only the station adapter (the one that got the MT6653 MAC in WifiNetvAdapter::AdapterStart) uses
// the real data path; any other adapter (Wi-Fi Direct / secondary port) keeps the sample's ENL loopback
static
bool
KwIsStationQueue(
    NetvAdapter const & Adapter
)
{
    UCHAR mac[6] = {};
    return (Kw6653DataPathReady() != FALSE) && (Kw6653GetOwnMac(mac) != FALSE) &&
           (RtlCompareMemory(mac, Adapter.CurrentAddress.Address, 6) == 6);
}
#endif

NetvTxQueue::NetvTxQueue(
    NETPACKETQUEUE Handle,
    NetvAdapter & Adapter
) noexcept
    : NetvQueue{Handle, Adapter, NetTxQueueGetRingCollection(Handle)}
{
    NET_EXTENSION_QUERY extension;
    NET_EXTENSION_QUERY_INIT(
        &extension,
        NET_FRAGMENT_EXTENSION_VIRTUAL_ADDRESS_NAME,
        NET_FRAGMENT_EXTENSION_VIRTUAL_ADDRESS_VERSION_1,
        NetExtensionTypeFragment);

    NetTxQueueGetExtension(m_handle, &extension, &VirtualAddressExtension);

    NET_EXTENSION_QUERY_INIT(
        &extension,
        NET_PACKET_EXTENSION_GSO_NAME,
        NET_PACKET_EXTENSION_GSO_VERSION_1,
        NetExtensionTypePacket);

    NetTxQueueGetExtension(m_handle, &extension, &UsoExtension);

    EnlQueueHandle = EnlCreateQueue(Handle, TX);
#if defined(_KERNEL_MODE)
    KwMode = KwIsStationQueue(Adapter);
    Kw6653QStat(0, KwMode ? 1 : 1000);              // v0.2.4: KW-mode TX queues + 1000 x ENL TX queues
#endif
}

// klimt v0.2.28: batch posted packets into KW6653_TX_PKT[32] (zero-copy for 1..4 fragments, fallback to KwBuf for >4)
// so Kw6653DataTxBatch acquires gTxLock once, converts directly, and rings the TX0 PCIe doorbell ONCE per burst.
_Use_decl_annotations_
void
NetvTxQueue::KwAdvance(
    bool Send
)
{
    auto fr = GetFragmentRing();
    auto pi = NetRingGetAllPackets(m_rings);
#if defined(_KERNEL_MODE)
    static_assert(sizeof(KwBatchMem) >= sizeof(KW6653_TX_PKT) * KW6653_TX_BATCH_MAX, "KwBatchMem too small");
    auto *batch = reinterpret_cast<KW6653_TX_PKT *>(KwBatchMem);
    ULONG batchN = 0;
    ULONG totalPkts = 0;
    ULONG totalOk = 0;
    ULONG totalDrop = 0;

    auto flushBatch = [&]() {
        if (batchN == 0)
        {
            return;
        }
        ULONG ok = Kw6653DataTxBatch(batch, batchN);
        totalOk += ok;
        totalDrop += (batchN - ok);
        batchN = 0;
    };
#endif

    for (; NetPacketIteratorHasAny(&pi); NetPacketIteratorAdvance(&pi))
    {
        auto packet = NetPacketIteratorGetPacket(&pi);
        if (packet->FragmentCount == 0)
        {
            continue;
        }

        auto fi = NetPacketIteratorGetFragments(&pi);
#if defined(_KERNEL_MODE)
        totalPkts++;
        if (!Send || packet->Ignore)
        {
            for (; NetFragmentIteratorHasAny(&fi); NetFragmentIteratorAdvance(&fi))
            {
            }
            totalDrop++;
            fr->BeginIndex = NetFragmentIteratorGetIndex(&fi);
            continue;
        }

        if (packet->FragmentCount <= KW6653_TX_FRAG_MAX)
        {
            KW6653_TX_PKT pkt = {};
            bool fits = true;
            for (; NetFragmentIteratorHasAny(&fi); NetFragmentIteratorAdvance(&fi))
            {
                auto fragment = NetFragmentIteratorGetFragment(&fi);
                auto va = NetExtensionGetFragmentVirtualAddress(&VirtualAddressExtension, NetFragmentIteratorGetIndex(&fi));
                ULONG fl = static_cast<ULONG>(fragment->ValidLength);
                if (fl == 0)
                {
                    continue;
                }
                if (!fits || (pkt.FragCnt >= KW6653_TX_FRAG_MAX) || (fl > sizeof(KwBuf) - pkt.TotalLen))
                {
                    fits = false;
                    continue;
                }
                pkt.Frag[pkt.FragCnt] = static_cast<UCHAR const *>(va->VirtualAddress) + fragment->Offset;
                pkt.FragLen[pkt.FragCnt] = fl;
                pkt.FragCnt++;
                pkt.TotalLen += fl;
            }

            if (fits && (pkt.TotalLen >= 14))
            {
                batch[batchN++] = pkt;
                if (batchN >= KW6653_TX_BATCH_MAX)
                {
                    flushBatch();
                }
            }
            else
            {
                totalDrop++;
            }
        }
        else
        {
            flushBatch();
            ULONG len = 0;
            bool fits = true;
            for (; NetFragmentIteratorHasAny(&fi); NetFragmentIteratorAdvance(&fi))
            {
                auto fragment = NetFragmentIteratorGetFragment(&fi);
                auto va = NetExtensionGetFragmentVirtualAddress(&VirtualAddressExtension, NetFragmentIteratorGetIndex(&fi));
                ULONG fl = static_cast<ULONG>(fragment->ValidLength);
                if (!fits || (fl > sizeof(KwBuf) - len))
                {
                    fits = false;
                    continue;
                }
                RtlCopyMemory(KwBuf + len, static_cast<UCHAR const *>(va->VirtualAddress) + fragment->Offset, fl);
                len += fl;
            }

            if (fits && (len >= 14) && Kw6653DataTx(KwBuf, len))
            {
                totalOk++;
            }
            else
            {
                totalDrop++;
            }
        }
#else
        UNREFERENCED_PARAMETER(Send);
        for (; NetFragmentIteratorHasAny(&fi); NetFragmentIteratorAdvance(&fi))
        {
        }
        KwTxDrop++;
#endif

        fr->BeginIndex = NetFragmentIteratorGetIndex(&fi);
    }

#if defined(_KERNEL_MODE)
    flushBatch();
    if (totalPkts != 0)
    {
        KwTxOk += totalOk;
        KwTxDrop += totalDrop;
        Kw6653QStat(2, static_cast<LONG>(totalPkts));
        if (totalOk != 0)
        {
            Kw6653QStat(3, static_cast<LONG>(totalOk));
        }
        if (totalDrop != 0)
        {
            Kw6653QStat(4, static_cast<LONG>(totalDrop));
        }
    }
#endif

    NetPacketIteratorSet(&pi);
    fr->NextIndex = fr->BeginIndex;
    GetPacketRing()->NextIndex = GetPacketRing()->BeginIndex;
}

_Use_decl_annotations_
void
NetvTxQueue::Destroy(
    void
)
{
    EnlDestroyQueue(EnlQueueHandle, TX);
}

void
NetvTxQueue::Start(
    void
)
{
    auto link = NetvEnlMLink[m_adapter.EnlIndex].LinkHandle[0];
    auto port = &link->Ports[m_adapter.EnlPortIndex];
    auto queue = &port->TxQueue[0];

    NT_ASSERT(queue->State == Stopped);

    queue->QueueNext = queue->QueueEnd = 0U;

    if (KwMode)
    {
        return;                                     // klimt v0.2: the ENL thread must never touch this queue's rings
    }

    EnlIndicateQueueState(EnlQueueHandle, Started);
}

void
NetvTxQueue::Stop(
    void
)
{
    EnlIndicateQueueState(EnlQueueHandle, Stopped);
}

_Use_decl_annotations_
void
NetvTxQueue::Advance(
    void
)
{
    if (KwMode)
    {
#if defined(_KERNEL_MODE)
        Kw6653QStat(1, 1);
#endif
        KwAdvance(true);
        return;
    }

    auto pr = GetPacketRing();
    auto pi = NetRingGetAllPackets(m_rings);

    // drain Tx packets
    for (; NetPacketIteratorHasAny(&pi); NetPacketIteratorAdvance(&pi))
    {
        auto packet = NetPacketIteratorGetPacket(&pi);
        if (! packet->Scratch)
        {
            break;
        }

        auto fi = NetPacketIteratorGetFragments(&pi);
        for (; NetFragmentIteratorHasAny(&fi); NetFragmentIteratorAdvance(&fi))
        {
            continue;
        }

        m_rings->Rings[NetRingTypeFragment]->BeginIndex =
            NetFragmentIteratorGetIndex(&fi);
    }

    NetPacketIteratorSet(&pi);

    // post Tx packets
    EnlRingDoorBell(EnlQueueHandle, pr->EndIndex);
}

_Use_decl_annotations_
void
NetvTxQueue::Cancel(
    void
)
{
    if (KwMode)
    {
        KwAdvance(false);
        return;
    }

    auto ringBuffer = GetPacketRing();

    EnlRingDoorBell(EnlQueueHandle, ringBuffer->EndIndex);
}

_Use_decl_annotations_
void
NetvTxQueue::SetNotify(
    bool NotificationEnabled
)
{
    // KW mode completes every packet inside Advance, so there is never anything to notify about
    EnlArmInterrupt(EnlQueueHandle, KwMode ? false : NotificationEnabled);
}
