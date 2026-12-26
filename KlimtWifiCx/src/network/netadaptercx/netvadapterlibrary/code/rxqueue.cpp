// Copyright (c) Microsoft Corporation. All rights reserved

#include "pch.hpp"
#include "netvadapter.h"
#include "rxqueue.h"
#include "memory.h"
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

// MT6653 worker thread: frames are waiting and the queue asked to be notified
static
VOID
KwRxNotify(
    PVOID Context
)
{
    Kw6653QStat(12, 1);
    NetRxQueueNotifyMoreReceivedPacketsAvailable(static_cast<NETPACKETQUEUE>(Context));
}
#endif

static
void
CheckForWakeFrame(
    NetvRxQueue * rx
)
{
    NET_RING_FRAGMENT_ITERATOR fi = NetRingGetAllFragments(rx->m_rings);

    if (! NetFragmentIteratorHasAny(&fi))
    {
        return;
    }

    auto *fragment = NetFragmentIteratorGetFragment(&fi);
    auto *rxVirtualAddress = NetExtensionGetFragmentVirtualAddress(
        &rx->VirtualAddressExtension,
        NetFragmentIteratorGetIndex(&fi));

    auto *fragmentBuffer = reinterpret_cast<unsigned char *>(rxVirtualAddress->VirtualAddress) + fragment->Offset;

    fragment->ValidLength = EnlCopyWakeFrame(
        NetvEnlMLink[rx->m_adapter.EnlIndex].LinkHandle[0],
        fragmentBuffer,
        fragment->Capacity);

    // If there was a pending wake frame mark this fragment as complete, the normal advance code will get to it
    fragment->Scratch = fragment->ValidLength > 0 ? 1 : 0;

    rx->CheckedWakeFrame = true;
}


NetvRxQueue::NetvRxQueue(
    NETPACKETQUEUE Handle,
    NetvAdapter & Adapter
)
    : NetvQueue{Handle, Adapter, NetRxQueueGetRingCollection(Handle)}
{
    NET_EXTENSION_QUERY extension;

    NET_EXTENSION_QUERY_INIT(
        &extension,
        NET_FRAGMENT_EXTENSION_VIRTUAL_ADDRESS_NAME,
        NET_FRAGMENT_EXTENSION_VIRTUAL_ADDRESS_VERSION_1,
        NetExtensionTypeFragment);

    NetRxQueueGetExtension(m_handle, &extension, &VirtualAddressExtension);

    NET_EXTENSION_QUERY_INIT(
        &extension,
        NET_PACKET_EXTENSION_RSC_NAME,
        NET_PACKET_EXTENSION_RSC_VERSION_2,
        NetExtensionTypePacket);

    NetRxQueueGetExtension(m_handle, &extension, &UdpRscExtension);

    NET_EXTENSION_QUERY_INIT(
        &extension,
        NET_PACKET_EXTENSION_CHECKSUM_NAME,
        NET_PACKET_EXTENSION_CHECKSUM_VERSION_1,
        NetExtensionTypePacket);

    NetRxQueueGetExtension(m_handle, &extension, &RxXSumExtension);

    EnlQueueHandle = EnlCreateQueue(Handle, RX);
#if defined(_KERNEL_MODE)
    KwMode = KwIsStationQueue(Adapter);
    Kw6653QStat(8, KwMode ? 1 : 1000);              // v0.2.4: KW-mode RX queues + 1000 x ENL RX queues
    if (KwMode)
    {
        Kw6653SetRxNotify(KwRxNotify, Handle);
    }
#endif
}

// klimt v0.2: fill posted buffers with 802.3 frames popped from the MT6653 core, one fragment per packet
void
NetvRxQueue::KwAdvance(
    void
)
{
    NET_RING_PACKET_ITERATOR pi = NetRingGetAllPackets(m_rings);
    NET_RING_FRAGMENT_ITERATOR fi = NetRingGetAllFragments(m_rings);

#if defined(_KERNEL_MODE)
    while (NetFragmentIteratorHasAny(&fi) && NetPacketIteratorHasAny(&pi))
    {
        auto fragment = NetFragmentIteratorGetFragment(&fi);
        auto va = NetExtensionGetFragmentVirtualAddress(&VirtualAddressExtension, NetFragmentIteratorGetIndex(&fi));
        ULONG cap = static_cast<ULONG>(fragment->Capacity);
        ULONG len = Kw6653DataRxPop(static_cast<UCHAR *>(va->VirtualAddress), cap);
        if (len == 0)
        {
            break;
        }

        fragment->Offset = 0;
        fragment->ValidLength = len;

        auto packet = NetPacketIteratorGetPacket(&pi);
        packet->FragmentIndex = NetFragmentIteratorGetIndex(&fi);
        packet->FragmentCount = 1;
        packet->Layout = {};
        if (RxXSumExtension.Enabled)
        {
            auto xsum = NetExtensionGetPacketChecksum(&RxXSumExtension, NetPacketIteratorGetIndex(&pi));
            xsum->Layer2 = NetPacketRxChecksumEvaluationNotChecked;
            xsum->Layer3 = NetPacketRxChecksumEvaluationNotChecked;
            xsum->Layer4 = NetPacketRxChecksumEvaluationNotChecked;
        }

        KwRxOk++;
        Kw6653QStat(10, 1);
        NetFragmentIteratorAdvance(&fi);
        NetPacketIteratorAdvance(&pi);
    }
#endif

    NetFragmentIteratorSet(&fi);
    NetPacketIteratorSet(&pi);
    GetFragmentRing()->NextIndex = GetFragmentRing()->BeginIndex;
    GetPacketRing()->NextIndex = GetPacketRing()->BeginIndex;
}

_Use_decl_annotations_
void
NetvRxQueue::Destroy(
    void
)
{
#if defined(_KERNEL_MODE)
    if (KwMode)
    {
        Kw6653SetRxNotify(nullptr, nullptr);
    }
#endif
    EnlDestroyQueue(EnlQueueHandle, RX);
}

void
NetvRxQueue::Start(
    void
)
{
    auto link = NetvEnlMLink[m_adapter.EnlIndex].LinkHandle[0];
    auto port = &link->Ports[m_adapter.EnlPortIndex];
    auto queue = &port->RxQueue[0];

    WDFVERIFY(queue->State == Stopped);

    queue->QueueNext = queue->QueueEnd = 0U;

    if (KwMode)
    {
        return;                                     // klimt v0.2: the ENL thread must never touch this queue's rings
    }

    EnlIndicateQueueState(EnlQueueHandle, Started);
}

void
NetvRxQueue::Stop(
    void
)
{
    EnlIndicateQueueState(EnlQueueHandle, Stopped);
}

_Use_decl_annotations_
void
NetvRxQueue::Advance(
    void
)
{
    if (KwMode)
    {
#if defined(_KERNEL_MODE)
        Kw6653QStat(9, 1);
#endif
        KwAdvance();
        return;
    }

    auto fr = GetFragmentRing();
    NET_RING_PACKET_ITERATOR pi = NetRingGetAllPackets(m_rings);
    NET_RING_FRAGMENT_ITERATOR fi = NetRingGetAllFragments(m_rings);

    // Ideally this would run in EvtQueueStart, but at that point the receive buffers are not
    // attached to the fragment yet
    if (! CheckedWakeFrame)
    {
        CheckForWakeFrame(this);
    }

    // Move begin index forward for all fragments with Scratch == 1, thus returning them to the OS since we're done processing them.
    for (; NetFragmentIteratorHasAny(&fi) && NetPacketIteratorHasAny(&pi); NetPacketIteratorAdvance(&pi), NetFragmentIteratorAdvance(&fi))
    {
        NET_FRAGMENT const * fragment = NetFragmentIteratorGetFragment(&fi);
        if (! fragment->Scratch)
        {
            break;
        }
    }

    NetFragmentIteratorSet(&fi);
    NetPacketIteratorSet(&pi);
    EnlRingDoorBell(EnlQueueHandle, fr->EndIndex);
}

_Use_decl_annotations_
void
NetvRxQueue::Cancel(
    void
)
{
    CancelRxPackets(m_rings);
}

_Use_decl_annotations_
void
NetvRxQueue::SetNotify(
    bool NotificationEnabled
)
{
#if defined(_KERNEL_MODE)
    if (KwMode)
    {
        Kw6653QStat(11, NotificationEnabled ? 1 : 0);
        Kw6653ArmRxNotify(static_cast<BOOLEAN>(NotificationEnabled ? TRUE : FALSE));
        return;
    }
#endif
    EnlArmInterrupt(EnlQueueHandle, NotificationEnabled);
}
