// Copyright (c) Microsoft Corporation. All rights reserved

#include "queue.h"

class NetvTxQueue final
    : public NetvQueue
{

public:

    NetvTxQueue(
        NETPACKETQUEUE Handle,
        NetvAdapter & Adapter
    ) noexcept;

    void
    Destroy(
        void
    );

    void
    Start(
        void
    );

    void
    Stop(
        void
    );

    void
    Advance(
        void
    );

    void
    Cancel(
        void
    );

    void
    SetNotify(
        bool Enable
    );

    ENLP_QUEUE * EnlQueueHandle;
    NET_EXTENSION VirtualAddressExtension;
    NET_EXTENSION UsoExtension;

    // klimt v0.2: real MT6653 data path (TX0 ring) instead of the ENL loopback when the UEFI handed over KWH1 v2
    void
    KwAdvance(
        bool Send
    );

    bool KwMode = false;
    ULONG KwTxOk = 0;
    ULONG KwTxDrop = 0;
    UCHAR KwBuf[2048];                 // v0.2.5: fallback linear buffer for packets with >4 fragments
#if defined(_KERNEL_MODE)
    // v0.2.28: batch descriptors for single-lock / single-doorbell TX0 submission (zero-copy for 1..4 fragments)
    alignas(8) UCHAR KwBatchMem[32 * 64]; // sized for KW6653_TX_PKT[32] (checked by static_assert in txqueue.cpp)
#endif
};

WDF_DECLARE_CONTEXT_TYPE_WITH_NAME(NetvTxQueue, NetvTxQueueGetContext);
