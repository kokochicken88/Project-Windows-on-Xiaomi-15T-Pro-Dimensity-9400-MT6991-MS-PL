// Copyright (C) Microsoft Corporation. All rights reserved.

#include "precomp.h"
#include "wifirequest.h"
#include "wifiHALtestdata.h"
#include "WifiHal.h"
#include "kw6653.h"
#include "WifiHal.tmh"

// klimt: size of the buffer for one WDI_TLV_BSS_ENTRY built by Kw6653BuildBssTlv
#define KW_TLV_BUF_SIZE 2048
#define KW_POOL_TAG 'cWlK'
// klimt v0.2: WDI_TLV_ASSOCIATION_RESULT (BSSID + parameters + request / response / beacon bodies + PHY list)
#define KW_ASSOC_TLV_SIZE (4 + 10 + 52 + (4 + KW6653_IE_MAX) * 2 + (4 + KW6653_BODY_MAX) + 8 + 64)

// klimt v0.2: WDI wire constants (dot11wdi.h / wditypes.hpp values, stable since WDI 1.0); numeric so the build
// does not depend on which kit header exposes the names
#define KW_TLV_BSSID                    0x02
#define KW_TLV_PHY_TYPE_LIST            0x19
#define KW_TLV_ASSOC_RESULT_PARAMETERS  0x2D
#define KW_TLV_ASSOC_REQUEST_FRAME      0x2E
#define KW_TLV_ASSOC_RESPONSE_FRAME     0x2F
#define KW_TLV_BEACON_PROBE_RESPONSE    0x30
#define KW_TLV_ASSOCIATION_RESULT       0x35
#define KW_TLV_CIPHER_KEY_ID            0x4D
#define KW_TLV_CIPHER_KEY_TYPE_INFO     0x4E
#define KW_TLV_CIPHER_KEY_RSC           0x4F
#define KW_TLV_CIPHER_KEY_CCMP_KEY      0x50
#define KW_TLV_SET_CIPHER_KEY_INFO      0x52
#define KW_CIPHER_NONE                  0x00u     // WDI_CIPHER_ALGO_NONE
#define KW_CIPHER_CCMP                  0x04u     // WDI_CIPHER_ALGO_CCMP
#define KW_CIPHER_TKIP                  0x02u     // WDI_CIPHER_ALGO_TKIP
#define KW_TLV_CIPHER_KEY_TKIP_KEY      0x49
#define KW_TLV_CIPHER_KEY_TKIP_MIC      0x4A
#define KW_TLV_CIPHER_KEY_TKIP_INFO     0x4B
#define KW_KEY_PAIRWISE                 1u        // WDI_CIPHER_KEY_TYPE_PAIRWISE_KEY
#define KW_KEY_GROUP                    2u        // WDI_CIPHER_KEY_TYPE_GROUP_KEY
#define KW_KEY_IGTK                     3u        // WDI_CIPHER_KEY_TYPE_IGTK

static ULONG KwPutTlv(PUCHAR Buf, ULONG Off, USHORT Type, const void* Val, USHORT Len)
{
    Buf[Off + 0] = static_cast<UCHAR>(Type);
    Buf[Off + 1] = static_cast<UCHAR>(Type >> 8);
    Buf[Off + 2] = static_cast<UCHAR>(Len);
    Buf[Off + 3] = static_cast<UCHAR>(Len >> 8);
    if (Len != 0)
    {
        RtlCopyMemory(Buf + Off + 4, Val, Len);
    }
    return Off + 4 + Len;
}

static void KwPut32(PUCHAR P, ULONG V)
{
    P[0] = static_cast<UCHAR>(V);
    P[1] = static_cast<UCHAR>(V >> 8);
    P[2] = static_cast<UCHAR>(V >> 16);
    P[3] = static_cast<UCHAR>(V >> 24);
}

static ULONG KwGet32(const UCHAR* P)
{
    return static_cast<ULONG>(P[0]) | (static_cast<ULONG>(P[1]) << 8) | (static_cast<ULONG>(P[2]) << 16) | (static_cast<ULONG>(P[3]) << 24);
}

// KW6653_E_* -> WDI_ASSOC_STATUS
static ULONG KwAssocStatus(ULONG KwResult)
{
    switch (KwResult)
    {
    case 0:                       return WDI_ASSOC_STATUS_SUCCESS;
    case KW6653_E_NOTFOUND:       return WDI_ASSOC_STATUS_NO_BEACON_PROBE_RESPONSE;
    case KW6653_E_AUTH_TIMEOUT:   return WDI_ASSOC_STATUS_NO_AUTH_RESPONSE;
    case KW6653_E_AUTH:           return WDI_ASSOC_STATUS_AUTH_FAILED_BY_PEER;
    case KW6653_E_ASSOC_TIMEOUT:  return WDI_ASSOC_STATUS_NO_ASSOC_RESPONSE;
    case KW6653_E_ASSOC:          return WDI_ASSOC_STATUS_ASSOC_FAILED_BY_PEER;
    default:                      return WDI_ASSOC_STATUS_FAILURE;
    }
}


_Use_decl_annotations_
NTSTATUS WifiHAL::_Create(WDFDEVICE Device)
{
    // klimt: the MT6653 was powered, loaded and handed over by the UEFI (KlimtWifiProbeDxe v0.20, KWH1 block).
    // Kw6653Start only attaches to it (read-only safety gate first) and starts the worker thread; failure is not
    // fatal for the WiFiCx device (it then reports no networks and the registry Parameters say why).
    NTSTATUS kwStatus = Kw6653Start();
    WFCInfo("Kw6653Start status=0x%x", kwStatus);

    // Create WifiHAL object and associate it with Device context after FW ready
    WDF_OBJECT_ATTRIBUTES attributes;
    WDF_OBJECT_ATTRIBUTES_INIT_CONTEXT_TYPE(&attributes, WifiHAL);
    attributes.EvtCleanupCallback = WifiHAL::_OnCleanup;

    void* memory = nullptr;
    WX_RETURN_NTSTATUS_IF_NOT_NT_SUCCESS_MSG(
        WdfObjectAllocateContext(Device, &attributes, &memory), "Failed to allocate WifiHAL context. Device=%p", Device);

    // Obtain the context and initialize it
    auto* wifiHal = reinterpret_cast<WifiHAL*>(memory);
    wifiHal->Initialize(Device, &WifiGetIhvDeviceContext(Device)->TlvContext);

    wifiHal->m_ApSnap = static_cast<KW6653_AP*>(ExAllocatePool2(POOL_FLAG_NON_PAGED, sizeof(KW6653_AP) * KW6653_MAX_AP, KW_POOL_TAG));
    wifiHal->m_TlvBuf = static_cast<PUCHAR>(ExAllocatePool2(POOL_FLAG_NON_PAGED, KW_TLV_BUF_SIZE, KW_POOL_TAG));
    wifiHal->m_Assoc = static_cast<KW6653_ASSOC*>(ExAllocatePool2(POOL_FLAG_NON_PAGED, sizeof(KW6653_ASSOC), KW_POOL_TAG));
    wifiHal->m_AssocTlv = static_cast<PUCHAR>(ExAllocatePool2(POOL_FLAG_NON_PAGED, KW_ASSOC_TLV_SIZE, KW_POOL_TAG));
    if ((wifiHal->m_ApSnap == nullptr) || (wifiHal->m_TlvBuf == nullptr) || (wifiHal->m_Assoc == nullptr) || (wifiHal->m_AssocTlv == nullptr))
    {
        WFCError("klimt: scan / association buffers allocation failed");
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    // klimt v0.2: AP-initiated link loss -> WDI_INDICATION_DISASSOCIATION
    Kw6653SetLinkCallback(&WifiHAL::_OnKwLinkLost, wifiHal);

    WX_RETURN_NTSTATUS_IF_NOT_NT_SUCCESS_MSG(
        wifiHal->WifiIhvSetDeviceCapabilities(),
        "Failed to set device capabilities. Device=%p", Device);

    return STATUS_SUCCESS;
}

_Use_decl_annotations_
void WifiHAL::_OnCleanup(WDFOBJECT Object)
{
    // klimt: stop the MT6653 worker (it writes its ring indices back into KWH1 so a restart can continue)
    Kw6653SetLinkCallback(nullptr, nullptr);
    Kw6653Stop();

    auto* wifiHal = GetWifiHalFromHandle(Object);
    if (wifiHal != nullptr)
    {
        if (wifiHal->m_Assoc != nullptr)
        {
            ExFreePoolWithTag(wifiHal->m_Assoc, KW_POOL_TAG);
            wifiHal->m_Assoc = nullptr;
        }
        if (wifiHal->m_AssocTlv != nullptr)
        {
            ExFreePoolWithTag(wifiHal->m_AssocTlv, KW_POOL_TAG);
            wifiHal->m_AssocTlv = nullptr;
        }
        if (wifiHal->m_ApSnap != nullptr)
        {
            ExFreePoolWithTag(wifiHal->m_ApSnap, KW_POOL_TAG);
            wifiHal->m_ApSnap = nullptr;
        }
        if (wifiHal->m_TlvBuf != nullptr)
        {
            ExFreePoolWithTag(wifiHal->m_TlvBuf, KW_POOL_TAG);
            wifiHal->m_TlvBuf = nullptr;
        }
    }
}

_Use_decl_annotations_
void WifiHAL::Initialize(WDFDEVICE Device, PCTLV_CONTEXT TlvContext)
{
    m_Device = Device;
    m_TlvContext = TlvContext;
    m_CurrentRadioState = 1; // On by default
    m_LastConnectEntryId = 0;
    m_LastConnectTransactionId = 0;
    m_LastAuthAlgo = WDI_AUTH_ALGO_UNKNOWN;
    RtlZeroMemory(&m_ConnectedPeer, sizeof(m_ConnectedPeer));
    // Initialize link addresses and supported bands (previously in-class const init)
    m_LocalLinkAddresses[0] = { 0x11, 0x01, 0x02, 0x03, 0x04, 0x21 };
    m_LocalLinkAddresses[1] = { 0x11, 0x01, 0x02, 0x03, 0x04, 0x22 };
    // klimt v0.2: the station link uses the NVRAM MAC (KWH1, same as the NetAdapter address)
    {
        UCHAR mac[6] = {};
        if (Kw6653GetOwnMac(mac))
        {
            RtlCopyMemory(&m_LocalLinkAddresses[0], mac, sizeof(mac));
        }
    }
    m_ConnectM4Status = STATUS_UNSUCCESSFUL;
    m_LinkCh = 0;
    m_LinkBand = 0;
    m_LinkPsk = 0;
    m_LinkRssi = -60;
    m_SupportedBands = (WDI_BAND_ID_2400 | WDI_BAND_ID_5000);   // klimt: MT6653 scan covers 2.4 + 5 GHz (no 6 GHz yet)
}

NTSTATUS WifiHAL::WifiIhvIsDeviceReadyForRequest()
{
    NTSTATUS status = 
         ((m_Device != WDF_NO_HANDLE) // Make sure device is initialized (since this is hardware abstraction layer, IHV can replace with firmware state)
        && (WifiGetIhvDeviceContext(m_Device)->netAdapters[0] != WDF_NO_HANDLE) ? STATUS_SUCCESS : STATUS_DEVICE_NOT_READY);// In WIFICX, the logic sits on top of primary STA adapter, make sure it is initialized
    if(NT_SUCCESS(status) == FALSE)
    {
        WFCError(
            "Device not ready for request. Device=%p, primaryStaAdapter=%p",
            m_Device,
            (m_Device != WDF_NO_HANDLE) ? WifiGetIhvDeviceContext(m_Device)->netAdapters[0] : WDF_NO_HANDLE);
    }
    return status;
}

NTSTATUS WifiHAL::WifiIhvGetPendingTransitionStatus()
{
    return m_LastConnectTransactionId ==0 ? STATUS_SUCCESS : STATUS_PENDING;
}

NTSTATUS WifiHAL::WifiIhvSetDeviceCapabilities()
{
    WIFI_DEVICE_CAPABILITIES deviceCaps = {};
    WIFI_DEVICE_CAPABILITIES_INIT(&deviceCaps);

    deviceCaps.HardwareRadioState = TRUE;
    deviceCaps.SoftwareRadioState = TRUE;
    RtlCopyMemory(deviceCaps.FirmwareVersion, "MT6653 klimt 0.2.24", sizeof("MT6653 klimt 0.2.24"));
    deviceCaps.ActionFramesSupported = TRUE;
    deviceCaps.NumRxStreams = 2;
    deviceCaps.NumTxStreams = 2;
    deviceCaps.Support_eCSA = FALSE;
    deviceCaps.MACAddressRandomization = FALSE;
    deviceCaps.MACAddressRandomizationMask.Address[0] = 0;
    deviceCaps.MACAddressRandomizationMask.Address[1] = 0;
    deviceCaps.MACAddressRandomizationMask.Address[2] = 0;
    deviceCaps.MACAddressRandomizationMask.Address[3] = 0xFF;
    deviceCaps.MACAddressRandomizationMask.Address[4] = 0;
    deviceCaps.MACAddressRandomizationMask.Address[5] = 0;
    deviceCaps.BluetoothCoexistenceSupport = WDI_BLUETOOTH_COEXISTENCE_PERFORMANCE_MAINTAINED;
    deviceCaps.SupportsNonWdiOidRequests = FALSE;
    deviceCaps.FastTransitionSupported = FALSE;     // klimt v0.2: no FT, no SAE, no 11v (legacy WPA2-PSK / open only)
    deviceCaps.MU_MIMOSupported = FALSE;
    deviceCaps.SAEAuthenticationSupported = FALSE;
    deviceCaps.BSSTransitionSupported = FALSE;
    deviceCaps.MBOSupported = FALSE;
    deviceCaps.BeaconReportsImplemented = FALSE;

    WX_RETURN_NTSTATUS_IF_NOT_NT_SUCCESS_MSG(
        WifiDeviceSetDeviceCapabilities(m_Device, &deviceCaps), 
        "Failed to set device capabilities");

    WIFI_STATION_CAPABILITIES StationCaps = {};
    WIFI_STATION_CAPABILITIES_INIT(&StationCaps);

    StationCaps.ScanSSIDListSize = 4;
    StationCaps.DesiredSSIDListSize = 1;
    StationCaps.PrivacyExemptionListSize = 1;
    StationCaps.KeyMappingTableSize = 32;
    StationCaps.DefaultKeyTableSize = 4;
    StationCaps.WEPKeyValueMaxLength = 0x20;
    StationCaps.MaxNumPerSTA = 4;
    StationCaps.SupportedQOSFlags = 0;
    StationCaps.HostFIPSModeImplemented = FALSE;
    StationCaps.MFPCapable = FALSE;                 // klimt v0.2: no 802.11w
    StationCaps.AutoPowerSaveMode = FALSE;
    StationCaps.BSSListCachemanagement = FALSE;
    StationCaps.ConnectBSSSelectionOverride = FALSE;
    StationCaps.MaxNetworkOffloadListSize = 0;
    StationCaps.HESSIDConnectionSupported = FALSE;
    StationCaps.FTMAsInitiatorSupport = FALSE;
    StationCaps.FTMNumberOfSupportedTargets = 0;

    // klimt v0.2: the MT6653 core does open and WPA2-PSK with CCMP (pairwise and group) only
    const DOT11_AUTH_CIPHER_PAIR UnicastAlgos[] = {
        {DOT11_AUTH_ALGO_80211_OPEN, DOT11_CIPHER_ALGO_NONE},
        {DOT11_AUTH_ALGO_RSNA_PSK, DOT11_CIPHER_ALGO_CCMP},
    };

    // v0.2.2: WPA/WPA2 mixed-mode APs use a TKIP group key with CCMP pairwise
    const DOT11_AUTH_CIPHER_PAIR McastDataAlgos[] = {
        {DOT11_AUTH_ALGO_80211_OPEN, DOT11_CIPHER_ALGO_NONE},
        {DOT11_AUTH_ALGO_RSNA_PSK, DOT11_CIPHER_ALGO_CCMP},
        {DOT11_AUTH_ALGO_RSNA_PSK, DOT11_CIPHER_ALGO_TKIP},
    };

    const DOT11_AUTH_CIPHER_PAIR McastMgmtAlgos[] = {
        {DOT11_AUTH_ALGO_80211_OPEN, DOT11_CIPHER_ALGO_NONE},
    };

    StationCaps.NumSupportedUnicastAlgorithms = ARRAYSIZE(UnicastAlgos);
    StationCaps.UnicastAlgorithmsList = const_cast<PDOT11_AUTH_CIPHER_PAIR>(UnicastAlgos);
    StationCaps.NumSupportedMulticastDataAlgorithms = ARRAYSIZE(McastDataAlgos);
    StationCaps.MulticastDataAlgorithmsList = const_cast<PDOT11_AUTH_CIPHER_PAIR>(McastDataAlgos);
    StationCaps.NumSupportedMulticastMgmtAlgorithms = ARRAYSIZE(McastMgmtAlgos);
    StationCaps.MulticastMgmtAlgorithmsList = const_cast<PDOT11_AUTH_CIPHER_PAIR>(McastMgmtAlgos);

    WIFI_STA_BANDS_COMBINATION SecondaryStaBandsCombinations[] = {
        {2, {WDI_BAND_ID_2400, WDI_BAND_ID_5000, WDI_BAND_ID_UNKNOWN, WDI_BAND_ID_UNKNOWN}},
        {2, {WDI_BAND_ID_2400, WDI_BAND_ID_6000, WDI_BAND_ID_UNKNOWN, WDI_BAND_ID_UNKNOWN}},
        {2, {WDI_BAND_ID_5000, WDI_BAND_ID_6000, WDI_BAND_ID_UNKNOWN, WDI_BAND_ID_UNKNOWN}},
        {3, {WDI_BAND_ID_2400, WDI_BAND_ID_5000, WDI_BAND_ID_6000, WDI_BAND_ID_UNKNOWN}},
    };

    StationCaps.NumSecondaryStaBandCombinations = ARRAYSIZE(SecondaryStaBandsCombinations);
    StationCaps.SecondaryStaBandsCombinations = SecondaryStaBandsCombinations;

    WDI_MAC_ADDRESS MLOAddresses[] = {
        {0x11, 0x01, 0x02, 0x03, 0x04, 0x21},
        {0x11, 0x01, 0x02, 0x03, 0x04, 0x22},
    };
    StationCaps.MaxMLOLinksSupported = ARRAYSIZE(MLOAddresses);
    StationCaps.MLOAddressesList = MLOAddresses;

    RSNA_AKM_SUITE AkmsList[] = {
        rsna_akm_psk,                               // klimt v0.2: PSK (SHA-1) only
    };
    StationCaps.NumAkmsSupported = ARRAYSIZE(AkmsList);
    StationCaps.AkmsList = AkmsList;

    if (WIFI_IS_FIELD_AVAILABLE(WIFI_STATION_CAPABILITIES, MSCSSupported))
    {
        StationCaps.MSCSSupported = true;
    }
    if (WIFI_IS_FIELD_AVAILABLE(WIFI_STATION_CAPABILITIES, DSCPToUPMappingSupported))
    {
        StationCaps.DSCPToUPMappingSupported = true;
    }

    WX_RETURN_NTSTATUS_IF_NOT_NT_SUCCESS_MSG(
        WifiDeviceSetStationCapabilities(m_Device, &StationCaps), 
        "Failed to set station capabilities");

    WIFI_BAND_CAPABILITIES BandCaps = {};
    WIFI_BAND_CAPABILITIES_INIT(&BandCaps);

    const WDI_PHY_TYPE Phy24GHz[] = { WDI_PHY_TYPE_ERP, WDI_PHY_TYPE_HT, WDI_PHY_TYPE_HE };                   // g, n, ax
    const WDI_PHY_TYPE Phy5GHz[] = { WDI_PHY_TYPE_OFDM, WDI_PHY_TYPE_HT, WDI_PHY_TYPE_VHT, WDI_PHY_TYPE_HE, WDI_PHY_TYPE_EHT }; // a, n, ac, ax, be
    const WDI_PHY_TYPE Phy6GHz[] = { WDI_PHY_TYPE_HE, WDI_PHY_TYPE_EHT };                    // ax, be
    const WDI_PHY_TYPE pPhy60GHz[] = { WDI_PHY_TYPE_DMG };                                   // ad
    const WDI_PHY_TYPE phyIHV[2] = { WDI_PHY_TYPE_OFDM, static_cast<WDI_PHY_TYPE>(WDI_PHY_TYPE_IHV_START + 1) };

    // clang-format off

    const WDI_CHANNEL_MAPPING_ENTRY ChannelMap24[] = {
        {1, 2412},
        {2, 2417},
        {3, 2422},
        {4, 2427},
        {5, 2432},
        {6, 2437},
        {7, 2442},
        {8, 2447},
        {9, 2452},
        {10, 2457},
        {11, 2462},
        {12, 2467}, // Not used in US
        {13, 2472}, // Not used in US
        {14, 2484}, // Allowed in Japan only
    };

    const WDI_CHANNEL_MAPPING_ENTRY ChannelMap5[] = {
        {7, 5035},  // Not used in US
        {8, 5040},  // Not used in US
        {9, 5045},  // Not used in US
        {11, 5055}, // Not used in US
        {12, 5060}, // Not used in US
        {16, 5080}, // Not used in US
        {32, 5160}, // Unknown status
        {34, 5170}, // Not used in US
        {36, 5180},
        {38, 5190},
        {40, 5200},
        {42, 5210},
        {44, 5220},
        {46, 5230},
        {48, 5240},
        {50, 5250},  // DFS
        {52, 5260},  // DFS
        {54, 5270},  // DFS
        {56, 5280},  // DFS
        {58, 5290},  // DFS
        {60, 5300},  // DFS
        {62, 5310},  // DFS
        {64, 5320},  // DFS
        {68, 5340},  // Unknown status
        {96, 5480},  // Unknown status
        {100, 5500}, // DFS
        {102, 5510}, // DFS
        {104, 5520}, // DFS
        {106, 5530}, // DFS
        {108, 5540}, // DFS
        {110, 5550}, // DFS
        {112, 5560}, // DFS
        {114, 5570}, // DFS
        {116, 5580}, // DFS
        {118, 5590}, // DFS
        {120, 5600}, // DFS
        {122, 5610}, // DFS
        {124, 5620}, // DFS
        {126, 5630}, // DFS
        {128, 5640}, // DFS
        {132, 5660}, // DFS
        {134, 5670}, // DFS
        {136, 5680}, // DFS
        {138, 5690}, // DFS
        {140, 5700}, // DFS
        {142, 5710}, // DFS
        {142, 5720}, // DFS
        {144, 5730}, // DFS
        {149, 5745},
        {151, 5755},
        {153, 5765},
        {155, 5785},
        {157, 5785},
        {159, 5795},
        {161, 5805},
        {165, 5825},
        {169, 5845}, // Not used in US
        {173, 5865}, // Not used in US
        {183, 4915}, // Not used in US
        {184, 4920}, // Not used in US
        {185, 4925}, // Not used in US
        {187, 4935}, // Not used in US
        {188, 4940}, // Not used in US
        {189, 4945}, // Not used in US
        {192, 4960}, // Not used in US
        {196, 4980}, // Not used in US
    };

    const WDI_CHANNEL_MAPPING_ENTRY channelMap6[] = {
        {1, 5955},
        {5, 5975}, // PSC Channel (1)
        {9, 5995},

        {13, 6015},
        {17, 6035},
        {21, 6055}, // PSC Channel (2)
        {25, 6075},
        {29, 6095},

        {33, 6115},
        {37, 6135}, // PSC Channel (3)
        {41, 6155},
        {45, 6175},
        {49, 6195},

        {53, 6215}, // PSC Channel (4)
        {57, 6235},
        {61, 6255},
        {65, 6275},
        {69, 6295}, // PSC Channel (5)

        {73, 6315},
        {77, 6335},
        {81, 6355},
        {85, 6375}, // PSC Channel (6)
        {89, 6395},

        {93, 6415},
        {97, 6435},
        {101, 6455}, // PSC Channel (7)
        {105, 6475},
        {109, 6495},

        {113, 6515},
        {117, 6535}, // PSC Channel (8)
        {121, 6555},
        {125, 6575},
        {129, 6595},

        {133, 6615}, // PSC Channel (9)
        {137, 6635},
        {141, 6655},
        {145, 6675},
        {149, 6695}, // PSC Channel (10)

        {153, 6715},
        {157, 6735},
        {161, 6755},
        {165, 6775}, // PSC Channel (11)
        {169, 6795},

        {173, 6815},
        {177, 6835},
        {181, 6855}, // PSC Channel (12)
        {185, 6875},
        {189, 6895},

        {193, 6915},
        {197, 6935}, // PSC Channel (13)
        {201, 6955},
        {205, 6975},
        {209, 6995},

        {213, 7015}, // PSC Channel (14)
        {217, 7035},
        {221, 7055},
        {225, 7075},
        {229, 7095}, // PSC Channel (15)

        {233, 7115},
        {237, 7135},
        {241, 7155},
        {245, 7175},
        {249, 7195},

        {253, 7215},
    };

    const WDI_CHANNEL_MAPPING_ENTRY channelMap60[] = {
        {1, 58320},
        {2, 60480},
        {3, 62640},
        {4, 64800},
        {5, 66960},
        {6, 69120},
    };

    // clang-format on

    UINT32 ChannelWidth24Ghz[] = { 20, 40 };
    UINT32 ChannelWidth5Ghz[] = { 20, 40, 80 };
    UINT32 channelWidth2160Mhz = 2160;
    UINT32 pChannelWidth6Ghz[] = { 20, 40, 80, 160, 320 };

    WIFI_BAND_INFO BandInfo[4] = {}; // Upto 4 bands
    UINT32 bandInfoCount = 0;

    if (m_SupportedBands & WDI_BAND_ID_2400)
    {
        BandInfo[bandInfoCount].BandID = WDI_BAND_ID_2400;
        BandInfo[bandInfoCount].BandState = TRUE;
        BandInfo[bandInfoCount].NumValidPhyTypes = ARRAYSIZE(Phy24GHz);
        BandInfo[bandInfoCount].ValidPhyTypeList = const_cast<WDI_PHY_TYPE*>(Phy24GHz);
        BandInfo[bandInfoCount].NumValidChannelTypes = ARRAYSIZE(ChannelMap24);
        BandInfo[bandInfoCount].ValidChannelTypes = const_cast<WDI_CHANNEL_MAPPING_ENTRY*>(ChannelMap24);
        BandInfo[bandInfoCount].NumChannelWidths = ARRAYSIZE(ChannelWidth24Ghz);
        BandInfo[bandInfoCount].ChannelWidthList = ChannelWidth24Ghz;
        bandInfoCount++;
    }
    NT_ASSERT(bandInfoCount <= 1);

    if (m_SupportedBands & WDI_BAND_ID_5000)
    {
        BandInfo[bandInfoCount].BandID = WDI_BAND_ID_5000;
        BandInfo[bandInfoCount].BandState = TRUE;
        BandInfo[bandInfoCount].NumValidPhyTypes = ARRAYSIZE(Phy5GHz);
        BandInfo[bandInfoCount].ValidPhyTypeList = const_cast<WDI_PHY_TYPE*>(Phy5GHz);
        BandInfo[bandInfoCount].NumValidChannelTypes = ARRAYSIZE(ChannelMap5);
        BandInfo[bandInfoCount].ValidChannelTypes = const_cast<WDI_CHANNEL_MAPPING_ENTRY*>(ChannelMap5);
        BandInfo[bandInfoCount].NumChannelWidths = ARRAYSIZE(ChannelWidth5Ghz);
        BandInfo[bandInfoCount].ChannelWidthList = ChannelWidth5Ghz;
        bandInfoCount++;
    }
    NT_ASSERT(bandInfoCount <= 2);

    if (m_SupportedBands & WDI_BAND_ID_6000)
    {
        BandInfo[bandInfoCount].BandID = WDI_BAND_ID_6000; // 6
        BandInfo[bandInfoCount].BandState = TRUE;
        BandInfo[bandInfoCount].NumValidPhyTypes = ARRAYSIZE(Phy6GHz);
        BandInfo[bandInfoCount].ValidPhyTypeList = const_cast<WDI_PHY_TYPE*>(Phy6GHz);
        BandInfo[bandInfoCount].NumValidChannelTypes = ARRAYSIZE(channelMap6);
        BandInfo[bandInfoCount].ValidChannelTypes = const_cast<WDI_CHANNEL_MAPPING_ENTRY*>(channelMap6);
        BandInfo[bandInfoCount].NumChannelWidths = ARRAYSIZE(pChannelWidth6Ghz);
        BandInfo[bandInfoCount].ChannelWidthList = pChannelWidth6Ghz;
        bandInfoCount++;
    }

    NT_ASSERT(bandInfoCount <= 3);
    if (m_SupportedBands & WDI_BAND_ID_60000)
    {
        BandInfo[bandInfoCount].BandID = WDI_BAND_ID_60000; // 60
        BandInfo[bandInfoCount].BandState = TRUE;
        BandInfo[bandInfoCount].NumValidPhyTypes = ARRAYSIZE(pPhy60GHz);
        BandInfo[bandInfoCount].ValidPhyTypeList = const_cast<WDI_PHY_TYPE*>(pPhy60GHz);
        BandInfo[bandInfoCount].NumValidChannelTypes = ARRAYSIZE(channelMap60);
        BandInfo[bandInfoCount].ValidChannelTypes = const_cast<WDI_CHANNEL_MAPPING_ENTRY*>(channelMap60);
        BandInfo[bandInfoCount].NumChannelWidths = 1;
        BandInfo[bandInfoCount].ChannelWidthList = &channelWidth2160Mhz;
        bandInfoCount++;
    }
    NT_ASSERT(bandInfoCount <= 4);

    BandCaps.NumBands = bandInfoCount;
    BandCaps.BandInfoList = BandInfo;

    WX_RETURN_NTSTATUS_IF_NOT_NT_SUCCESS_MSG(
        WifiDeviceSetBandCapabilities(m_Device, &BandCaps), 
        "Failed to set band capabilities");

    WIFI_PHY_CAPABILITIES PhyCaps = {};
    WIFI_PHY_CAPABILITIES_INIT(&PhyCaps);

    WIFI_PHY_INFO PhyInfoList[6] = {};

    const WDI_DATA_RATE_ENTRY DataRateListErp[] = {
        {WDI_DATA_RATE_RX_RATE | WDI_DATA_RATE_TX_RATE, 2},
        {WDI_DATA_RATE_RX_RATE | WDI_DATA_RATE_TX_RATE, 4},
        {WDI_DATA_RATE_RX_RATE | WDI_DATA_RATE_TX_RATE, 22},
        {WDI_DATA_RATE_RX_RATE | WDI_DATA_RATE_TX_RATE, 108} };
    const WDI_DATA_RATE_ENTRY DataRateListOfdm[] = {
        {WDI_DATA_RATE_RX_RATE | WDI_DATA_RATE_TX_RATE, 12}, {WDI_DATA_RATE_RX_RATE | WDI_DATA_RATE_TX_RATE, 108} };
    const WDI_DATA_RATE_ENTRY DataRateListEht[] = {
        {WDI_DATA_RATE_RX_RATE | WDI_DATA_RATE_TX_RATE, 12}, {WDI_DATA_RATE_RX_RATE | WDI_DATA_RATE_TX_RATE, 108} };

    PhyInfoList[0].PhyType = WDI_PHY_TYPE_ERP;
    PhyInfoList[0].NumberDataRateEntries = ARRAYSIZE(DataRateListErp);
    RtlCopyMemory(&PhyInfoList[0].DataRateList, &DataRateListErp, sizeof(DataRateListErp));

    PhyInfoList[1].PhyType = WDI_PHY_TYPE_OFDM;
    PhyInfoList[1].NumberDataRateEntries = ARRAYSIZE(DataRateListOfdm);
    RtlCopyMemory(&PhyInfoList[1].DataRateList, &DataRateListOfdm, sizeof(DataRateListOfdm));

    PhyInfoList[2].PhyType = WDI_PHY_TYPE_HT;
    PhyInfoList[2].NumberDataRateEntries = ARRAYSIZE(DataRateListOfdm);
    RtlCopyMemory(&PhyInfoList[2].DataRateList, &DataRateListOfdm, sizeof(DataRateListOfdm));

    PhyInfoList[3].PhyType = WDI_PHY_TYPE_VHT;
    PhyInfoList[3].NumberDataRateEntries = ARRAYSIZE(DataRateListOfdm);
    RtlCopyMemory(&PhyInfoList[3].DataRateList, &DataRateListOfdm, sizeof(DataRateListOfdm));

    PhyInfoList[4].PhyType = WDI_PHY_TYPE_HE;
    PhyInfoList[4].NumberDataRateEntries = ARRAYSIZE(DataRateListOfdm);
    RtlCopyMemory(&PhyInfoList[4].DataRateList, &DataRateListOfdm, sizeof(DataRateListOfdm));

    PhyInfoList[5].PhyType = WDI_PHY_TYPE_EHT;
    PhyInfoList[5].NumberDataRateEntries = ARRAYSIZE(DataRateListEht);
    RtlCopyMemory(&PhyInfoList[5].DataRateList, &DataRateListEht, sizeof(DataRateListEht));

    PhyCaps.NumPhyTypes = ARRAYSIZE(PhyInfoList);
    PhyCaps.PhyInfoList = PhyInfoList;

    WX_RETURN_NTSTATUS_IF_NOT_NT_SUCCESS_MSG(
        WifiDeviceSetPhyCapabilities(m_Device, &PhyCaps), 
        "Failed to set PHY capabilities");

    return STATUS_SUCCESS;
}

_Use_decl_annotations_
NTSTATUS WifiHAL::WifiIhvReset(const WDI_TASK_DOT11_RESET_PARAMETERS& ResetParameters, const PWDI_MESSAGE_HEADER, UINT)
{
    if (0 == ResetParameters.Optional.ResetMACAddress_IsPresent)
    {
        WFCTrace("DOT11 Reset, set default MIB = %d, no MAC Address specified\n", ResetParameters.Dot11ResetParameters.SetDefaultMIB);
    }
    else
    {
        WFCTrace(
            "DOT11 Reset, set default MIB = %d, MAC Address = %2x:%2x:%2x:%2x:%2x:%2x\n",
            ResetParameters.Dot11ResetParameters.SetDefaultMIB,
            ResetParameters.ResetMACAddress.Address[0],
            ResetParameters.ResetMACAddress.Address[1],
            ResetParameters.ResetMACAddress.Address[2],
            ResetParameters.ResetMACAddress.Address[3],
            ResetParameters.ResetMACAddress.Address[4],
            ResetParameters.ResetMACAddress.Address[5]);
    }

    // Reset the connection ID in case the previous connection attempt did not complete
    m_LastConnectEntryId = 0;

    // klimt v0.2: a reset drops the link in the firmware too
    if (Kw6653IsConnected())
    {
        Kw6653Disconnect();
    }
    RtlZeroMemory(&m_ConnectedPeer, sizeof(m_ConnectedPeer));
    
    return STATUS_SUCCESS;
}

_Use_decl_annotations_
NTSTATUS WifiHAL::WifiIhvSetRadioState(const WDI_SET_RADIO_STATE_PARAMETERS& RadioState, const PWDI_MESSAGE_HEADER pWdiHeader, UINT)
{
    WFCInfo("Setting OS requested Radio State: SoftwareRadioState=%u\n", RadioState.SoftwareRadioState);
    if (RadioState.SoftwareRadioState != m_CurrentRadioState)
    {
        // Change the radio state
        m_CurrentRadioState = RadioState.SoftwareRadioState;

        // Send the radio state indication
        WDI_INDICATION_RADIO_STATUS_PARAMETERS RadioStatusParams = {};
        UINT8* pOutput = nullptr;
        ULONG cbOutput = 0;

        RadioStatusParams.RadioState.HardwareState = TRUE;
        RadioStatusParams.RadioState.SoftwareState = m_CurrentRadioState;
        if (GenerateWdiIndicationRadioStatus(&RadioStatusParams, 0, m_TlvContext, &cbOutput, &pOutput) == NDIS_STATUS_SUCCESS)
        {
            WFCInfo("Indicate OS with Radio State: SoftwareRadioState=%u\n", m_CurrentRadioState);
            WifiIhvSendUnsolicitedIndicationToOs(m_Device, pWdiHeader, WDI_INDICATION_RADIO_STATUS, pOutput, cbOutput);
            FreeGenerated(pOutput);
        }
    }

    return STATUS_SUCCESS;
}

_Use_decl_annotations_
NTSTATUS WifiHAL::WifiIhvScan(const WDI_SCAN_PARAMETERS& ScanParameters, const PWDI_MESSAGE_HEADER pWdiHeader, UINT)
{
    // klimt: real MT6653 results. The worker thread scans every ScanPeriodSec (and right now, on this request);
    // here we report what it has seen in the last 120 s. Only the very first scan may wait (up to 6 s) for data.
    UNREFERENCED_PARAMETER(ScanParameters);

    if ((m_ApSnap == nullptr) || (m_TlvBuf == nullptr))
    {
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    m_ScanCalls++;
    Kw6653RequestScan();

    ULONG count = Kw6653SnapshotAps(m_ApSnap, KW6653_MAX_AP, 120000);
    for (ULONG wait = 0; (count == 0) && (wait < 60) && Kw6653IsRunning(); wait++)
    {
        LARGE_INTEGER interval;
        interval.QuadPart = -100LL * 10000LL; // 100 ms
        KeDelayExecutionThread(KernelMode, FALSE, &interval);
        count = Kw6653SnapshotAps(m_ApSnap, KW6653_MAX_AP, 120000);
    }

    for (ULONG i = 0; i < count; i++)
    {
        // klimt v0.2: the connected AP is reported too (a real BSS list; the sample skipped its fake peer)
        ULONG tlvLen = Kw6653BuildBssTlv(&m_ApSnap[i], m_TlvBuf, KW_TLV_BUF_SIZE);
        if (tlvLen == 0)
        {
            continue;
        }

        WifiIhvSendUnsolicitedIndicationToOs(m_Device, pWdiHeader, WDI_INDICATION_BSS_ENTRY_LIST, m_TlvBuf, tlvLen);
        m_BssIndicated++;
    }

    WFCInfo("klimt scan: call %u, %u BSS entries reported (total %u)", m_ScanCalls, count, m_BssIndicated);
    return STATUS_SUCCESS;
}

_Use_decl_annotations_
NTSTATUS WifiHAL::WifiIhvConnect(const WDI_TASK_CONNECT_PARAMETERS& ConnectParameters, const PWDI_MESSAGE_HEADER pWdiHeader, UINT)
{
    NT_ASSERT(m_LastConnectEntryId == 0);
#ifdef NETV_SUPPORT_TX_DEMUXING
    if (m_LastConnectEntryId != 0) // Not Disconnected State
    {
        WifiAdapterRemovePeer(
            WifiGetIhvDeviceContext(m_Device)->netAdapters[pWdiHeader->PortId],
            reinterpret_cast<NET_EUI48_ADDRESS*>(&m_ConnectedPeer));
    }
#endif //NETV_SUPPORT_TX_DEMUXING
    WX_RETURN_NTSTATUS_IF_NOT_NT_SUCCESS_MSG(WifiIhvPerformAssociation(
        &ConnectParameters.PreferredBSSEntryList, &ConnectParameters.ConnectParameters.AuthenticationAlgorithms, pWdiHeader),
        "Failed to perform association");

    //
    // WPA3-SAE requires the SAE Exchange, so do not complete the Connection request until the SAE exchange is complete
    //
    if (WDI_AUTH_ALGO_WPA3_SAE == m_LastAuthAlgo)
    {
        m_LastConnectTransactionId = pWdiHeader->TransactionId;
    }
    else 
    {
        m_LastConnectTransactionId = 0;
    }
    return STATUS_SUCCESS;
}

_Use_decl_annotations_
NTSTATUS WifiHAL::WifiIhvSendLinkStateIndication(_In_ PWDI_MESSAGE_HEADER pWdiHeader, ULONG numLinks)
{
    // Report link quality
    NTSTATUS ntStatus = STATUS_SUCCESS;
    PWIFI_IHV_DEVICE_CONTEXT pDeviceContext = WifiGetIhvDeviceContext(m_Device);
    WDI_INDICATION_LINK_STATE_CHANGE_PARAMETERS linkStateChangeParameters = {};
    WDI_LINK_INFO_CONTAINER pLinkInfo[2] = {};
    UINT8* pOutput = nullptr;
    ULONG cbOutput = 0;

    RtlCopyMemory(
        &linkStateChangeParameters.LinkStateChangeParameters.PeerMACAddress, &m_ConnectedPeer, sizeof(DOT11_MAC_ADDRESS));
    // klimt v0.2.24: report negotiated HT/VHT link speed (kbps) and channel width so Windows TCP auto-tuning scales
    LONG lq = (m_LinkRssi + 100) * 2;
    lq = (lq < 0) ? 0 : ((lq > 100) ? 100 : lq);
    ULONG bw = (m_LinkBwMhz == 80) ? 80u : ((m_LinkBwMhz == 40) ? 40u : 20u);
    ULONG nss = (m_LinkNss >= 2) ? 2u : 1u;
    ULONG speedKbps = 54000u;
    UINT8 mcs = 0;
    if (m_LinkPhyMode == 2) // VHT (802.11ac)
    {
        if (bw == 80) { speedKbps = (nss >= 2) ? 866700u : 433300u; mcs = 9; }
        else if (bw == 40) { speedKbps = (nss >= 2) ? 400000u : 200000u; mcs = 9; }
        else { speedKbps = (nss >= 2) ? 173300u : 86700u; mcs = 8; }
    }
    else if (m_LinkPhyMode == 1) // HT (802.11n)
    {
        if (bw == 40) { speedKbps = (nss >= 2) ? 300000u : 150000u; }
        else { speedKbps = (nss >= 2) ? 144400u : 72200u; }
        mcs = (nss >= 2) ? 15 : 7;
    }
    linkStateChangeParameters.LinkStateChangeParameters.TxLinkSpeed = speedKbps;
    linkStateChangeParameters.LinkStateChangeParameters.RxLinkSpeed = speedKbps;
    linkStateChangeParameters.LinkStateChangeParameters.LinkQuality = static_cast<UINT8>(lq);

    // Default linkId for non-Mlo connections is 0
    pLinkInfo[0].LinkID = 0;
    RtlCopyMemory(&pLinkInfo[0].LocalLinkMACAddress, &m_LocalLinkAddresses[0], sizeof(DOT11_MAC_ADDRESS));
    RtlCopyMemory(&pLinkInfo[0].PeerLinkMACAddress, &m_ConnectedPeer, sizeof(DOT11_MAC_ADDRESS));
    pLinkInfo[0].ChannelNumber = (m_LinkCh != 0) ? m_LinkCh : 6;
    pLinkInfo[0].BandId = (m_LinkBand == 2) ? WDI_BAND_ID_5000 : WDI_BAND_ID_2400;
    pLinkInfo[0].RSSI = m_LinkRssi;
    pLinkInfo[0].Bandwidth = bw;
    pLinkInfo[0].TxMCS = mcs;
    pLinkInfo[0].RxMCS = mcs;

    if (numLinks > 1)
    {
        // For Mlo connections, set the link ID for the first link to 1
        pLinkInfo[0].LinkID = 1;

        pLinkInfo[1].LinkID = 2;
        RtlCopyMemory(&pLinkInfo[1].LocalLinkMACAddress, &m_LocalLinkAddresses[1], sizeof(DOT11_MAC_ADDRESS));
        RtlCopyMemory(&pLinkInfo[1].PeerLinkMACAddress, &m_ConnectedPeer, sizeof(DOT11_MAC_ADDRESS));
        pLinkInfo[1].ChannelNumber = 36;
        pLinkInfo[1].BandId = WDI_BAND_ID_5000;
        pLinkInfo[1].RSSI = -30;
        pLinkInfo[1].Bandwidth = 160;
        pLinkInfo[1].TxMCS = 8;
        pLinkInfo[1].RxMCS = 9;
    }

    linkStateChangeParameters.LinkInfo.pElements = pLinkInfo;
    linkStateChangeParameters.LinkInfo.ElementCount = numLinks > 1 ? 2 : 1;

    ntStatus = GenerateWdiIndicationLinkStateChangeFromIhv(&linkStateChangeParameters, 0, &pDeviceContext->TlvContext, &cbOutput, &pOutput);
    if (STATUS_SUCCESS == ntStatus)
    {
        WifiIhvSendUnsolicitedIndicationToOs(m_Device, pWdiHeader, WDI_INDICATION_LINK_STATE_CHANGE, pOutput, cbOutput);
        FreeGenerated(pOutput);
    }
    else
    {
        WFCError("Failed to generate WDI_INDICATION_LINK_STATE_CHANGE - 0x%08x\n", ntStatus);
    }

    return ntStatus;
}

_Use_decl_annotations_
NTSTATUS WifiHAL::WifiIhvPerformAssociation(
    const struct ArrayOfElements<WDI_CONNECT_BSS_ENTRY_CONTAINER>* pPreferredBSSEntryList,
    const struct ArrayOfElements<WDI_AUTH_ALGORITHM>* pAuthenticationAlgorithms,
    const PWDI_MESSAGE_HEADER pWdiHeader)
{
    // klimt v0.2: real association through the MT6653 core (open or WPA2-PSK/CCMP, legacy rates).
    // Every attempted BSS gets a WDI_INDICATION_ASSOCIATION_RESULT; the task's M4 carries the overall result
    // (see WifiIhvConnectM4Status). M3 succeeds whenever the request itself was usable.
    UCHAR psk = 0xFF;
    WDI_AUTH_ALGORITHM algo = WDI_AUTH_ALGO_80211_OPEN;

    m_ConnectM4Status = STATUS_UNSUCCESSFUL;
    m_LastConnectTransactionId = 0;
    m_LastConnectEntryId = 0;
    m_KwConnects++;

    if ((m_Assoc == nullptr) || (m_AssocTlv == nullptr))
    {
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    for (ULONG a = 0; (pAuthenticationAlgorithms != nullptr) && (a < pAuthenticationAlgorithms->ElementCount); a++)
    {
        if (pAuthenticationAlgorithms->pElements[a] == WDI_AUTH_ALGO_RSNA_PSK)
        {
            psk = 1;
            algo = WDI_AUTH_ALGO_RSNA_PSK;
        }
        else if ((pAuthenticationAlgorithms->pElements[a] == WDI_AUTH_ALGO_80211_OPEN) && (psk == 0xFF))
        {
            psk = 0;
            algo = WDI_AUTH_ALGO_80211_OPEN;
        }
    }

    for (ULONG i = 0; (pPreferredBSSEntryList != nullptr) && (i < pPreferredBSSEntryList->ElementCount) && (i < 4); i++)
    {
        const UCHAR* bssid = pPreferredBSSEntryList->pElements[i].BSSID.Address;
        ULONG r;

        if (psk == 0xFF)
        {
            RtlZeroMemory(m_Assoc, sizeof(KW6653_ASSOC));
            r = KW6653_E_SECURITY;                  // SAE / 802.1X / WEP / ... are not implemented
            m_Assoc->Result = r;
        }
        else
        {
            KW6653_CONNECT c = {};
            RtlCopyMemory(c.Bssid, bssid, 6);
            c.Psk = psk;
            r = Kw6653Connect(&c, m_Assoc);
        }

        WFCInfo("klimt connect: BSS %u %02x:%02x:%02x:%02x:%02x:%02x psk %u -> result %u status %u aid %u ch %u",
            i, bssid[0], bssid[1], bssid[2], bssid[3], bssid[4], bssid[5], psk, r, m_Assoc->StatusCode, m_Assoc->Aid, m_Assoc->Ch);

        ULONG tlvLen = KwBuildAssocResult(bssid, r, (psk == 1) ? 1 : 0);
        if (tlvLen != 0)
        {
            WifiIhvSendUnsolicitedIndicationToOs(m_Device, pWdiHeader, WDI_INDICATION_ASSOCIATION_RESULT, m_AssocTlv, tlvLen);
        }

        if (r == 0)
        {
            RtlCopyMemory(&m_ConnectedPeer, bssid, sizeof(DOT11_MAC_ADDRESS));
            m_LastConnectEntryId = 1;               // "connected" (the sample's table index is not used any more)
            m_LastAuthAlgo = algo;
            m_LinkCh = m_Assoc->Ch;
            m_LinkBand = m_Assoc->Band;
            m_LinkPsk = (psk == 1) ? 1 : 0;
            m_LinkPhyMode = m_Assoc->PhyMode;
            m_LinkBwMhz = m_Assoc->BwMhz;
            m_LinkNss = m_Assoc->Nss;
            m_LinkRssi = m_Assoc->Rssi;
            m_ConnectM4Status = STATUS_SUCCESS;
            WifiIhvSendLinkStateIndication(pWdiHeader, 1);
            return STATUS_SUCCESS;
        }
    }

    m_LastAuthAlgo = WDI_AUTH_ALGO_80211_OPEN;
    RtlZeroMemory(&m_ConnectedPeer, sizeof(m_ConnectedPeer));
    return STATUS_SUCCESS;
}

NTSTATUS WifiHAL::WifiIhvConnectM4Status()
{
    return m_ConnectM4Status;
}

_Use_decl_annotations_
ULONG WifiHAL::KwBuildAssocResult(const UCHAR* Bssid, ULONG KwResult, UCHAR Psk)
{
    const KW6653_ASSOC* a = m_Assoc;
    PUCHAR b = m_AssocTlv;
    UCHAR prm[48] = {};
    ULONG o = 4;
    ULONG phy;

    // KW_TLV_ASSOC_RESULT_PARAMETERS (48 B, packed; layout of the sample test data)
    KwPut32(prm + 0, KwAssocStatus(KwResult));                                  // AssociationStatus
    KwPut32(prm + 4, (KwResult == 0) ? 0u : static_cast<ULONG>(a->StatusCode));  // StatusCode from the AP
    prm[8] = 0;                                                                 // ReAssociation
    KwPut32(prm + 9, Psk ? WDI_AUTH_ALGO_RSNA_PSK : WDI_AUTH_ALGO_80211_OPEN);  // AuthAlgorithm
    KwPut32(prm + 13, Psk ? KW_CIPHER_CCMP : KW_CIPHER_NONE);       // UnicastCipherAlgorithm
    KwPut32(prm + 17, Psk ? ((a->GroupCipher == 2) ? KW_CIPHER_TKIP : KW_CIPHER_CCMP) : KW_CIPHER_NONE);  // MulticastDataCipherAlgorithm (v0.2.2: TKIP group)
    KwPut32(prm + 21, KW_CIPHER_NONE);                                    // MulticastMgmtCipherAlgorithm
    prm[25] = 0;                                                                // FourAddressSupported
    prm[26] = 0;                                                                // PortAuthorized (OS does the 4-way)
    prm[27] = 0;                                                                // WMMQoSEnabled
    KwPut32(prm + 28, 0);                                                       // DSInfo
    KwPut32(prm + 32, 0);                                                       // AssociationComebackTime
    KwPut32(prm + 36, (a->Band == 2) ? WDI_BAND_ID_5000 : WDI_BAND_ID_2400);    // BandID
    KwPut32(prm + 40, KwResult);                                                // IHVAssociationStatus = KW6653_E_*
    KwPut32(prm + 44, 0);                                                       // DisableDataPathOffloadsScenario

    if ((a->ReqLen > KW6653_IE_MAX) || (a->RespLen > KW6653_IE_MAX) || (a->BcnLen > KW6653_BODY_MAX))
    {
        return 0;
    }

    o = KwPutTlv(b, o, KW_TLV_BSSID, Bssid, 6);
    o = KwPutTlv(b, o, KW_TLV_ASSOC_RESULT_PARAMETERS, prm, static_cast<USHORT>(sizeof(prm)));
    if (a->ReqLen != 0)
    {
        o = KwPutTlv(b, o, KW_TLV_ASSOC_REQUEST_FRAME, a->Req, a->ReqLen);
    }
    if (a->RespLen != 0)
    {
        o = KwPutTlv(b, o, KW_TLV_ASSOC_RESPONSE_FRAME, a->Resp, a->RespLen);
    }
    if (a->BcnLen != 0)
    {
        o = KwPutTlv(b, o, KW_TLV_BEACON_PROBE_RESPONSE, a->Bcn, a->BcnLen);
    }
    phy = (a->PhyMode == 2) ? WDI_PHY_TYPE_VHT :
          (a->PhyMode == 1) ? WDI_PHY_TYPE_HT :
          ((a->Band == 2) ? WDI_PHY_TYPE_OFDM : WDI_PHY_TYPE_ERP);
    o = KwPutTlv(b, o, KW_TLV_PHY_TYPE_LIST, &phy, 4);

    // outer WDI_TLV_ASSOCIATION_RESULT header
    b[0] = static_cast<UCHAR>(KW_TLV_ASSOCIATION_RESULT);
    b[1] = static_cast<UCHAR>(KW_TLV_ASSOCIATION_RESULT >> 8);
    b[2] = static_cast<UCHAR>(o - 4);
    b[3] = static_cast<UCHAR>((o - 4) >> 8);
    NT_ASSERT(o <= KW_ASSOC_TLV_SIZE);
    return o;
}

_Use_decl_annotations_
void WifiHAL::KwIndicateDisassociation(const PWDI_MESSAGE_HEADER pWdiHeader, ULONG WdiReason)
{
    UCHAR tlv[] =
    {
        // WDI_TLV_DISASSOCIATION_INDICATION_PARAMETERS { MAC, WDI_ASSOC_STATUS }
        0xBC, 0x00,
        0x0A, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00,
        // WDI_TLV_DISASSOCIATION_PARAMETERS (need peer cleanup)
        0xB4, 0x00,
        0x01, 0x00,
            0x00
    };

    RtlCopyMemory(&tlv[4], &m_ConnectedPeer, sizeof(DOT11_MAC_ADDRESS));
    KwPut32(&tlv[10], WdiReason);
    WifiIhvSendUnsolicitedIndicationToOs(m_Device, pWdiHeader, WDI_INDICATION_DISASSOCIATION, tlv, sizeof(tlv));
}

_Use_decl_annotations_
VOID WifiHAL::_OnKwLinkLost(PVOID Context)
{
    // MT6653 worker thread (PASSIVE_LEVEL): the AP deauthenticated / disassociated us or its beacons stopped
    auto* hal = static_cast<WifiHAL*>(Context);
    if ((hal == nullptr) || (hal->m_LastConnectEntryId == 0))
    {
        return;
    }

    ULONG why = Kw6653LinkLossReason();
    ULONG wdi = (why == 0x10C) ? WDI_ASSOC_STATUS_PEER_DEAUTHENTICATED :
                (why == 0x10A) ? WDI_ASSOC_STATUS_PEER_DISASSOCIATED :
                                 WDI_ASSOC_STATUS_DISASSOCIATE_NOT_VISIBLE;
    WDI_MESSAGE_HEADER hdr = {};                    // unsolicited: port 0 (station), transaction 0
    WFCInfo("klimt link lost: reason 0x%x -> WDI %u", why, wdi);
    hal->KwIndicateDisassociation(&hdr, wdi);
    hal->m_LastConnectEntryId = 0;
    RtlZeroMemory(&hal->m_ConnectedPeer, sizeof(DOT11_MAC_ADDRESS));
}

_Use_decl_annotations_
NTSTATUS WifiHAL::WifiIhvSetSaeAuthParams(const WDI_SET_SAE_AUTH_PARAMS_COMMAND& setSAEAuthParams, const PWDI_MESSAGE_HEADER pWdiHeader, UINT)
{
    // klimt v0.2: SAE is not implemented (SAEAuthenticationSupported = FALSE), so this never belongs to a connect of ours
    if (m_LastAuthAlgo != WDI_AUTH_ALGO_WPA3_SAE)
    {
        return STATUS_NOT_SUPPORTED;
    }

    //Since this is DIRECT OID, need to check the m_LastConnectTransactionId match
    if (pWdiHeader->TransactionId != m_LastConnectTransactionId) 
    {
        WFCError("WDI_SET_SAE_AUTH_PARAMS called with invalid TransactionId: %llu, expected: %llu\n",
            pWdiHeader->TransactionId, m_LastConnectTransactionId);
        return STATUS_INVALID_DEVICE_REQUEST;   
    }

    WDI_INDICATION_SAE_AUTH_PARAMS_NEEDED_PARAMETERS SAEAuthParamsNeeded{};
    UINT8* pOutput = nullptr;
    ULONG cbOutput = 0;

    // Commit frame when Status = 0:    FiniteCyclicGroup + Scalar + Element
    // Commit frame when Status = 76:   FiniteCyclicGroup + AntiCloggingToken
    WFCInfo("WDI_SET_SAE_AUTH_PARAMS called!!!\n");
    if (WDI_SAE_REQUEST_TYPE_COMMIT_PARAMS == setSAEAuthParams.SAERequestType)
    {
        WFCInfo("[SAE] WDI_SET_SAE_AUTH_PARAMS has Commit request for Tx, Setting CommitResponse for Rx\n");

        SAEAuthParamsNeeded.SAEIndicationType = WDI_SAE_INDICATION_TYPE_COMMIT_FRAME;
        SAEAuthParamsNeeded.Optional.SAECommitFrame_IsPresent = 1;

        //
        // Send reflection attack first
        //
        SAEAuthParamsNeeded.SAECommitFrame.ElementCount = sizeof(pucSAECommitResponseReflection);
        SAEAuthParamsNeeded.SAECommitFrame.pElements = pucSAECommitResponseReflection;
    }
    else if (
        (WDI_SAE_REQUEST_TYPE_FAILURE == setSAEAuthParams.SAERequestType) &&
        (WDI_SAE_STATUS_COMMIT_MESSAGE_REFLECTION_ATTACK_DETECTED == setSAEAuthParams.SAEStatus))
    {
        WFCInfo("[SAE] WDI_SET_SAE_AUTH_PARAMS returned Reflection error -- Inidicate proper CommitResponse for Rx\n");

        SAEAuthParamsNeeded.SAEIndicationType = WDI_SAE_INDICATION_TYPE_CONFIRM_FRAME;
        SAEAuthParamsNeeded.Optional.SAECommitFrame_IsPresent = 1;
        SAEAuthParamsNeeded.SAECommitFrame.ElementCount = sizeof(pucSAECommitResponse);
        SAEAuthParamsNeeded.SAECommitFrame.pElements = pucSAECommitResponse;
    }
    else if (WDI_SAE_REQUEST_TYPE_CONFIRM_PARAMS == setSAEAuthParams.SAERequestType)
    {
        WFCInfo("[SAE] WDI_SET_SAE_AUTH_PARAMS has Confirm request for Tx, Setting ConfirmResponse for Rx\n");

        if (g_dwSaeResendConfirmRequested)
        {
            SAEAuthParamsNeeded.SAEIndicationType = WDI_SAE_INDICATION_TYPE_CONFIRM_FRAME;
            SAEAuthParamsNeeded.Optional.SAECommitFrame_IsPresent = 1;
            SAEAuthParamsNeeded.SAECommitFrame.ElementCount = sizeof(pucSAEConfirmResponse);
            SAEAuthParamsNeeded.SAECommitFrame.pElements = pucSAEConfirmResponse;
        }
        else
        {
            g_dwSaeResendConfirmRequested = 1;

            SAEAuthParamsNeeded.SAEIndicationType = WDI_SAE_INDICATION_TYPE_CONFIRM_REQUEST_RESEND_REQUEST;
        }
    }
    else
    {
        if (WDI_SAE_REQUEST_TYPE_FAILURE == setSAEAuthParams.SAERequestType)
        {
            WFCInfo("[SAE] OID_WDI_SET_SAE_AUTH_PARAMS has indicated error - %d\n", setSAEAuthParams.SAEStatus);
        }
        else if (WDI_SAE_REQUEST_TYPE_SUCCESS == setSAEAuthParams.SAERequestType)
        {
            WFCInfo("[SAE] OID_WDI_SET_SAE_AUTH_PARAMS has indicated SAE success - %d\n", setSAEAuthParams.SAEStatus);
        }
        else
        {
            WFCInfo("[SAE] OID_WDI_SET_SAE_AUTH_PARAMS has set INVALID Request type = %d\n", setSAEAuthParams.SAERequestType);
        }

        // Send the association indication
        // This assumes that the association result fields are in the right order
        if (WDI_AUTH_ALGO_WPA3_SAE == m_LastAuthAlgo)
        {
            g_ConnectEntries[m_LastConnectEntryId].pTlvAssociationResult[27] = (UCHAR)WDI_AUTH_ALGO_WPA3_SAE;
        }
        else
        {
            g_ConnectEntries[m_LastConnectEntryId].pTlvAssociationResult[27] = (UCHAR)WDI_AUTH_ALGO_RSNA_PSK;
        }

        WifiIhvSendUnsolicitedIndicationToOs(
            m_Device,
            pWdiHeader,
            WDI_INDICATION_ASSOCIATION_RESULT,
            g_ConnectEntries[m_LastConnectEntryId].pTlvAssociationResult,
            g_ConnectEntries[m_LastConnectEntryId].TlvAssociationResultSize);
        RtlCopyMemory(&m_ConnectedPeer, &g_ConnectEntries[m_LastConnectEntryId].pMacAddress, sizeof(DOT11_MAC_ADDRESS));

        // Report link quality
        WX_RETURN_NTSTATUS_IF_NOT_NT_SUCCESS_MSG(WifiIhvSendLinkStateIndication(pWdiHeader, 1),
            "Failed WifiIhvSendLinkStateIndication");

        // Complete the transaction to let the M4 hanlder WifiIhvGetPendingTransitionStatus know that association is complete
        m_LastConnectTransactionId = 0;

#ifdef WIFI_IHV_HANDSHAKE
        //
        // Receive M1 frame of 4-way handshake
        //
        RecieveDatapathFrame(0x33, sizeof(pucM1SaeFrame), pucM1SaeFrame);

        //
        // Receive M3 frame of 4-way handshake
        //
        RecieveDatapathFrame(0x33, sizeof(pucM3SaeFrame), pucM3SaeFrame);
#endif
        return STATUS_SUCCESS;
    }

    RtlCopyMemory(SAEAuthParamsNeeded.BssId.Address, &g_ConnectEntries[m_LastConnectEntryId].pMacAddress, sizeof(DOT11_MAC_ADDRESS));

    auto ndisStatus =
        GenerateWdiIndicationSaeAuthParamsNeeded(&SAEAuthParamsNeeded, 0, m_TlvContext, &cbOutput, &pOutput);
    if (ndisStatus == NDIS_STATUS_SUCCESS)
    {
        WifiIhvSendUnsolicitedIndicationToOs(m_Device, pWdiHeader, WDI_INDICATION_SAE_AUTH_PARAMS_NEEDED, pOutput, cbOutput);

        FreeGenerated(pOutput);
    }
    else
    {
        WFCError("Failed to generate WDI_INDICATION_SAE_AUTH_PARAMS_NEEDED - 0x%08x\n", ndisStatus);
    }

    return STATUS_SUCCESS;
}

_Use_decl_annotations_
NTSTATUS WifiHAL::WifiIhvDisconnect(const WDI_TASK_DISCONNECT_PARAMETERS&, const PWDI_MESSAGE_HEADER pWdiHeader, UINT)
{
    UCHAR s_TLV_Disassociation[] =
    {
        // WDI_TLV_ASSOCIATION_RESULT
        0xBC, 0x00,
        0x0A, 0x00,

            0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00,

            // WDI_TLV Need Peer Cleanup Params
            0xb4, 0x00,
            0x01, 0x00,

            0x00
    };
    WDI_ASSOC_STATUS DisassocStatus = WDI_ASSOC_STATUS_DISASSOCIATED_BY_HOST;

    // klimt v0.2: deauthenticate + tear down STAREC / BSSINFO in the firmware
    Kw6653Disconnect();

    RtlCopyMemory(&s_TLV_Disassociation[4], &m_ConnectedPeer, sizeof(DOT11_MAC_ADDRESS));
    RtlCopyMemory(&s_TLV_Disassociation[10], &DisassocStatus, sizeof(ULONG));

    // Send the disassociation indication
    WifiIhvSendUnsolicitedIndicationToOs(m_Device, pWdiHeader, WDI_INDICATION_DISASSOCIATION, s_TLV_Disassociation, sizeof(s_TLV_Disassociation));

    m_LastConnectEntryId = 0; // Disconnected State

#ifdef NETV_SUPPORT_TX_DEMUXING
    WifiAdapterRemovePeer(
        WifiGetIhvDeviceContext(m_Device)->netAdapters[pWdiHeader->PortId],
        reinterpret_cast<NET_EUI48_ADDRESS*>(&m_ConnectedPeer));
#endif
    RtlZeroMemory(&m_ConnectedPeer, sizeof(DOT11_MAC_ADDRESS));

    return STATUS_SUCCESS;
}

// -------- WDI_GET_SUPPORTED_DEVICE_SERVICES (OID_WDI_GET_SUPPORTED_DEVICES) --------
// Property GET: the request has no input (Inputs is empty). Builds the
// WDI_TLV_DEVICE_SERVICE_GUID_LIST result advertising GUID_OEM_SAMPLE_DEVICE_SERVICE and
// serializes it via the generated TLV generator, so the OS learns which device services
// this driver supports.
// OutBuffer receives the full WDI message (header + TLVs); BytesWritten = total length.
_Use_decl_annotations_
NTSTATUS WifiHAL::WifiIhvGetSupportedDeviceServices(const WDI_GET_SUPPORTED_DEVICE_SERVICES_INPUTS& Inputs, void* OutBuffer, ULONG OutBufferLen, ULONG& BytesWritten)
{
    UNREFERENCED_PARAMETER(Inputs); // GET request carries no input data

    BytesWritten = sizeof(WDI_MESSAGE_HEADER);

    if (OutBuffer == nullptr || OutBufferLen < sizeof(WDI_MESSAGE_HEADER))
    {
        WFCError("GetSupportedDeviceServices: invalid out buffer (OutBufferLen=%u)", OutBufferLen);
        return STATUS_INVALID_PARAMETER;
    }

    // WDI_TLV_DEVICE_SERVICE_GUID_LIST: a list containing our single device service GUID.
    // WDI_GUID_LIST_CONTAINER is ArrayOfElements<GUID>; SimpleAssign points it at our
    // stack array (the generator copies the data while serializing the TLV).
    GUID supportedServices[] = { GUID_OEM_SAMPLE_DEVICE_SERVICE };

    WDI_GET_SUPPORTED_DEVICE_SERVICES_PARAMETERS results{};
    results.DeviceServiceGUIDList.SimpleAssign(supportedServices, ARRAYSIZE(supportedServices));

    // Generate the TLV byte stream. ReservedHeaderLength reserves room for the
    // WDI_MESSAGE_HEADER at the front of the produced buffer.
    ULONG generatedLength = 0;
    UINT8* pGenerated = nullptr;

    NDIS_STATUS genStatus = GenerateWdiGetSupportedDeviceServices(
        &results, sizeof(WDI_MESSAGE_HEADER), m_TlvContext, &generatedLength, &pGenerated);

    NTSTATUS ntStatus = Wifi::ConvertNDISSTATUSToNTSTATUS(genStatus);
    if (!NT_SUCCESS(ntStatus) || pGenerated == nullptr)
    {
        WFCError("GetSupportedDeviceServices: Generate failed, status=%!STATUS!", ntStatus);
        return ntStatus;
    }

    if (OutBufferLen < generatedLength)
    {
        WFCError("GetSupportedDeviceServices: out buffer too small (have=%u need=%u)",
            OutBufferLen, generatedLength);
        FreeGenerated(pGenerated);
        return STATUS_BUFFER_TOO_SMALL;
    }

    RtlCopyMemory(OutBuffer, pGenerated, generatedLength);
    BytesWritten = generatedLength;
    FreeGenerated(pGenerated);

    WFCInfo("GetSupportedDeviceServices: advertised %u device service(s), %u bytes",
        ARRAYSIZE(supportedServices), BytesWritten);
    return STATUS_SUCCESS;
}

// -------- OEM Device Service Command (OID_WDI_DEVICE_SERVICE_COMMAND) --------
// Reads the request data blob (WDI_TLV_DEVICE_SERVICE_PARAMS_DATA_BLOB) parsed into
// Inputs.Params, expects "Hello, My Driver", and returns "Nice to meet you, My OEM"
// as the response data blob, serialized via the generated TLV generator.
// OutBuffer receives the full WDI message (header + TLVs); BytesWritten = total length.
_Use_decl_annotations_
NTSTATUS WifiHAL::WifiIhvDeviceServiceCommand(const WDI_DEVICE_SERVICE_COMMAND_INPUTS& Inputs, void* OutBuffer, ULONG OutBufferLen, ULONG& BytesWritten)
{
    BytesWritten = sizeof(WDI_MESSAGE_HEADER);

    if (OutBuffer == nullptr || OutBufferLen < sizeof(WDI_MESSAGE_HEADER))
    {
        WFCError("OEM device service: invalid out buffer (OutBufferLen=%u)", OutBufferLen);
        return STATUS_INVALID_PARAMETER;
    }

    // Log the request data blob ("Hello, My Driver"), if present.
    if (Inputs.Optional.Params_IsPresent &&
        Inputs.Params.ElementCount > 0 &&
        Inputs.Params.pElements[0].ElementCount > 0 &&
        Inputs.Params.pElements[0].pElements != nullptr)
    {
        WFCInfo("OEM device service: opcode=0x%08X, received %u-byte data blob: %hs",
            Inputs.Opcode,
            Inputs.Params.pElements[0].ElementCount,
            reinterpret_cast<const char*>(Inputs.Params.pElements[0].pElements));
    }
    else
    {
        WFCInfo("OEM device service: opcode=0x%08X, no input data blob", Inputs.Opcode);
    }

    // Build the response data blob ("Nice to meet you, My OEM"), including the null terminator.
    // SimpleAssign points the blob at this buffer (no copy); the generator copies the bytes
    // while serializing, and the buffer outlives that call.
    UINT8 responseBytes[] = OEM_DEVICE_SERVICE_RESPONSE_STRING;

    WDI_BYTE_BLOB responseBlob{};
    responseBlob.SimpleAssign(responseBytes, static_cast<UINT32>(sizeof(responseBytes)));

    WDI_DEVICE_SERVICE_COMMAND_PARAMETERS params{};
    params.Optional.Params_IsPresent = TRUE;
    params.Params.SimpleAssign(&responseBlob, 1);

    // Serialize WDI_TLV_DEVICE_SERVICE_PARAMS_DATA_BLOB into the response message.
    ULONG generatedLength = 0;
    UINT8* pGenerated = nullptr;

    NDIS_STATUS genStatus = GenerateWdiDeviceServiceCommand(
        &params, sizeof(WDI_MESSAGE_HEADER), m_TlvContext, &generatedLength, &pGenerated);

    NTSTATUS ntStatus = Wifi::ConvertNDISSTATUSToNTSTATUS(genStatus);
    if (!NT_SUCCESS(ntStatus) || pGenerated == nullptr)
    {
        WFCError("OEM device service: Generate failed, status=%!STATUS!", ntStatus);
        return ntStatus;
    }

    if (OutBufferLen < generatedLength)
    {
        WFCError("OEM device service: out buffer too small (have=%u need=%u)",
            OutBufferLen, generatedLength);
        FreeGenerated(pGenerated);
        return STATUS_BUFFER_TOO_SMALL;
    }

    RtlCopyMemory(OutBuffer, pGenerated, generatedLength);
    BytesWritten = generatedLength;
    FreeGenerated(pGenerated);

    WFCInfo("OEM device service: responded with \"%hs\" (%u bytes)",
        reinterpret_cast<const char*>(responseBytes), BytesWritten);
    return STATUS_SUCCESS;
}


// ---------------------------------------------------------------------------------------------------------
// klimt v0.2: WDI_SET_ADD_CIPHER_KEYS / WDI_SET_DELETE_CIPHER_KEYS from the raw TLV stream.
// KW_TLV_SET_CIPHER_KEY_INFO (0x52) { PEER_MAC_ADDRESS 0x4C (6), CIPHER_KEY_ID 0x4D (u32),
//   CIPHER_KEY_TYPE_INFO 0x4E { u32 CipherAlgorithm, u32 Direction, u8 Static, u32 KeyType },
//   CIPHER_KEY_RECEIVE_SEQUENCE_COUNT 0x4F (6), CIPHER_KEY_CCMP_KEY 0x50 (16) }
// ---------------------------------------------------------------------------------------------------------
_Use_decl_annotations_
NTSTATUS WifiHAL::KwSetAddCipherKeys(const UCHAR* Tlv, ULONG TlvLen)
{
    ULONG o = 0;
    ULONG keys = 0;

    while (o + 4 <= TlvLen)
    {
        USHORT t = static_cast<USHORT>(Tlv[o] | (Tlv[o + 1] << 8));
        USHORT l = static_cast<USHORT>(Tlv[o + 2] | (Tlv[o + 3] << 8));
        if (o + 4 + l > TlvLen)
        {
            return STATUS_INVALID_PARAMETER;
        }

        if (t == KW_TLV_SET_CIPHER_KEY_INFO)
        {
            const UCHAR* c = Tlv + o + 4;
            ULONG q = 0;
            ULONG keyId = 0;
            ULONG algo = 0xFFFFFFFF;
            ULONG keyType = 0;
            const UCHAR* key = nullptr;
            ULONG keyLen = 0;
            const UCHAR* rsc = nullptr;
            UCHAR tkip[32] = {};                    // v0.2.2: TK (16) | MIC (16) from WDI_TLV_CIPHER_KEY_TKIP_INFO
            ULONG tkipParts = 0;

            while (q + 4 <= l)
            {
                USHORT st = static_cast<USHORT>(c[q] | (c[q + 1] << 8));
                USHORT sl = static_cast<USHORT>(c[q + 2] | (c[q + 3] << 8));
                const UCHAR* v = c + q + 4;
                if (q + 4 + sl > l)
                {
                    return STATUS_INVALID_PARAMETER;
                }

                if ((st == KW_TLV_CIPHER_KEY_ID) && (sl >= 4))
                {
                    keyId = KwGet32(v);
                }
                else if ((st == KW_TLV_CIPHER_KEY_TYPE_INFO) && (sl >= 13))
                {
                    algo = KwGet32(v);
                    keyType = KwGet32(v + 9);
                }
                else if (st == KW_TLV_CIPHER_KEY_CCMP_KEY)
                {
                    key = v;
                    keyLen = sl;
                }
                else if ((st == KW_TLV_CIPHER_KEY_RSC) && (sl >= 6))
                {
                    rsc = v;
                }
                else if (st == KW_TLV_CIPHER_KEY_TKIP_INFO)
                {
                    ULONG z = 0;
                    while (z + 4 <= sl)
                    {
                        USHORT zt = static_cast<USHORT>(v[z] | (v[z + 1] << 8));
                        USHORT zl = static_cast<USHORT>(v[z + 2] | (v[z + 3] << 8));
                        if (z + 4 + zl > sl)
                        {
                            return STATUS_INVALID_PARAMETER;
                        }
                        if ((zt == KW_TLV_CIPHER_KEY_TKIP_KEY) && (zl == 16))
                        {
                            RtlCopyMemory(tkip, v + z + 4, 16);
                            tkipParts |= 1;
                        }
                        else if ((zt == KW_TLV_CIPHER_KEY_TKIP_MIC) && (zl == 16))
                        {
                            RtlCopyMemory(tkip + 16, v + z + 4, 16);
                            tkipParts |= 2;
                        }
                        z += 4u + zl;
                    }
                }

                q += 4u + sl;
            }

            WFCInfo("klimt key: algo %u type %u id %u len %u rsc %u", algo, keyType, keyId, keyLen, (rsc != nullptr) ? 1 : 0);
            m_KwKeys++;
            if (keyType == KW_KEY_IGTK)
            {
                // no PMF: nothing to install
            }
            else if ((algo == KW_CIPHER_TKIP) && (keyType == KW_KEY_GROUP) && (tkipParts == 3) && (keyId <= 3))
            {
                // v0.2.2: TKIP group key of a WPA/WPA2 mixed-mode AP (pairwise stays CCMP)
                ULONG r = Kw6653SetKey(FALSE, keyId, 2 /* TKIP */, tkip, 32, rsc, (rsc != nullptr) ? 6u : 0u);
                RtlSecureZeroMemory(tkip, sizeof(tkip));
                if (r != 0)
                {
                    WFCError("klimt TKIP group key install failed: %u", r);
                    return STATUS_UNSUCCESSFUL;
                }
            }
            else if ((algo != KW_CIPHER_CCMP) || (key == nullptr) || (keyLen != 16) || (keyId > 3) ||
                     ((keyType != KW_KEY_PAIRWISE) && (keyType != KW_KEY_GROUP)))
            {
                return STATUS_NOT_SUPPORTED;
            }
            else
            {
                BOOLEAN pairwise = (keyType == KW_KEY_PAIRWISE) ? TRUE : FALSE;
                ULONG r = Kw6653SetKey(pairwise, keyId, 4 /* CCMP */, key, keyLen, rsc, (rsc != nullptr) ? 6u : 0u);
                if (r != 0)
                {
                    WFCError("klimt key install failed: %u", r);
                    return STATUS_UNSUCCESSFUL;
                }
            }
            keys++;
        }

        o += 4u + l;
    }

    return (keys != 0) ? STATUS_SUCCESS : STATUS_INVALID_PARAMETER;
}

_Use_decl_annotations_
NTSTATUS WifiHAL::KwSetDeleteCipherKeys(const UCHAR* Tlv, ULONG TlvLen)
{
    // v0.2: keys live as long as the association (STAREC removal on disconnect clears them in the firmware);
    // here only the "use protection" state is dropped. v0.2.16: the request is logged first (DelKeyTlv, Klog kind 21)
    Kw6653NoteDeleteKeys(Tlv, TlvLen);
    Kw6653DeleteKeys();
    return STATUS_SUCCESS;
}

_Use_decl_annotations_
NTSTATUS WifiHAL::KwSetNoop(const UCHAR* Tlv, ULONG TlvLen)
{
    UNREFERENCED_PARAMETER(Tlv);
    UNREFERENCED_PARAMETER(TlvLen);
    return STATUS_SUCCESS;
}
