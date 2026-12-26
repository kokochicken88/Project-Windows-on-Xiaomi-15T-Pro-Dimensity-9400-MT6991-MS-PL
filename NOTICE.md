# Notices and origins

| Files | Origin | License |
|---|---|---|
| `KlimtWifiCx/src/network`, except the files below | [microsoft/Windows-driver-samples](https://github.com/microsoft/Windows-driver-samples), `network/wlan/wificx` and `network/netadaptercx/netvadapterlibrary`, Copyright (c) Microsoft Corporation | MS-PL (`LICENSE`) |
| `drivercode/kw6653_v0_2_35.c`, `drivercode/kw6653.h`, the scripts and `KlimtWifiCx/verify` | Copyright (c) 2026 Ko_KO_CHICKEN | MS-PL (`LICENSE`) |
| `KlimtWifiCx/src/wil` | [microsoft/wil](https://github.com/microsoft/wil), commit `3c00e7f1d8cf9930bbb8e5be3ef0df65c84e8928`, Copyright (c) Microsoft Corporation | MIT (`KlimtWifiCx/src/wil/LICENSE-wil.txt`) |

These Microsoft files were changed for this driver, changes Copyright (c) 2026 Ko_KO_CHICKEN:

- `wlan/wificx/drivercode`: `adapter.cpp`, `wifihal.cpp`, `wifihal.h`, `wifirequest.cpp`, `wifitransition.cpp`
- `netadaptercx/netvadapterlibrary/code`: `adapter.cpp`, `rxqueue.cpp`, `rxqueue.h`, `txqueue.cpp`, `txqueue.h`
- `wlan/wificx/km`: `KlimtWifiCx.vcxproj` and `KlimtWifiCx.inf`, based on the sample's project and INF

## Sources of the MT6653 details

Register addresses, descriptor layouts and firmware command formats in `kw6653_v0_2_35.c` come from the sources below. Names such as `gen4m` and `mt76` in its comments refer to them. Their code is not included.

- MediaTek's `gen4m` Wi-Fi driver as published by Motorola, `MotorolaMobilityLLC/vendor-mediatek-kernel_modules-connectivity-wlan-core-gen4m` (BSD-2-Clause), Copyright (c) MediaTek Inc.
- The `gen4m` kernel module on the phone (`wlan_drv_gen4m_6991_6653`, dual BSD/GPL): which commands it sends, and its defaults
- `mt76` in the Linux kernel (BSD-3-Clause-Clear)
- The phone's device tree: addresses and front-end layout

## Not included

MT6653 firmware, Wi-Fi NVRAM and `devcon.exe`. The two `.bin` files in `KlimtWifiCx/verify` are test data with an invented MAC address.

MediaTek, Xiaomi, Dimensity, Microsoft and Windows are trademarks of their owners. This project is not affiliated with or endorsed by any of them.
