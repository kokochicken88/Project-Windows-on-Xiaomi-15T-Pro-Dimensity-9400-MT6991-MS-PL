## Use of AI

This project was made with AI. Most of the code and documentation was written by AI assistants. Ko_KO_CHICKEN directed the work and tested it on the phone. Read the code before you rely on it.

# pIMP – Wi-Fi driver (MS-PL part)

Windows 11 ARM64 Wi-Fi driver for the MediaTek MT6653 in the **Xiaomi 15T Pro** (`klimt`, Dimensity 9400+ / MT6991). It belongs to [pIMP – Project Impossible](https://github.com/kokochicken88/Project-Windows-on-Xiaomi-15T-Pro-Dimensity-9400-MT6991).

It has its own repository because of its license: the driver is built on Microsoft's WiFiCx sample, which is MS-PL, and MS-PL code cannot be combined with the GPL code of the main repository.

[繁體中文](#繁體中文)

## Status

v0.2.35 runs on the phone. One speed test over 5 GHz gave 134 Mb/s down and 40 Mb/s up.

| | |
|---|---|
| Networks | 2.4 GHz and 5 GHz, open or WPA2-PSK (CCMP), WPA/WPA2 mixed |
| Speed | 802.11a/b/g/n/ac, 2 streams, up to 80 MHz |
| Not supported | WPA3, 802.1X (enterprise), protected management frames, 6 GHz, Wi-Fi 6/7 rates, hotspot, Bluetooth |

**Known problem:** the connection can drop under heavy CPU load, for example when the Microsoft Store opens. Reconnecting then usually fails, and the device may show Code 43. Restart the phone.

## How it works

The driver cannot start the chip by itself. `KlimtWifiProbeDxe` in the main repository's UEFI powers the MT6653, loads its firmware and leaves a hand-over block in memory. The driver checks that block and takes over from there. Without it, the driver installs but finds no networks.

| Path | Content |
|---|---|
| `KlimtWifiCx/src/network/wlan/wificx/drivercode/kw6653_v0_2_35.c`, `kw6653.h` | The MT6653 core: scan, connect, keys, data |
| The rest of `KlimtWifiCx/src/network` | Microsoft's WiFiCx and netvadapter samples, partly changed (list in [`NOTICE.md`](NOTICE.md)) |
| `KlimtWifiCx/src/wil` | Microsoft's Windows Implementation Library (MIT) |
| `KlimtWifiCx/verify` | A simulated MT6653 and access point that run the core on a PC |

## Install

You need the UEFI and the Windows installation from the main repository first.

1. **Wi-Fi files.** Give the UEFI the Wi-Fi firmware and the Wi-Fi NVRAM from your own phone, as described under [Files you have to take from your own phone](https://github.com/kokochicken88/Project-Windows-on-Xiaomi-15T-Pro-Dimensity-9400-MT6991#files-you-have-to-take-from-your-own-phone). They are not provided here.
2. **Certificate.** Once per PC, run [`windows/new-test-cert.ps1`](https://github.com/kokochicken88/Project-Windows-on-Xiaomi-15T-Pro-Dimensity-9400-MT6991/blob/main/windows/new-test-cert.ps1) from the main repository. If you already built its other drivers, you have the certificate.
3. **Build.** Mount the Enterprise WDK ISO (10.0.28000 was used) and run `build_klimtwificx_v0_2_35.cmd` in `KlimtWifiCx`. The result is the folder `package-klimtwificx-v0_2_35`. It contains `devcon.exe` from your EWDK, which belongs to Microsoft: do not redistribute it.
4. **Install.** Copy that folder to the phone and run `install_klimtwificx_v0_2_35.cmd` as administrator. Windows must have test signing on.
5. **Prefer 5 GHz (optional).** Run `klimtwificx_set_v0_2_35.cmd prefer5g` as administrator in a command prompt and restart. `klimtwificx_set_v0_2_35.cmd default` undoes it.

`klimtwificx_status_v0_2_35.cmd` writes a report to `klimtwificx_status.txt` and `wlan-report-latest.html`. **Both contain network names, MAC and IP addresses. Remove them before you post a report.**

`uninstall_klimtwificx_v0_2_35.cmd` removes the device.

## License

Copyright (c) 2026 Ko_KO_CHICKEN, to the extent permitted by applicable law. Third-party parts belong to their respective owners.

MS-PL, see `LICENSE`. `KlimtWifiCx/src/wil` is MIT. Origins are listed in `NOTICE.md`.

Issues and test reports are welcome. Pull requests are not merged for now. No warranty. You do this at your own risk.

---

## 繁體中文

**小米 15T Pro**（`klimt`，天璣 9400+／MT6991）上聯發科 MT6653 的 Windows 11 ARM64 Wi-Fi 驅動，屬於 [pIMP – Project Impossible](https://github.com/kokochicken88/Project-Windows-on-Xiaomi-15T-Pro-Dimensity-9400-MT6991)。

單獨放一個倉庫是因為授權：這支驅動以微軟的 WiFiCx 範例為基礎，範例是 MS-PL，不能和主倉庫的 GPL 程式碼合在一起。

### 狀態

v0.2.35 在手機上可以使用。5 GHz 測速一次，下載 134 Mb/s、上傳 40 Mb/s。

| | |
|---|---|
| 網路 | 2.4 GHz 與 5 GHz；開放網路、WPA2-PSK（CCMP）、WPA/WPA2 混合 |
| 速度 | 802.11a/b/g/n/ac，2 條空間串流，最高 80 MHz |
| 不支援 | WPA3、802.1X（企業網路）、管理訊框保護、6 GHz、Wi-Fi 6/7 速率、熱點、藍牙 |

**已知問題：** CPU 負載很重時可能斷線，例如開啟 Microsoft Store 的時候。之後通常連不回去，裝置可能顯示代碼 43，要重新啟動手機。

### 運作方式

驅動不能自己啟動晶片。主倉庫 UEFI 裡的 `KlimtWifiProbeDxe` 會替 MT6653 上電、載入韌體，並在記憶體留下交接資料；驅動檢查過這份資料才接手。沒有它，驅動裝得上，但找不到任何網路。

| 路徑 | 內容 |
|---|---|
| `KlimtWifiCx/src/network/wlan/wificx/drivercode/kw6653_v0_2_35.c`、`kw6653.h` | MT6653 核心：掃描、連線、金鑰、資料傳輸 |
| `KlimtWifiCx/src/network` 其餘部分 | 微軟的 WiFiCx 與 netvadapter 範例，部分改過（清單在 [`NOTICE.md`](NOTICE.md)） |
| `KlimtWifiCx/src/wil` | 微軟的 Windows Implementation Library（MIT） |
| `KlimtWifiCx/verify` | 模擬的 MT6653 與基地台，可在電腦上執行驅動核心 |

### 安裝

要先有主倉庫的 UEFI，並且裝好 Windows。

1. **Wi-Fi 檔案。** 照主倉庫的[要從自己手機取得的檔案](https://github.com/kokochicken88/Project-Windows-on-Xiaomi-15T-Pro-Dimensity-9400-MT6991#要從自己手機取得的檔案)，把你手機的 Wi-Fi 韌體和 Wi-Fi NVRAM 交給 UEFI。這裡不提供。
2. **憑證。** 每台電腦執行一次主倉庫的 [`windows/new-test-cert.ps1`](https://github.com/kokochicken88/Project-Windows-on-Xiaomi-15T-Pro-Dimensity-9400-MT6991/blob/main/windows/new-test-cert.ps1)。已經建置過其他驅動的話，憑證就有了。
3. **建置。** 掛載 Enterprise WDK ISO（使用的是 10.0.28000），在 `KlimtWifiCx` 執行 `build_klimtwificx_v0_2_35.cmd`，產物是資料夾 `package-klimtwificx-v0_2_35`。裡面有從你的 EWDK 複製的 `devcon.exe`，它是微軟的檔案，請不要再散布。
4. **安裝。** 把那個資料夾複製到手機，以系統管理員身分執行 `install_klimtwificx_v0_2_35.cmd`。Windows 必須開啟測試簽章模式。
5. **優先使用 5 GHz（選用）。** 在系統管理員的命令提示字元執行 `klimtwificx_set_v0_2_35.cmd prefer5g`，然後重新啟動。執行 `klimtwificx_set_v0_2_35.cmd default` 可還原。

`klimtwificx_status_v0_2_35.cmd` 會產生 `klimtwificx_status.txt` 和 `wlan-report-latest.html`。**兩個檔案都含有網路名稱、MAC 和 IP 位址，公開貼出前請先刪掉。**

`uninstall_klimtwificx_v0_2_35.cmd` 會移除裝置。

### 授權

Copyright (c) 2026 Ko_KO_CHICKEN，以適用法律允許的範圍為限。第三方部分的權利屬於各自的權利人。

MS-PL，見 `LICENSE`；`KlimtWifiCx/src/wil` 是 MIT。來源列在 `NOTICE.md`。

歡迎回報問題和測試結果，目前不合併 Pull Request。沒有任何保固，風險自負。

### AI 使用聲明

本項目使用 AI 製作。大部分程式碼和文件由 AI 助手寫成，Ko_KO_CHICKEN 主導並在手機上實測。使用前請自行檢查程式碼。
