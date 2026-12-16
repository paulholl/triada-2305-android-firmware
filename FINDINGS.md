# Technical findings

Analysis date: 16 December 2026. Firmware build date: 16 June 2026.

Device: a low-cost Android 12 phone on the MediaTek MT6762 reference platform (`k62v1_64_bsp`). The brand, model and build number are withheld while the brand is given time to respond. It is not yet known whether the phone is genuine or counterfeit.

## Summary

The factory firmware:

1. **Shows fake specifications** (1TB storage, 16GB RAM, "Snapdragon 8 Gen 4", 108MP camera, 8800mAh battery, Android 15, model "S25Ultra") and records the real specifications alongside them in its own configuration (3GB RAM, 16GB storage, 8MP/2MP cameras, 3200mAh battery).
2. **Is engineered to defeat the tools a buyer would use to check it**: it rewrites on-screen text inside AnTuTu, CPU-Z, CPU X, AIDA64, DevCheck, Ludashi, the Google Play Store, Google apps and Settings; replaces AnTuTu's "fake device" verdict with its "real device" verdict; and silently substitutes old, controllable copies of CPU-Z and CPU X when the user installs them from Google Play.
3. **Shows a permanent 5-bar signal indicator** (`persist.sys.yyt.signal=5`), which could mislead a user into believing calls or texts would connect.
4. **Sends hardware identifiers to servers in China and Singapore** (IMEI, IMSI, Android ID, serial number, Wi-Fi MAC address, flash chip ID).
5. **Contains a remote silent-install channel** that installs any APK or complete firmware the operator's server specifies.
6. **Is signed with Google's public AOSP test keys** (whose private halves are published), while labelling itself `release-keys`. Any third party can therefore produce firmware updates the phone will accept, or apps that receive full system privileges.
7. **Contains a Triada-family backdoor in Android's core native library** (`libandroid_runtime.so`). It loads into nearly every app process, reports device identifiers to its operators, and downloads and runs any code they send, inside the apps they choose. It also installs and removes apps silently. WhatsApp, Facebook, Instagram, LINE, Twitter, Chrome, the messaging apps and the dialler are named in it as targets. See section 10.

The code recovered from the firmware contains no routine that reads user content (typed text, passwords, messages, contacts, call logs, clipboard). That is not evidence that user content was safe: the backdoor runs whatever its servers send, with the same access as the app it is running inside, and those later modules are not stored in the firmware. See "What was not found" for the scope of that check.

## Displayed and real specifications

| Item | Shown by firmware | Real value recorded in the same firmware | Measured |
|---|---|---|---|
| Storage | 1024GB ("1TB") | 16GB | 8.4GB userdata partition + ~1.7GB system |
| RAM | 16GB | 3GB | 2.86GB MemTotal |
| CPU | Snapdragon8_gen4, 10 cores, 2.5GHz | | 4 x Cortex-A53 @ 2.0GHz |
| Rear camera | 108MP | 8MP | |
| Front camera | 72MP | 2MP | |
| Battery | 8800mAh | 3200mAh | |
| Screen | 7.3", 1440x3040 | | 720x1612 |
| Android version | 15 | | 12 (SDK 31) |
| Signal bars | always 5 | | |

Switches enabling the spoof (product/vendor build.prop): `ro.mt_ram_switch=1`, `ro.yyt_rom_switch=1`, `ro.mt_cpu_switch=1`, `ro.mt_cpucore_switch=1`, `ro.mt_screensize_switch=1`, `ro.mt_signal_switch=1`, `ro.yyt.lock_app_version=true`.

Security patch level: 5 May 2022. Google client ID base: `android-coosea`.

## Findings in detail

### 1. Spec spoofing inside Android's core (framework.jar)

`android/widget/TextView.java` (the text widget every app uses), decompiled lines approx. 5716 to 5830:

- In packages `com.google.android.gms`, `com.android.vending` (Play Store), `com.android.settings`, DocumentsUI, every `com.google.android.*` app, `com.abfota.systemUpdate`, `com.antutu.ABenchMark`, `com.ludashi.benchmark`, `com.cpuid.cpu_z`, `com.abs.cpu_z_advance`:
  - text containing "Android" and "12" has "12" replaced with `persist.sys.yyt.sdk` (15);
  - the phone's real model name, and two others, are replaced with `persist.sys.yyt.model` (S25Ultra);
  - in CPU-Z and CPU X, "MT6765"/"MT6762" is replaced with `persist.sys.yyt.cpu` (Snapdragon8_gen4).
- In AnTuTu: `cs.replace(fakestring, realstring)` and `cs.replace(fakesummary, realsummary)`, where the strings are framework resources `zzz_antutu_text` -> `zzz_antutu_real` and `zzz_antutu_summary` -> `zzz_antutu_summary_real`. Further resources present: `antutu_knockoff`, `antutu_fake_devices`, `antutu_fake_iphone`, `antutu_real_device`.
- In the Play Store: any dialog containing "无法安装" ("cannot install") and mentioning CPU X / CPU Z is removed from the screen (log tag `zlb_TV_20260418`).
- Additional rewrite functions: `setLudashingText`, `setAidaText`, `setDevCheckText`.

`android/os/StatFs.java` and `services/.../StorageStatsService.java` contain the storage spoof (`fakeTotalGB`, `getFakeAvailableRom`, `fakeFreeRom`, `fakeTotalRom`), so all apps are told the device has 1TB.

### 2. Silent substitution of hardware-checking apps (services.jar)

`com/android/server/pm/PackageManagerService.java`, decompiled line approx. 15531 onwards: when `ro.yyt.lock_app_version` is true and the package being installed is `com.cpuid.cpu_z` or `com.abs.cpu_z_advance`, the install source is replaced with `/system/media/apk/cpu_z143.apk` or `/system/media/apk/cpu_x392.apk`, downgrades are forced (`installFlags |= 1048576`) and the version Google intended is recorded as `mFakeVersionCode`. Log line: `"lock CPU-Z, allow downgrade, googleDesired="` (tag `zlb_PMS_20260417`).

The bundled `cpu_z143.apk` is genuine CPU-Z signed by CPUID (SHA-256 cert `D7:20:4A:BC:1B:60:62:A9:58:E6:7E:C2:22:85:64:F2:A5:72:7B:B2:1E:15:BC:BC:54:C8:91:70:89:B4:E2:E5`); it is an old version kept so that the framework rewrites above work against it.

### 3. Identifiers sent to China by the factory status bar (YYTSystemUI)

`YYTSystemUI.apk` bundles the AiWinn face-unlock SDK (`com.aiwinn.*`, AdSdkManager version 1.4.7), started from `com/aiwinn/packagedeepsdk/a/a.java:153`. `VLUtils.getAppInfoBean` (line approx. 603) collects IMSI, IMEI, Android ID, Wi-Fi MAC, vendor, model, OS version, operator and network type; `LicenseOnline` encrypts them and POSTs them to rotating "router" hosts:

`pro.ahytwin.com`, `ph.ahytwin.com`, `pro.ah-win.com`, `purl.ah-win.com`, `pro.ahyt-winn.com`, `pro.ai2winn.com`, `pro.aiaiwinn.com`, `pro.ai-winn.com`, `purl.ai-winn.com`, `pro.aiwinwin.com`, `purl.aiwinwin.com` (all `http://.../router`).

The SDK also supports a remote disable state (`initCheckDisableState`).

### 4. AiotFota: remote silent installer (`com.otauc.aiot.tbx.fota`)

System app running as the system user (`sharedUserId=android.uid.system`), no launcher icon, starts at boot, scheduled job and wake-up alarm. Its code is encrypted with the SecShell (Bangcle) packer. It was decrypted by running it in an isolated, network-blocked Android 12 emulator and dumping the in-memory DEX (checksum verified).

- Server: `https://fota.atsota.com/aiot-api/service-client/fota/v1/check`, `.../fota/v1/report`, `.../app/v1/app/check`, `.../app/v1/app/report`. (Strings referring to `download.androidos.org` in the APK resources are leftovers from the LineageOS Updater codebase it is derived from and are not used by the decrypted code.)
- Data sent (`misc/p.java` `h()`, `json/StatusReporter.java`, `sota/ApkVersionCheckWorker.java`): IMEI, IMSI, brand, model, Android version (headers); Android ID (as field `vin`), serial number, Wi-Fi MAC address, flash chip ID, build date, `ro.channel.id`, app versions (body).
- Firmware install: `controller/UpdaterService.java:94` uses `UpdateEngine` on A/B devices, otherwise `RecoverySystem.installPackage` (`j3/e.java:89`) after `RecoverySystem.verifyPackage`.
- APK install: `p3/a.java` downloads the APK named by the server; `misc/d.java` installs it through `PackageInstaller` after checking only an MD5 supplied by the same server. There is no package-name or signature check, so any APK is installed silently with system privileges.
- Server-controlled strategy fields include mandatory upgrade, install time windows and whether the user may refuse.
- The data model (`vin`, `gear`, `parkingBrake`, `speed`, `powerBattery`) shows it is an automotive OTA client ("AIoT", header `tenant: aiot`) reused for phones.
- Server hosting: `fota.atsota.com` answered from `43.134.117.95`, in a Singapore range registered to Aceville Pte Ltd and announced by AS132203 (Tencent). `atsota.com` was registered on 27 November 2025 through Porkbun.
- Server behaviour: one test request was sent to each check endpoint on 16 December 2026 at 20:12:37 GMT, using a serial number that is not this device's. The app check returned `success` with no app to install. The firmware check returned code 30015, "系统中不存在请求的vin码" (the requested VIN does not exist in the system). No APK or firmware was offered, so what the server sends to a registered device is not known.
- Public reporting: the same package (v2.0.7) is described in the XS19Pro report (see "Related public research"), whose author could not decrypt it and so did not identify its server. No public reporting of `fota.atsota.com` or `43.134.117.95` was found.

### 5. Signing keys are Google's public AOSP test keys

| Key | Fingerprint on device (SHA-256) | Matches (android-12.0.0_r2, `build/target/product/security/`) |
|---|---|---|
| OTA trust key, `/system/etc/security/otacerts.zip` -> `testkey.x509.pem` | `A4:0D:A8:0A:59:D1:70:CA:A9:50:CF:15:C1:8C:45:4D:47:A3:9B:26:98:9D:8B:64:0E:CD:74:5B:A7:1B:F5:DC` | `testkey.x509.pem` |
| Platform key (signs `framework-res.apk`, `AiotFota.apk`) | `C8:A2:E9:BC:CF:59:7C:2F:B6:DC:66:BE:E2:93:FC:13:F2:FC:47:EC:77:BC:6B:2B:0D:52:C1:1F:51:19:2A:B8` | `platform.x509.pem` |

The private keys for both are published in the Android Open Source Project. Consequences: anyone can build a firmware update that recovery will accept, and any app signed with the published platform key can claim the system user and its privileges. The build fingerprint nevertheless declares `release-keys`.

### 6. Permission backdoor by package name (framework)

`com/android/server/pm/permission/PermissionManagerService.java` line approx. 759: `checkPermission` returns GRANTED for any package in `ScPMUtil.securityApp` (`com.freeme.lite.statistic`, `com.freeme.secureguard`, `com.freeme.lite.gopush`, `com.zhuoyi.appstore`, `com.freeme.cloud.secureguard`, `com.freeme.launcher`). The check is by name only, with no signature check. None of these packages were installed on the device. A dormant switch `ro.yyt.open_permission` (not set on this build) would pre-grant location, storage, media location and Bluetooth permissions to apps.

### 7. Face-photo uploader in Heils face unlock (not wired up in this build)

`HeilsFaceUnlock.apk` (system user, camera access) hides code in a fake library path (`androidx/emoji2/text/e.java`). Method `o0` reads rows `select * from user where upload= 0` and uploads the stored face photos (form field `faceImg`) with the Wi-Fi MAC and mobile country code to `http://face.heils.cn:8081/facerecognition/api/temppersonrecord/upload` over unencrypted HTTP. Its only trigger is a handler message (code 100) that nothing in the app sends, and photo saving (`is_save_image`) defaults to off. Licence server: `https://license.heils.cn/faceunlock`.

The XS19Pro report covers a different build of this app (v2.4.20260522) and treats the photo upload as active. In the build on this device no trigger for it was found. The two results have not been reconciled.

### 8. Preinstalled weather app with advertising SDKs

`ZteWeather.apk` (ZTE/nubia, genuine signature) had location permission and was running in the background. It embeds TikTok Pangle, InMobi, Vungle, AdRoll, Mossturbo and nubia ad SDKs.

### 9. Other observations

- In MediaTek factory mode (volume key held at power-on), adb was available without authorisation.
- A factory MediaTek service `getgameserver` captures packet headers locally (libpcap) to identify game servers; it has no network-sending capability (no socket/connect imports).

### 10. Triada backdoor in `libandroid_runtime.so`

All results in this section come from static analysis. None of the code was run and none of its servers were contacted.

**Where it is.** Both copies of the library (`/system/lib` and `/system/lib64`) contain the same 110,801-byte JAR, at file offsets `0x769dc` (32-bit) and `0x83ac0` (64-bit). Stock Android has no JAR in this library. The same files were read directly out of `system.img`, so this is the factory image and not a later infection. A scan of all 2,889 ELF files in the extracted system and vendor partitions found no other embedded JAR.

**Identification.** This is a Triada-family backdoor, on four grounds:

- It is started by a call added to `println_native`, the native half of `android.util.Log`. Dr.Web documents that method for `Android.Triada.231`.
- Its installer module is byte-for-byte identical (SHA-256 `e1060bb2...871a`) to the one published from an INOI A75 and a SOYES XS19 Pro.
- It contains the server address `mrswd.wo87sf.com`, which Darktrace published in October 2024 as a "Triada C2 Endpoint".
- Its injected function names (`load_jm_model`, `DEXNewClassLoaderExt`, `___andver_log_println`) match both of those firmware reports.

The build here identifies itself as version 2305, with the native string `2024-11-04 14:40`. The other two devices carry version 2306.

**How it starts.** Whenever a process writes to the Android log, the added code runs inside that process. It unpacks the JAR to `/data/data/<package>/ext_oat/com@system@framework@media@v2305.jar`, loads it and removes the file. It skips `zygote`, NFC, Bluetooth, the network stack, `com.android.se`, `com.qti.phone`, `android.process.acore`, `android.process.media`, and any process with `cts` in its name (CTS is Google's Android compatibility test suite).

**Which apps it runs in.**

- *Always active* in a built-in list: Settings, SystemUI, Phone, the launcher, Contacts, both dialler packages, the AOSP and Google messaging apps, the AOSP browser, Chrome, Google quick search, Google Play Store, Google Play services, WhatsApp, Facebook, Instagram, LINE, Twitter, and both package installers.
- *On request* in any other app with internet permission (which would include Gboard and banking apps). The app asks the active copy whether it is on a list supplied by the server, and if so the backdoor stays active there for three days at a time.

**What it does.** The JAR holds three further modules:

| Module | Purpose |
|---|---|
| A: `com.android.packageinstaller.extplog.AppLog` (June 2024) | Runs inside the package installer. Installs and uninstalls apps with no prompt when it receives the broadcasts `com.androidx.ext.log.P_INSTALL` and `P_UNINSTALL`. The receiver has no permission check, so any app on the phone could use it. |
| B: `com.android.systemupdate.services` (June 2024) | Contacts the servers, reports the device, then downloads and runs code. |
| C: `com.system.framework.song.Song` (July 2021) | Hooks DNS lookups in an app so that chosen domains resolve to `127.0.0.1`. `mszuyu.com` and `bxggqpt.com` are built in and the server can add more. Nothing in this build starts this module. |

Module B in detail:

- **Sends:** IMEI, IMSI, Wi-Fi MAC, Android ID, a tracking ID it creates itself (stored as the system setting `oaid`), brand, model, build, Android version, chipset, network type, free memory and storage, whether a VPN or proxy is in use, and the name and version of the app it is running inside.
- **Receives:** a list of tasks, each giving a download address, an MD5, a class name and a method name. It downloads the file, decrypts it, loads it and calls that method inside the host app. There is no fixed feature set: the operators decide what runs.
- **Also receives:** new server addresses, the list of extra apps to activate in, and the DNS block list for module C.
- **Timing:** wakes hourly. One channel checks in every 2 hours by default and a second every 4 hours; the server can change both.
- **Fallback:** if every server fails, it tries a reserve address between 01:00 and 04:59, at most once every three days.
- **Security:** messages are encrypted with AES and RSA, but HTTPS certificate checking is switched off.

**Servers** (recovered from module B; do not visit):

| Address | Role | Published before? |
|---|---|---|
| `https://mrswd.wo87sf.com:10301/` | Channel 1 | Yes: Darktrace, October 2024 |
| `https://ytzdchv.lzgefon.com:10243/kwiey/` | Channel 1 reserve | None found |
| `https://l2hz2z.0gubvi.com:20221/`, `http://s4gcb9.0gubvi.com:20220/` | Channel 2 | Yes: INOI and XS19 Pro reports |
| `https://w5ybj0.s6jvxl.com:10129/keidy/` | Channel 2 reserve | Yes: INOI and XS19 Pro reports |
| `https://afpik8.he2o9t.com:30002/kdYE73/`, `http://z59ux9.he2o9t.com:30003/kdYE73/` | On/off configuration, checked daily | Hosts yes; this path is different |

`mrswd.wo87sf.com` also appears in the AssoEchap stalkerware indicator list, under the unrelated product MobileTool.

**Signs of it on a device:** files under `/sdcard/.SystemConfig`, `/sdcard/.SystemData`, `/data/local/tmp/.SystemConfig` or `/data/local/tmp/.SystemData`; directories named `ext_oat`, `.framework_libs` or `.cofigs` inside app data; the system properties `os.config.ppgl.status` and `os.config.opp.service.status` set to `working`; the broadcast `android.intent.action.SYSTEM_MEDIA_<suffix>`, where the suffix is the uppercase MD5 of the model followed by the brand, with spaces replaced by underscores.

**Not established:** whether the backdoor contacted its servers or ran downloaded code on this particular phone. That evidence would be in the userdata partition, which was not backed up. The XS19 Pro author did observe it running, including inside Gboard, with downloaded code executed.

**No link shown** between this backdoor and AiotFota. They share no servers, keys or code that was identified.

## What was not found

- No code *stored in the firmware* that collects typed text, passwords, messages, contacts, SMS, call logs, clipboard contents or accounts. Because the backdoor in section 10 can download and run further code inside other apps, this does not show that such data was not collected.
- Method: the factory classes on the text-input path were compared against Google's source for the matching base release (android-12.0.0_r2, build `SP1A.210812.016`): InputMethodManagerService, InputMethodService, InputMethodManager, IInputConnectionWrapper, BaseInputConnection, Editor, EditText, TextView, ClipboardService, ClipboardManager, AccessibilityManagerService, InputManagerService, ViewRootImpl, WebView, ActivityThread, Instrumentation. Differences were decompiler artefacts, MediaTek debug or performance logging that is inactive on release builds, and the spec-display rewriting in TextView.
- The keyboard on the device was Gboard updated from Google Play (signature-verified by Android). This does not protect it from section 10, which loads into an app's process after Android has verified and started it.
- Limits: native (C/C++) libraries were scanned for embedded JAR/DEX files and for published indicators, but not compared against a reference build. The AiotFota server was contacted only for the two test requests described in section 4, and the servers in section 10 were not contacted.

## Related public research

| Source | Relevance |
|---|---|
| [cathandnya/XS19Pro](https://github.com/cathandnya/XS19Pro) (August 2026, Japanese) | SOYES XS19 Pro. Same AiotFota and HeilsFaceUnlock packages, and the same backdoor family, observed running. |
| [chiptuneXT/INOI-Triada](https://github.com/chiptuneXT/INOI-Triada) (June 2026) | INOI A75. Same backdoor family; its installer module is identical to module A here. |
| [Darktrace](https://www.darktrace.com/blog/triaging-triada-understanding-an-advanced-mobile-trojan-and-how-it-targets-communication-and-banking-applications) (October 2024) | Lists `mrswd.wo87sf.com` as a Triada C2 endpoint. |
| [Dr.Web](https://news.drweb.com/show/?i=11390) (2017) | Original description of `Android.Triada.231`: same library, same `println_native` method. |

**VirusTotal results (16 December 2026).** The 64-bit library was first submitted to VirusTotal on 16 December 2026 at 20:45:13 UTC, as part of this investigation. 2 of 62 engines flagged it: Kaspersky (`HEUR:Backdoor.AndroidOS.Triada.ag`) and Tamiza (`Backdoor:Linux/Keenadu.A`). The 32-bit library, the embedded JAR and modules A, B and C were submitted separately. Kaspersky flagged all of them, Dr.Web flagged only the embedded JAR, and no other engine flagged any of them.

This report uses the name Triada, not Keenadu, because module A is identical to a published Triada sample, `mrswd.wo87sf.com` is a published Triada server, and none of the servers found here are in Sophos's published Keenadu list.

Not checked: MalwareBazaar, and Kaspersky's 2026 Keenadu report, which would not load. "No public reporting found" in this document means none was found in the sources that could be searched.

## File hashes (SHA-256)

| File | SHA-256 |
|---|---|
| `.../app/AiotFota/AiotFota.apk` | `4c795d8b9b52e4afded3ebd9241d9a6230eeb8ea45fac07e3805667310157935` |
| `.../framework/framework.jar` | `c8cb64f611454613d3ac4cb9f62ee10ceab6c5f26ff9df39d8e937cc720e63a9` |
| `.../framework/services.jar` | `9a9d1cb0a39ad2d2f2f91d6087f180db49930e0b8b2886b3a37953a98a32dd29` |
| `.../system_ext/priv-app/YYTSystemUI/YYTSystemUI.apk` | `744793e867e491980f853e76071fb7c1c85992e7297968602c301b60d1ea3fba` |
| `.../priv-app/HeilsFaceUnlock/HeilsFaceUnlock.apk` | `e644880185daa2b224e62918366296146779490f31fd68c4ace8f387c3aa71f1` |
| `.../media/apk/cpu_z143.apk` | `aa9d9e70c3991232e6badb50755d57cd252bca4315e03a0b2f3533b699699caa` |
| `.../media/apk/cpu_x392.apk` | `d049676d968c29a903d37b2bd13f98c0bf2fc4b8a62dc1ec30c8bdf40bfff1eb` |
| `.../etc/security/otacerts.zip` | `5680faa6cd228af3c45232da6d336d7361c803efe06f1636e46ab1e58f2ed7b1` |
| `.../lib64/libandroid_runtime.so` (backdoored) | `4105d11794c592c0af15e492b309b0feb4eeeb99d8e3931f41567b40526b939a` |
| `.../lib/libandroid_runtime.so` (backdoored) | `f7603cb1bfe3e901cc4d4a34e09355da226915d3d12deddb5149fa9bdd072477` |
| JAR embedded in both libraries | `fe6398ce79ac8aada8d9f065fd128415b439e575b7b84fa94585cb308f671403` |
| Module A (silent installer) | `e1060bb27af9c049d2179fedbf7a83286f91b4e84307a802087e1132141c871a` |
| Module B (server contact and code loader) | `3225f73a67c4a192cebfdf8f091672a7be7856801ee9336e15503bf5a4b09a68` |
| Module C (DNS blocker) | `62a47a95807092451f14948242c6a5c1ba846c9a50cd224a657f7a3f58cdc9f0` |

In the table, `.../` stands for `/system/`.
