# Triada backdoor (version 2305) and AiotFota silent installer in Android phone firmware

A low-cost Android phone (MediaTek MT6762, Android 12, firmware built 16 June 2026) was found with a Triada-family backdoor built into its factory firmware. It also has a hidden system app that can silently install other apps, and firmware that fakes the phone's specifications.

This repository has the findings, the indicators and a script to check a firmware dump. It contains no malware samples.

The brand, model and build number are withheld for now so the brand has time to respond. It is not yet known whether the phone is genuine or counterfeit.

## In plain English

- **The malware was there out of the box.** It is part of the system, so a factory reset does not remove it.
- **It loads inside other apps.** WhatsApp, Facebook, Instagram, LINE, Twitter, Chrome, the messaging apps and the dialler are named in it as targets.
- **Its operators can run any code they like inside those apps**, and can install or remove apps without asking.
- **It is not known whether it did so on this phone.** The data partition was not saved. On another phone with the same malware family, a separate researcher saw it running.
- **If you have used a phone like this**, stop signing in on it, sign out all sessions for every account you used on it, then change the passwords from a different device.

## The two main findings

### 1. Triada backdoor in `libandroid_runtime.so`

- A call added to `println_native` (`android.util.Log`) starts a loader inside nearly every app process. Dr.Web documents that method for `Android.Triada.231`.
- The library contains a hidden JAR with three more modules: a silent installer, a server client that downloads and runs code, and a DNS blocker that nothing in this build starts.
- The silent installer is byte-for-byte the same file as the one published from an INOI A75 and a SOYES XS19 Pro.
- The loader calls itself version 2305. The other two phones have version 2306.

Servers hardcoded in it (do not visit):

| Server | Port | Published before? |
|---|---|---|
| `mrswd.wo87sf.com` | 10301 | Yes, by Darktrace in October 2024 |
| `ytzdchv.lzgefon.com` | 10243 | None found |
| `l2hz2z.0gubvi.com` | 20221 | Yes |
| `s4gcb9.0gubvi.com` | 20220 | Yes |
| `w5ybj0.s6jvxl.com` | 10129 | Yes |
| `afpik8.he2o9t.com` | 30002 | Yes |
| `z59ux9.he2o9t.com` | 30003 | Yes |

### 2. AiotFota silent installer, `com.otauc.aiot.tbx.fota`

- A hidden system app labelled "System Update". It is an automotive update client reused on a phone, and its code is encrypted.
- It reports to `fota.atsota.com` (`43.134.117.95` on 16 December 2026) and sends the IMEI, IMSI, serial number, Android ID and Wi-Fi MAC address.
- It can install any APK its server names, checking only an MD5 supplied by the same server.
- It was not seen delivering malware, and no link to the Triada backdoor was found.

## Files

| File | Contents |
|---|---|
| [FINDINGS.md](FINDINGS.md) | Full technical findings, including the fake specifications, the signing keys and what was not found |
| [iocs.csv](iocs.csv) | Hostnames, IP address and SHA-256 hashes |
| [blocklist.txt](blocklist.txt) | Domains to block, one per line |
| [tools/scan_elf.py](tools/scan_elf.py) | Checks extracted firmware for this backdoor |

Blocking the domains does not clean a phone, and the operators can send infected phones new addresses.

## Checking a firmware dump

Extract the system partition, then:

```
python3 tools/scan_elf.py path/to/extracted/system
```

A normal `libandroid_runtime.so` has no JAR inside it. The script only reads files. A clean result does not prove that firmware is safe, as it only looks for this family.

## Credits

- [cathandnya/XS19Pro](https://github.com/cathandnya/XS19Pro): the same AiotFota app and malware family on a SOYES XS19 Pro, observed running
- [chiptuneXT/INOI-Triada](https://github.com/chiptuneXT/INOI-Triada): the same malware family on an INOI A75
- [Darktrace](https://www.darktrace.com/blog/triaging-triada-understanding-an-advanced-mobile-trojan-and-how-it-targets-communication-and-banking-applications): published `mrswd.wo87sf.com` as a Triada server
- [Dr.Web](https://news.drweb.com/show/?i=11390): the original description of `Android.Triada.231`

Corrections and sightings on other phones are welcome: please open an issue.
