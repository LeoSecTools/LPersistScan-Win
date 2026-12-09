# LPersistScan-Win

**Fast Windows persistence hunting, live or forensic, in one command.**

LPersistScan-Win lists every autostart location of a Windows system, the way Sysinternals Autoruns does. It works for the machine and for every user profile. Each entry is resolved down to the file it runs, which is then hashed, checked for a signature and looked up on VirusTotal. The suspicious entries are written to a dedicated CSV.

It reads the disk directly with [dissect](https://github.com/fox-it/dissect) (Fox-IT). The same scan therefore runs on a live system, an external disk, or an **E01 image, without mounting it**.

```
LPersistScan-Win.exe evidence.E01
LPersistScan-Win.exe C:
```

About **5 minutes** for a full Windows 11 scan, including hashing, signature checks and VirusTotal.

> **Human-designed, AI-developed**
> - **Algorithms, architecture and testing: human.** The detection logic and design choices were made by a forensic analyst. Every rule was validated on real systems and forensic images, false positives included.
> - **Development: AI.** The code was written by an AI assistant (Claude, Anthropic), under the author's direction.

---

## Why not Autoruns?

Autoruns is a great live tool, but it shows its limits in an investigation:

| Autoruns | LPersistScan-Win |
|---|---|
| **No E01 support.** The image has to be mounted first. | Opens E01 images directly, without mounting. It also scans the live system drive and external disks. |
| **Wrong signatures offline.** An offline system is checked against the catalogs and trust store of the *analysis* machine. Files signed by the image's own catalogs appear unsigned or wrongly verified. | **Signatures are checked against the image itself.** It uses the image's own `CatRoot` catalogs, Authenticode is verified with [signify](https://github.com/ralphje/signify), and the chain must lead to the Microsoft root program. A root certificate added by an attacker gives `Invalid`. |
| **Burns the VirusTotal quota.** The hashes of every file are submitted, Microsoft-signed binaries included, so a free API key hits its limit almost immediately. | **Only what matters goes to VirusTotal.** That means unsigned files, files with an invalid signature, and signed files from an "isolated" publisher (see below). Only executable or code content is looked up, as identified by [Magika](https://github.com/google/magika). Lookups are by hash only, no file is uploaded. Results are cached locally. |
| **One API key.** | **Several VirusTotal keys,** used in rotation, with rate-limit handling. |
| **Judges the binary, not the command.** `cmd.exe /c <anything>` shows up as *Verified Microsoft Windows*: the arguments are ignored, and an attacker hides behind a trusted binary. | **The command line is analysed too:** URLs, encoded PowerShell, chaining or redirection (`&`, `\|`, `>`), LOLBins, LOLBAS abuse switches. |
| **Command lines are not resolved.** | **Environment variables are resolved per user,** as Windows does: system values, user overrides, custom variables, the user `Path`, WOW64 redirection. A modified or unknown variable is itself flagged. |
| **Persistences are missed,** and there is no detection of a hijacked or replaced binary. | **More detections,** see below. |

---

## Features

### Coverage
It covers the Autoruns categories:
- Logon (HKLM / HKCU), Explorer, Internet Explorer;
- Scheduled Tasks (XML and legacy `.job`), Services, Drivers;
- Codecs, Boot Execute, Image Hijacks, AppInit, KnownDLLs, Winlogon;
- Winsock / Print Monitors / LSA / Network Providers;
- WMI, Sidebar Gadgets, Office.

Added on top of these:
- Netsh helpers;
- GPO scripts;
- .NET profilers (`COR_PROFILER`);
- entries disabled by Autoruns (`AutorunsDisabled`).

CLSIDs are resolved to their `InprocServer32` / `LocalServer32` server, merging the user's classes and HKLM as Windows does. The `user` column shows **who runs** each persistence: a named user, `All_Users`, `SYSTEM`, or the service or task account.

### Detections (`Suspicious_Detection.csv`)
- **DLL hijacking / sideloading** (`Loaded Dlls`): every DLL sitting next to an executable launched by a persistence is hashed, verified and looked up.
- **Replaced system binaries** (`Replaced System Binary`):
  - every `.exe` of `System32` and `SysWOW64` is compared with the Windows catalogs;
  - a file whose hash belongs to *another* system file is flagged, for example `utilman.exe` that is really `cmd.exe` (the Sticky Keys / Utilman backdoor);
  - the catalog name is part of the reason: `Replaced binary (catalog name: cmd.exe)`.
- **Uncataloged system binaries** (`Uncataloged System Binary`): a system executable whose hash is in no catalog, and which is not validly signed, for example `utilman.exe` replaced by a malware.
- **IFEO / SilentProcessExit hijacks** (`Debugger`, `MonitorProcess`).
- **LOLBAS techniques**:
  - the abuse switches of each binary come straight from the [LOLBAS project](https://lolbas-project.github.io/) (`lolbas.json`);
  - examples of what is flagged: `certutil -urlcache`, `MpCmdRun -DownloadFile`;
  - matching on exact switches keeps false positives very low.
- **Fileless command lines**: URLs, encoded PowerShell, chaining or redirection, and LOLBins that do not point to a file on disk.
- **LOLBin with unsigned payload**: a file given to a LOLBin (`mshta x.hta`, `regsvr32 /i:x.sct`, `rundll32 x.dat,Entry`, `msbuild x.xml`…) that is unsigned or has an invalid signature, whatever its format (encrypted blobs included) and its VirusTotal score.
- **Isolated publisher**: a validly signed file whose publisher has a single binary on the whole system is looked up on VirusTotal. Stolen or bought certificates usually sign a single binary.
- **VirusTotal**: detected (`x/y`) or unknown to VirusTotal.
- **Invalid signature**: wrong hash or certificate chain (tampered file, forged signature), wherever the file is.
- **No VirusTotal result** (no key, quota exhausted, network error): unsigned executables and scripts outside `Program Files` are flagged. Writing to `Program Files` requires admin rights, and checking it would flood the report with unsigned third-party DLLs, so it is not covered by this rule.
- **Modified environment variables** used to redirect a command.

### Forensic details
- The `Created`, `Modified` and `MFT Changed` timestamps come from NTFS `$STANDARD_INFORMATION`.
- Scans are read-only: nothing is written to the image or the scanned disk.

---

## Usage

```
LPersistScan-Win.exe <image.E01 | C: | E:> [-o <folder>]
```

| Target | Notes |
|---|---|
| `evidence.E01` | Forensic image, opened without mounting. |
| `C:` | Live system drive. Raw read of the disk, so files locked by Windows are read too. Requires an **administrator** console. |
| `E:` | External disk containing a Windows installation. Requires an **administrator** console. |

Results are written to `Results\COMPUTERNAME_YYYYMMDD_HHMMSS\` next to the executable, or to the folder given with `-o`:
- `persistences.csv`: every persistence, with these columns:
  - `Created_UTC`, `Modified_UTC`, `MFT_Changed_UTC`;
  - `file_path`, `SHA256`, `signature`, `publisher`, `VT_Score`;
  - `commandline`, `persistence_type`, `user`, `source`.
- `Suspicious_Detection.csv`: the suspicious entries only, with a `reason` column.

### Configuration

Two files sit next to the executable:

- **`config.ini`**: your VirusTotal keys, comma separated. Without a key, only the local cache is used.
  ```
  VIRUSTOTAL_API_KEYS=key1,key2,key3
  ```
- **`lolbas.json`**: the LOLBAS database. To update it, download https://lolbas-project.github.io/api/lolbas.json. If the file is missing, the LOLBAS rule is skipped.

VirusTotal results are cached in `vt_cache.json`, so a hash is never asked twice.

---

## Build

Requirements: Windows, Python 3.11 (`py -3.11`).

```
build.bat
```

The script:
- creates a clean `venv`;
- installs the pinned versions of `requirements.txt`;
- builds `Release\LPersistScan-Win\LPersistScan-Win.exe` with PyInstaller.

To run from source instead:

```
pip install -r requirements.txt
python LPersistScan-Win.py evidence.E01
```

---

## Credits

- [dissect](https://github.com/fox-it/dissect) by Fox-IT: disk, registry, E01 and WMI parsing.
- [signify](https://github.com/ralphje/signify): Authenticode and catalog verification.
- [Magika](https://github.com/google/magika) by Google: content-based file type detection.
- [LOLBAS project](https://lolbas-project.github.io/): Living Off The Land binaries and their abuse techniques.
- [VirusTotal](https://www.virustotal.com/): hash reputation.
