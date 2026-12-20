# LPersistScan-Win

**Fast Windows persistence hunting, live or forensic, in one command.**

LPersistScan-Win lists every autostart location of a Windows system, the way Sysinternals Autoruns does. It works for the machine and for every user profile. Each entry is resolved down to the file it runs, which is then hashed, checked for a signature and looked up on VirusTotal. Results are written to a dedicated CSV and an HTML report for better visualization (LReader).

It reads the disk directly with [dissect](https://github.com/fox-it/dissect) (Fox-IT). The same scan therefore runs on a live system, an external disk, or an **E01 image, without mounting it**.

```
LPersistScan-Win.exe evidence.E01
LPersistScan-Win.exe C:
```

About **5 minutes** for a full Windows 11 scan, including hashing, signature checks and VirusTotal.

![HTML report of a forensic image, sorted by detection level](docs/report.png)

> [!IMPORTANT]
> **Add a VirusTotal API key: detection is much better with one, and a free key is enough.**
> 1. Sign in (or sign up) on [virustotal.com](https://www.virustotal.com).
> 2. Open your profile menu > **API key**, and copy the key.
> 3. Paste it in `config.ini`, next to the tool: `VIRUSTOTAL_API_KEYS=<your key>`
>
> Only file hashes are sent: no file upload, no file path.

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
| **Burns the VirusTotal quota.** The hashes of every file are submitted, Microsoft-signed binaries included, so a free API key hits its limit almost immediately. | **Only what matters goes to VirusTotal.** That means unsigned files, files with an invalid signature, and signed files from an "isolated" publisher (see below). Only executable, code or archive content (MSI, zip, cab, jar…) is looked up, as identified by [Magika](https://github.com/google/magika). Results are cached locally. |
| **Leaks file paths to VirusTotal.** The full path of each checked file is sent with its hash, user names included. | **VirusTotal API check: only the hash leaves the machine.** No file upload and no file path are sent. |
| **Judges the binary, not the command.** `cmd.exe /c <anything>` shows up as *Verified Microsoft Windows*: the arguments are ignored, and an attacker hides behind a trusted binary. | **The command line is analysed too:** URLs, encoded PowerShell, chaining or redirection (`&`, `\|`, `>`), LOLBins, LOLBAS abuse switches. |
| **Command lines are not resolved.** | **Environment variables are resolved per user,** as Windows does. A modified variable or `PATHEXT` is flagged. |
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
- entries disabled by Autoruns (`AutorunsDisabled`);
- registry entries found only in the `config\RegBack` backup hives (`RegBack (removed)`): removed or changed since the backup, for example cleaned up by an attacker. Software updates also show up there (old version path).

CLSIDs are resolved to their `InprocServer32` / `LocalServer32` server, merging the user's classes and HKLM as Windows does. The `User` column shows **who runs** each persistence: a named user, `All_Users`, `SYSTEM`, or the service or task account.

### Detections (`Detection` column)
- **DLL hijacking / sideloading** (`Loaded Dlls`): every DLL sitting next to an executable launched by a persistence (and in `System32` / `SysWOW64`) is hashed, verified and looked up.
- **Neighbouring executables** (`Executables (other)`): every other PE file in these folders, found by its `MZ` header whatever its extension, since the persistent program can start it. A PE disguised with a non-executable extension (`malware.pdf`) is flagged.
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
- **Isolated publisher**: a validly signed file whose publisher has at most 3 distinct binaries on the whole system is looked up on VirusTotal. Stolen or bought certificates and hacktools (NirSoft…) come with few binaries, sometimes dropped under several names; an installed product has many.
- **VirusTotal**: detected (`x/y`) or unknown to VirusTotal.
- **Invalid signature**: wrong hash or certificate chain (tampered file, forged signature), wherever the file is.
- **No VirusTotal result** (no key, quota exhausted, network error): unsigned executables and scripts outside `Program Files` are flagged.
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
| `C:` | Live system drive. Raw read of the disk, so files locked by Windows are read too. Requires **administrator** rights (UAC prompt if needed). |
| `E:` | External disk containing a Windows installation. Requires **administrator** rights (UAC prompt if needed). |

Results are written to `Results\COMPUTERNAME_YYYYMMDD_HHMMSS\COMPUTERNAME_Persistences.csv` next to the executable, or to the folder given with `-o`. Columns starting with `_` are details (timestamps, full path, hash, signer…): hide them for a compact view. Rows are sorted by level (High, Medium, Low, then `File Not Found`, and `Trusted` last), then by number of VirusTotal detections.

The same folder holds `LReport_COMPUTERNAME_Persistences.html`: the [LReader](https://github.com/LeoSecTools) viewer with the CSV embedded. It is a single standalone file (no external resource), so it can be sent on its own and opened in any browser, offline. It is generated only if `LReader.html` sits next to the executable.

Double-click a row to see all its columns, hidden ones included:

![Row details](docs/information.png)

For a suspicious entry, the `Detection` column starts with a level, followed by every reason: `Suspicious (High) : Invalid signature | Detected by VirusTotal (12/70)`. When several reasons apply, the highest level is shown. Otherwise it explains why the file can be trusted: `Trusted : Valid signature`, `Trusted : Clean on VirusTotal (0/70)`, or both.

| Level | Reasons |
|---|---|
| **High** | VirusTotal score above 10, LOLBin commandline, LOLBAS technique, encoded PowerShell, URL, inline WMI script, IFEO / SilentProcessExit hijack, replaced system binary, LOLBin with unsigned payload, `PATHEXT` order changed |
| **Medium** | Unknown to VirusTotal, VirusTotal score from 5 to 10, invalid signature, unsigned system binary, executable with a non-executable extension, chaining / redirection, modified environment variable, unsigned outside `Program Files` (no VT result) |
| **Low** | VirusTotal score from 1 to 4, or 0 for a file first seen on VirusTotal less than a month ago, data file argument that is not text (opaque, archive, document…), extensions appended to `PATHEXT` |

The VirusTotal score is the number of engines detecting the file.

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
- [pefile](https://github.com/erocarrera/pefile): version information (company name).
- [LOLBAS project](https://lolbas-project.github.io/): Living Off The Land binaries and their abuse techniques.
- [VirusTotal](https://www.virustotal.com/): hash reputation.
