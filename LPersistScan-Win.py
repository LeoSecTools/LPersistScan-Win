import argparse
import concurrent.futures
import csv
import ctypes
import functools
import hashlib
import io
import itertools
import json
import multiprocessing
import os
import queue
import re
import sys
import time
import urllib.error
import urllib.request
import xml.etree.ElementTree as ET
from datetime import datetime

from dissect.target import Target, volume
from dissect.target.exceptions import PluginError, RegistryError
import asn1crypto.x509
from dissect.util.stream import BufferedStream
from magika import Magika
from signify.authenticode import AuthenticodeFile, CertificateTrustList
from signify.authenticode.cert_store import LEGACY_TRUSTED_CERTIFICATE_STORE, TRUSTED_CERTIFICATE_STORE_NO_CTL
from signify.exceptions import AuthenticodeNotSignedError
from signify.pkcs7 import SignedData
from signify.x509 import Certificate, CertificateStore

RELAXED_STORE = TRUSTED_CERTIFICATE_STORE_NO_CTL | LEGACY_TRUSTED_CERTIFICATE_STORE
# Folder of the script, or of the PyInstaller exe (inside the exe, __file__ points to _internal):
# lolbas.json, config.ini, vt_cache.json and Results live there.
BASE_DIR = os.path.dirname(sys.executable if getattr(sys, "frozen", False) else os.path.abspath(__file__))

# Workaround for a signify slowdown: for every verified file, it recomputes the name hash of the ~400 trusted
# roots (certvalidator) and the full authroot.stl index. These objects never change: their result is cached
# on the object (cached_property) instead of being recomputed.
for cls, attr in [(asn1crypto.x509.Name, "hashable"), (CertificateTrustList, "_subjects")]:
    cached = functools.cached_property(getattr(cls, attr).fget)
    cached.__set_name__(cls, attr)
    setattr(cls, attr, cached)

# Intermediate CA certificates of the scanned system, filled in each worker by init_worker(). A signed file may
# omit its intermediate certificate: Windows completes the chain from its "CA" store, while signify only knows
# the file's certificates and says Invalid. They are added as untrusted certificates: the chain must still end
# at a trusted root of mscerts.
INTERMEDIATES = CertificateStore()
_create_verification_context = SignedData._create_verification_context


def _with_intermediates(self, *args, **kwargs):
    context = _create_verification_context(self, *args, **kwargs)
    context.add_store(INTERMEDIATES)
    return context


SignedData._create_verification_context = _with_intermediates

# Registry persistences, Autoruns (Sysinternals) categories.
# (persistence_type, key, value, depth, clsid)
#  - key: "HK*" = HKLM and HKCU (HKCU = every user), "{wow}" = normal key and Wow6432Node
#  - value: None = all values, "(Default)" = default value, otherwise the value name
#  - depth: 0 = the key itself, 1 = each subkey, 2 = each sub-subkey
#  - clsid: the data is a COM CLSID (or ProgID) to resolve to its DLL / exe
#  - "Logon" becomes "Logon (HKLM)" or "Logon (HKCU)"
SHELLEX_HANDLERS = {
    "*": ["ContextMenuHandlers", "PropertySheetHandlers"],
    "AllFileSystemObjects": ["ContextMenuHandlers", "DragDropHandlers", "PropertySheetHandlers"],
    "Directory": ["ContextMenuHandlers", "DragDropHandlers", "PropertySheetHandlers", "CopyHookHandlers"],
    r"Directory\Background": ["ContextMenuHandlers"],
    "Drive": ["ContextMenuHandlers", "FolderExtensions"],
    "Folder": ["ColumnHandlers", "ContextMenuHandlers", "DragDropHandlers", "ExtShellFolderViews", "PropertySheetHandlers"],
}
OFFICE_APPS = ["Word", "Excel", "PowerPoint", "Outlook", "Access", "Publisher", "Visio", "OneNote", "MS Project"]
CODEC_INSTANCES = [
    "{083863F1-70DE-11d0-BD40-00A0C911CE86}",  # DirectShow filters
    "{AC757296-3522-4E11-9862-C17BE5A1767E}",
    "{7ED96837-96F0-4812-B211-F13C24117ED3}",  # WIC codecs
    "{ABE3B9A4-257D-4B97-BD1A-294AF496222E}",
]
WINLOGON = r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon"
SESSION_MANAGER = r"HKLM\SYSTEM\CurrentControlSet\Control\Session Manager"
TS_INSTALL = r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Terminal Server\Install\Software\Microsoft\Windows\CurrentVersion"
WINSOCK = r"HKLM\SYSTEM\CurrentControlSet\Services\WinSock2\Parameters"
AUTH = r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Authentication"

_REG_ENTRIES = [
    # Logon
    ("Logon", r"HK*\Software\{wow}Microsoft\Windows\CurrentVersion\Run", None, 0, False),
    ("Logon", r"HK*\Software\{wow}Microsoft\Windows\CurrentVersion\RunOnce", None, 0, False),
    ("Logon", r"HK*\Software\{wow}Microsoft\Windows\CurrentVersion\RunOnceEx", None, 1, False),
    ("Logon", r"HK*\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run", None, 0, False),
    ("Logon", TS_INSTALL + r"\Run", None, 0, False),
    ("Logon", TS_INSTALL + r"\RunOnce", None, 0, False),
    ("Logon", TS_INSTALL + r"\RunOnceEx", None, 1, False),
    ("Logon", r"HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server\Wds\rdpwd", "StartupPrograms", 0, False),
    ("Logon", WINLOGON, "Userinit", 0, False),
    ("Logon", WINLOGON, "Shell", 0, False),
    ("Logon", WINLOGON, "VmApplet", 0, False),
    ("Logon", WINLOGON, "AppSetup", 0, False),
    ("Logon", WINLOGON, "Taskman", 0, False),
    ("Logon", r"HKCU\Software\Microsoft\Windows NT\CurrentVersion\Winlogon", "Shell", 0, False),
    ("Logon", r"HK*\Software\Microsoft\Windows\CurrentVersion\Policies\System", "Shell", 0, False),
    ("Logon", WINLOGON + r"\AlternateShells\AvailableShells", None, 0, False),
    ("Logon", r"HKLM\SYSTEM\CurrentControlSet\Control\SafeBoot", "AlternateShell", 0, False),
    ("Logon", r"HKCU\Software\Microsoft\Windows NT\CurrentVersion\Windows", "Load", 0, False),
    ("Logon", r"HKCU\Software\Microsoft\Windows NT\CurrentVersion\Windows", "Run", 0, False),
    ("Logon", r"HKCU\Environment", "UserInitMprLogonScript", 0, False),
    ("Logon", r"HKLM\SOFTWARE\{wow}Microsoft\Active Setup\Installed Components", "StubPath", 1, False),
    ("Logon", r"HKLM\SOFTWARE\{wow}Microsoft\Windows CE Services\AutoStartOnConnect", None, 0, False),
    ("Logon", r"HKLM\SOFTWARE\{wow}Microsoft\Windows CE Services\AutoStartOnDisconnect", None, 0, False),
    # Explorer
    *[("Explorer", rf"HK*\Software\Classes\{{wow}}{cls}\ShellEx\{handler}", "(Default)", 1, True)
      for cls, handlers in SHELLEX_HANDLERS.items() for handler in handlers],
    ("Explorer", r"HK*\Software\{wow}Microsoft\Windows\CurrentVersion\Explorer\ShellExecuteHooks", None, 0, True),
    ("Explorer", r"HK*\Software\{wow}Microsoft\Windows\CurrentVersion\Explorer\ShellIconOverlayIdentifiers", "(Default)", 1, True),
    ("Explorer", r"HK*\Software\{wow}Microsoft\Windows\CurrentVersion\Explorer\SharedTaskScheduler", None, 0, True),
    ("Explorer", r"HK*\Software\{wow}Microsoft\Windows\CurrentVersion\Explorer\ShellServiceObjects", "(Default)", 1, True),
    ("Explorer", r"HK*\Software\{wow}Microsoft\Windows\CurrentVersion\ShellServiceObjectDelayLoad", None, 0, True),
    ("Explorer", r"HK*\Software\{wow}Microsoft\Windows\CurrentVersion\Shell Extensions\Approved", None, 0, True),
    ("Explorer", r"HKLM\SOFTWARE\Microsoft\Ctf\LangBarAddin", "FilePath", 1, False),
    ("Explorer", r"HKCU\Software\Microsoft\Internet Explorer\Desktop\Components", "Source", 1, False),
    # Internet Explorer
    ("Internet Explorer", r"HKLM\SOFTWARE\{wow}Microsoft\Windows\CurrentVersion\Explorer\Browser Helper Objects", "(Default)", 1, True),
    ("Internet Explorer", r"HK*\Software\{wow}Microsoft\Internet Explorer\Toolbar", None, 0, True),
    ("Internet Explorer", r"HK*\Software\{wow}Microsoft\Internet Explorer\Explorer Bars", "(Default)", 1, True),
    ("Internet Explorer", r"HK*\Software\{wow}Microsoft\Internet Explorer\Extensions", "Exec", 1, False),
    ("Internet Explorer", r"HK*\Software\{wow}Microsoft\Internet Explorer\Extensions", "ClsidExtension", 1, True),
    ("Internet Explorer", r"HK*\Software\{wow}Microsoft\Internet Explorer\UrlSearchHooks", None, 0, True),
    ("Internet Explorer", r"HKLM\SOFTWARE\Classes\Protocols\Filter", "CLSID", 1, True),
    ("Internet Explorer", r"HKLM\SOFTWARE\Classes\Protocols\Handler", "CLSID", 1, True),
    # Codecs
    ("Codecs", r"HK*\Software\{wow}Microsoft\Windows NT\CurrentVersion\Drivers32", None, 0, False),
    ("Codecs", r"HK*\Software\Classes\{wow}Filter", "(Default)", 1, True),
    *[("Codecs", rf"HK*\Software\Classes\{{wow}}CLSID\{guid}\Instance", "CLSID", 1, True) for guid in CODEC_INSTANCES],
    # Boot Execute
    *[("Boot Execute", SESSION_MANAGER, name, 0, False)
      for name in ["BootExecute", "BootExecuteNoPnpSync", "SetupExecute", "PlatformExecute", "Execute", "S0InitialCommand"]],
    ("Boot Execute", r"HKLM\SYSTEM\CurrentControlSet\Control", "ServiceControlManagerExtension", 0, False),
    # Image Hijacks
    ("Image Hijacks", r"HKLM\SOFTWARE\{wow}Microsoft\Windows NT\CurrentVersion\Image File Execution Options", "Debugger", 1, False),
    ("Image Hijacks", r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SilentProcessExit", "MonitorProcess", 1, False),
    ("Image Hijacks", r"HK*\Software\{wow}Microsoft\Command Processor", "AutoRun", 0, False),
    *[("Image Hijacks", rf"HK*\Software\Classes\{cls}\Shell\Open\Command", "(Default)", 0, False)
      for cls in [".exe", ".cmd", "exefile", "comfile", "batfile", "cmdfile", "piffile", "htafile", "htmlfile"]],
    # AppInit
    ("AppInit", r"HKLM\SOFTWARE\{wow}Microsoft\Windows NT\CurrentVersion\Windows", "AppInit_DLLs", 0, False),
    ("AppInit", SESSION_MANAGER + r"\AppCertDlls", None, 0, False),
    # KnownDLLs
    ("KnownDLLs", SESSION_MANAGER + r"\KnownDLLs", None, 0, False),
    # Winlogon
    ("Winlogon", WINLOGON + r"\Notify", "DLLName", 1, False),
    ("Winlogon", WINLOGON + r"\GPExtensions", "DllName", 1, False),
    ("Winlogon", AUTH + r"\Credential Providers", "(Default)", 1, True),
    ("Winlogon", AUTH + r"\Credential Provider Filters", "(Default)", 1, True),
    ("Winlogon", AUTH + r"\PLAP Providers", "(Default)", 1, True),
    ("Winlogon", r"HKCU\Control Panel\Desktop", "SCRNSAVE.EXE", 0, False),
    ("Winlogon", r"HKLM\SYSTEM\CurrentControlSet\Control\BootVerificationProgram", "ImagePath", 0, False),
    # Winsock Providers (32 and 64 bits)
    ("Winsock Providers", WINSOCK + r"\Protocol_Catalog9\Catalog_Entries", "PackedCatalogItem", 1, False),
    ("Winsock Providers", WINSOCK + r"\Protocol_Catalog9\Catalog_Entries64", "PackedCatalogItem", 1, False),
    ("Winsock Providers", WINSOCK + r"\NameSpace_Catalog5\Catalog_Entries", "LibraryPath", 1, False),
    ("Winsock Providers", WINSOCK + r"\NameSpace_Catalog5\Catalog_Entries64", "LibraryPath", 1, False),
    # Print Monitors
    ("Print Monitors", r"HKLM\SYSTEM\CurrentControlSet\Control\Print\Monitors", "Driver", 1, False),
    # LSA Providers
    ("LSA Providers", r"HKLM\SYSTEM\CurrentControlSet\Control\Lsa", "Authentication Packages", 0, False),
    ("LSA Providers", r"HKLM\SYSTEM\CurrentControlSet\Control\Lsa", "Notification Packages", 0, False),
    ("LSA Providers", r"HKLM\SYSTEM\CurrentControlSet\Control\Lsa", "Security Packages", 0, False),
    ("LSA Providers", r"HKLM\SYSTEM\CurrentControlSet\Control\Lsa\OSConfig", "Security Packages", 0, False),
    ("LSA Providers", r"HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders", "SecurityProviders", 0, False),
    # Office
    *[("Office", rf"HK*\Software\{{wow}}Microsoft\Office\{app}\Addins", "(Default)", 1, True) for app in OFFICE_APPS],
    *[("Office", rf"HK*\Software\{{wow}}Microsoft\Office\{app}\Addins", "Manifest", 1, False) for app in OFFICE_APPS],
    # Not in Autoruns, kept
    ("Netsh Helpers", r"HKLM\SOFTWARE\{wow}Microsoft\Netsh", None, 0, False),
    # Not in Autoruns: .NET profiler (DLL loaded into every .NET process), by path or by CLSID
    *[("Environment", env_key, f"{prefix}_PROFILER{suffix}", 0, suffix == "")
      for env_key in [SESSION_MANAGER + r"\Environment", r"HKCU\Environment"]
      for prefix in ["COR", "CORECLR"] for suffix in ["_PATH", ""]],
]
REG_ENTRIES = [
    (f"{ptype} ({hive})" if ptype == "Logon" else ptype,
     path.replace("HK*", hive).replace("{wow}", wow), value, depth, clsid)
    for ptype, path, value, depth, clsid in _REG_ENTRIES
    for hive in (("HKLM", "HKCU") if path.startswith("HK*") else (path[:4],))
    for wow in (("", "Wow6432Node\\") if "{wow}" in path else ("",))
]
# user column = who runs it. HKLM entries: "All_Users" when they run in the context of the triggering user
# (logon, explorer, process loading the DLL...), otherwise "SYSTEM" (system process, kernel).
ALL_USERS_TYPES = {"Logon (HKLM)", "Explorer", "Internet Explorer", "Office", "Codecs", "Image Hijacks", "AppInit",
                   "KnownDLLs", "Winsock Providers", "Netsh Helpers", "Environment"}
# Accounts written in several ways (names, SIDs, localized Windows) -> single name (lowercase keys)
ACCOUNT_ALIASES = {
    **dict.fromkeys(["localsystem", "system", "système", r"nt authority\system", "s-1-5-18"], "SYSTEM"),
    **dict.fromkeys(["localservice", r"nt authority\localservice", "s-1-5-19"], "LocalService"),
    **dict.fromkeys(["networkservice", r"nt authority\networkservice", "s-1-5-20"], "NetworkService"),
    # Users, Interactive, Authenticated Users, Everyone
    **dict.fromkeys(["s-1-5-32-545", "s-1-5-4", "s-1-5-11", "s-1-1-0", r"builtin\users"], "All_Users"),
}
GPO_SCRIPTS = [r"Software\Policies\Microsoft\Windows\System\Scripts", r"Software\Microsoft\Windows\CurrentVersion\Group Policy\Scripts"]
GUID_RE = re.compile(r"\{[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}\}")

TASK_NS = {"t": "http://schemas.microsoft.com/windows/2004/02/mit/task"}
STARTUP_SUFFIX = r"Microsoft\Windows\Start Menu\Programs\Startup"

# One command line element, separated by space, comma, semicolon or "=":
#  1. quoted text
#  2. absolute path (C:\, %VAR%\, \): may contain spaces up to its extension, which must be followed
#     by a separator or a character forbidden in file names (| < >, e.g. "x.vsto|vstolocal")
#  3. otherwise, a word up to the next separator
TOKEN_RE = re.compile(
    r'"([^"]*)"'
    r'|((?:[A-Za-z]:|%[^%\s]+%)?\\[^",;=|<>]*?\.\w{2,4})(?=[\s",;=|<>]|$)'
    r'|([^\s",;=]+)'
)
FILE_RE = re.compile(r"\.[A-Za-z][A-Za-z0-9]{1,3}$")
PROGRAM_FILES_RE = re.compile(r"[A-Za-z]:\\Program Files(?: \(x86\))?\\", re.IGNORECASE)

# Suspicious_Detection.csv: commands whose payload leaves no file on disk
# (files on disk are analysed separately: hash, signature, VT).
# Always suspicious rules: (reason, pattern searched in the commandline)
SUSPICIOUS_RULES = [
    ("URL", r"\b(?:https?|ftp)://"),
    # -e, -ec, -enc, -encodedcommand... followed by a base64 block
    ("Encoded PowerShell", r"(?:^|\s)[-/]e[a-z]*\s+[\"']?[A-Za-z0-9+/=]{20,}|FromBase64String"),
    # &, &&, |, ||, >, >>, < outside quotes and not escaped by ^ (skips quoted text, escaped
    # characters and plain text up to the first operator)
    ("Chaining / redirection", r'^(?:"[^"]*"|\^.|[^"^&|<>])*[&|<>]'),
]
SUSPICIOUS_RULES = [(name, re.compile(rule, re.IGNORECASE)) for name, rule in SUSPICIOUS_RULES]
# Interpreter / LOLBin (with or without .exe): suspicious only when no argument points to an existing file,
# since the payload is then in the command itself (inline code, obfuscation...).
LOLBIN_RE = re.compile(
    r"\b(?:cmd|powershell|pwsh|mshta|rundll32|regsvr32|certutil|bitsadmin|wscript|cscript|msbuild"
    r"|installutil|regasm|regsvcs|cmstp|msiexec|wmic|forfiles|pcalua|odbcconf|mavinject)(?:\.exe)?\b",
    re.IGNORECASE,
)
# Switch in a LOLBAS example command (-urlcache, /HideWMP, --gpu-launcher): at least 2 characters after
# the dash, otherwise /c or -e of any command would become abuse techniques
LOLBAS_SWITCH_RE = re.compile(r"(?<![\w\\/])[-/]{1,2}[a-z][\w-]+")
# Environment variables: %NAME% (cmd forms %VAR:~0,1% or %VAR:a=b% are captured whole)
ENV_VAR_RE = re.compile(r"%[^%\s]+%")
# Standard Windows variables (lowercase names). A commandline using another variable
# (or a variable of this list redefined in HKCU\Environment) is suspicious: "Modified environment variable"
WINDOWS_ENV_VARS = {
    "allusersprofile", "appdata", "commonprogramfiles", "commonprogramfiles(x86)", "commonprogramw6432",
    "computername", "comspec", "driverdata", "homedrive", "homepath", "localappdata", "logonserver",
    "number_of_processors", "onedrive", "onedriveconsumer", "onedrivecommercial", "os", "path", "pathext",
    "processor_architecture", "processor_identifier", "processor_level", "processor_revision", "programdata",
    "programfiles", "programfiles(x86)", "programw6432", "psmodulepath", "public", "sessionname", "systemdrive",
    "systemroot", "temp", "tmp", "userdomain", "userdomain_roamingprofile", "username", "userprofile", "windir",
}
# Variables present by default in HKCU\Environment (not counted as a redefinition)
USER_DEFAULT_ENV = {"temp", "tmp", "path", "onedrive", "onedriveconsumer", "onedrivecommercial"}
# Known legitimate commandlines, excluded from suspicious commandlines (exact match, case-insensitive).
# They stay in the main CSV. One line per commandline to add.
SUSPICIOUS_WHITELIST = {c.lower() for c in [
    r'C:\Windows\SysWOW64\mshta.exe "%1" {1E460BD7-F1C3-4B2E-88BF-4E770A288AF5}%U{1E460BD7-F1C3-4B2E-88BF-4E770A288AF5} %*',
    r"C:\Program Files\Microsoft Office\root\Office16\ADDINS\EduWorks Data Streamer Add-In\MicrosoftDataStreamerforExcel.vsto|vstolocal",
]}
# Legitimate Windows commandlines removed from both CSVs (exact match, case-insensitive): fileless noise
IGNORED_COMMANDLINES = {c.lower() for c in [
    "/UserInstall",  # Active Setup StubPath
    "U",             # Active Setup StubPath
    '"%1" %*',       # default exefile\Shell\Open\Command
]}


def extract_paths(commandline):
    # The first element is the launched binary; then keep the arguments that look like a file.
    tokens = []
    for m in TOKEN_RE.finditer(commandline):
        quoted, path, word = m.groups()
        # Quoted = a single element, unless it is a full command
        # (a file followed by arguments, e.g. cmd /c "C:\a.exe arg")
        if quoted is not None and re.search(r"\.\w{2,4}\s", quoted):
            tokens += extract_paths(quoted)
        else:
            tokens.append(quoted if quoted is not None else path or word)
    tokens = [t.strip() for t in tokens if t.strip()]
    # Switch with a value (e.g. -m:aeinv.dll, /i:C:\x.sct): keep only the value
    args = [re.sub(r"^[/-]\w+:", "", t) for t in tokens[1:]]
    return tokens[:1] + [t for t in args if ("\\" in t or FILE_RE.search(t)) and "://" not in t]


def expand_vars(text, env):
    # Replaces the %VAR% known in env (lowercase "%name%" keys); unknown ones are left as is
    return ENV_VAR_RE.sub(lambda m: env.get(m.group(0).lower(), m.group(0)), text)


def build_env(target, sid, drive):
    # Environment as Windows builds it for a user (sid=None: system):
    # base variables (dissect), then Session Manager\Environment (HKLM), then HKCU\Environment, which wins.
    # The user Path is appended to the system Path. dissect reads neither these whole keys nor the right system Path.
    # dissect names the system drive "sysvol" (%SystemDrive%, %ProgramData%...): its real letter is restored,
    # otherwise "sysvol\ProgramData\..." would be taken as a path relative to the Windows folder.
    env = {k: re.sub(r"(?<![^;])sysvol(?=\\|;|$)", drive, v, flags=re.IGNORECASE)
           for k, v in target.user_env(sid).items()}
    sources = [SESSION_MANAGER + r"\Environment"] + ([rf"HKEY_USERS\{sid}\Environment"] if sid else [])
    for source in sources:
        for key in reg_keys(target, source):
            for v in key.values():
                if not isinstance(v.value, str):
                    continue
                name, value = f"%{v.name.lower()}%", expand_vars(v.value, env)
                if name == "%path%" and source.startswith("HKEY_USERS") and env.get(name):
                    value = env[name].rstrip(";") + ";" + value
                env[name] = value
    return env


def resolve_file_path(target, path, env, windir, drive, search_dirs, wow):
    # File URI (e.g. Office VSTO manifest "file:///C:/x.vsto|vstolocal")
    if path.lower().startswith("file:///"):
        path = path[8:].split("|")[0]
    path = expand_vars(path, env).replace("/", "\\")

    # Path forms used by the kernel and the service control manager
    if path.startswith("\\??\\"):
        path = path[4:]
    if path.lower().startswith("\\systemroot\\"):
        path = windir + path[11:]
    elif path.startswith("\\") and not path.startswith("\\\\"):  # root of the system drive (e.g. \Windows\...)
        path = drive + path
    # relative to the Windows folder (e.g. System32\drivers\...); an unknown variable is left as is
    elif "\\" in path and path[1:2] != ":" and not path.startswith(("\\", "%")):
        path = windir + "\\" + path

    # Binary without a path: searched like Windows does, first in the user profile
    # (its default working folder), then System32, System, Windows and the PATH.
    # Without an extension, Windows adds .exe (process) or .dll (library).
    if path and "\\" not in path:
        names = [path] if "." in path else [path + ".exe", path + ".dll"]
        folders = ([env["%userprofile%"]] if "%userprofile%" in env else []) + search_dirs
        path = next((folder.rstrip("\\") + "\\" + name for folder in folders for name in names
                     if name.lower() in list_dir(target, folder.rstrip("\\").lower())), path)

    # dissect names the system drive "sysvol": restore its real letter
    if path.lower().startswith("sysvol\\"):
        path = drive + path[6:]

    # 32-bit process (Wow6432Node entry): Windows redirection, System32 -> SysWOW64
    # (except the folders exempted by Windows) and Sysnative -> real System32
    if wow:
        if re.match(re.escape(windir) + r"\\System32\\(?!(?:catroot2?|driverstore|drivers\\etc|logfiles|spool)(?:\\|$))",
                    path, re.IGNORECASE):
            path = windir + "\\SysWOW64\\" + path[len(windir) + 10:]
        elif path.lower().startswith(windir.lower() + "\\sysnative\\"):
            path = windir + "\\System32\\" + path[len(windir) + 11:]
    return path


@functools.lru_cache(maxsize=None)
def list_dir(target, folder):
    # Content of a search folder, read once: avoids thousands of exists() calls in the image
    try:
        return {p.name.lower() for p in target.fs.path(folder).iterdir()}
    except Exception:
        return set()


def open_target(image):
    if re.fullmatch(r"[A-Za-z]:\\?", image):
        letter = image[:2].lower()
        if letter == os.environ.get("SystemDrive", "C:").lower():
            # Live system: dissect's "local" loader reads all fixed disks raw
            return Target.open("local")
        # External disk containing a Windows installation: load only this volume
        target = Target()
        target.volumes.add(volume.Volume(BufferedStream(open(f"\\\\.\\{letter}", "rb")), None, 0, None, None, None))
        target.apply()
        return target
    return Target.open(image)


def list_catalogs(target, windir):
    # Most Windows files carry no signature: their Authenticode hash is listed in a signed
    # catalog (.cat) in CatRoot\{GUID}\*.cat, sometimes also CatRoot\*.cat (third-party drivers).
    # iterdir on two levels, without the per-entry stat done by rglob
    catroot = target.fs.path(windir + r"\System32\CatRoot")
    cats = []
    for entry in catroot.iterdir() if catroot.exists() else []:
        try:
            cats += [str(cat) for cat in entry.iterdir() if cat.name.lower().endswith(".cat")]
        except NotADirectoryError:
            if entry.name.lower().endswith(".cat"):
                cats.append(str(entry))
    return cats


# Catalog parsing and signature checks are CPU bound (pure Python), so they are spread over processes
# (the GIL prevents threads from helping). A dissect target cannot be shared between processes:
# each process opens its own at startup.
worker_target = None
worker_magika = None


def init_worker(image):
    global worker_target, worker_magika
    worker_target = open_target(image)
    worker_magika = Magika()
    INTERMEDIATES.extend(read_intermediates(worker_target))


def read_intermediates(target):
    # "Intermediate Certification Authorities" stores of the image: machine and each user.
    # Registry Blob = properties (id u32, reserved u32, length u32, data); property 32 = DER certificate.
    certs = []
    for store in (r"HKLM\SOFTWARE\Microsoft\SystemCertificates\CA\Certificates",
                  r"HKCU\Software\Microsoft\SystemCertificates\CA\Certificates"):
        for key in reg_keys(target, store):
            for entry in key.subkeys():
                try:
                    blob, pos = entry.value("Blob").value, 0
                    while pos + 12 <= len(blob):
                        prop, length = int.from_bytes(blob[pos:pos + 4], "little"), int.from_bytes(blob[pos + 8:pos + 12], "little")
                        if prop == 32:
                            certs.append(Certificate.from_der(blob[pos + 12:pos + 12 + length]))
                            break
                        pos += 12 + length
                except Exception:
                    continue
    return certs


def read_catalog(path):
    # Catalog parsed by signify: hash of each member (the one signify's find_subject looks for)
    # and {hash: expected names} from its Hint and File attributes. The same hash can appear several times,
    # with different names: all of them are kept.
    try:
        ctl = CertificateTrustList.from_envelope(worker_target.fs.path(path).read_bytes())
        # Expected names are read only from OS catalogs (CN "Microsoft Windows").
        # Third-party driver catalogs (CN "Microsoft Windows Hardware Compatibility Publisher") keep the original
        # name of a file renamed at install time (e.g. vulkan-1.dll -> vulkan-1-999-0-0-0.dll): false positives.
        # A replaced third-party file is no longer in its catalog: its embedded signature reveals it.
        signer = ctl.signer_info
        cert = next(ctl.certificates.find_certificates(issuer=signer.issuer, serial_number=signer.serial_number), None)
        os_catalog = cert is not None and next(cert.subject.get_components("CN"), "") == "Microsoft Windows"
        digests, hints = [], {}
        for subject in ctl.subjects:
            if subject.indirect_data is None:
                continue
            digest = subject.indirect_data.digest
            digests.append(digest)
            # catalog_namevalue keeps only one attribute (dict): iterate over all the member's attributes
            for attr in subject.asn1["subject_attributes"] if os_catalog else []:
                if attr["type"].native == "microsoft_cat_namevalue":
                    for nv in attr["values"].native:
                        if nv["refname"] in ("Hint", "File"):
                            hints.setdefault(digest, set()).add(nv["value"].rpartition("\\")[2].lower())
        return path, digests, hints
    except Exception as e:
        print(f"Unreadable catalog {path}: {e}", file=sys.stderr)
        return path, [], {}


def worker_path(path):
    # NTFS symlink whose target is in NT form ("\??\C:\..."), e.g. Office Click-to-Run DLLs: dissect keeps the
    # "\??\" prefix and cannot follow it. The target itself is read instead; file_path keeps the link path.
    p = worker_target.fs.path(path)
    if p.is_symlink():
        link = str(p.readlink())
        if re.match(r"[\\/]\?\??[\\/]", link):
            return worker_target.fs.path(re.sub(r"^[\\/]\?\??[\\/]", "", link))
    return p


def file_hashes(path):
    # (path, Authenticode hashes, SHA256 of the whole file, Magika group, timestamps, status if missing or unreadable)
    # The Authenticode hash excludes the signature: VirusTotal expects the SHA256 of the whole file.
    # Magika group (executable, code, text...): type deduced from the content, not the extension (DLL named .log).
    # Timestamps read from $STANDARD_INFORMATION: dissect's stat() puts creation in st_ctime
    # and does not expose the MFT change time.
    try:
        target_path = worker_path(path)
        si = target_path.get().lattr().STANDARD_INFORMATION
        times = [t.strftime("%Y-%m-%d %H:%M:%S")
                 for t in (si.creation_time, si.last_modification_time, si.last_change_time)]
        # A single read of the file in the image: Magika, SHA256 and Authenticode work on the same bytes
        data = target_path.read_bytes()
        group = worker_magika.identify_bytes(data).output.group
        sha256 = hashlib.sha256(data).hexdigest()
        try:
            hashes = AuthenticodeFile.from_stream(io.BytesIO(data), allow_flat=True).get_fingerprints(
                hashlib.sha1, hashlib.sha256)
        except Exception:
            # MZ file that is not a PE (e.g. 16-bit NE DLLs of SysWOW64: ole2disp.dll): no Authenticode hash,
            # Windows catalogs list the hash of the whole file, as for any non-PE file
            hashes = {"sha1": hashlib.sha1(data).digest(), "sha256": hashlib.sha256(data).digest()}
        return path, hashes, sha256, group, times, None
    except FileNotFoundError:
        return path, None, "", "", ["", "", ""], ("File not found", "")
    except Exception:
        # Unreadable file (e.g. folder, empty or unresolved path)
        return path, None, "", "", ["", "", ""], ("Unknown", "")



def verify_signature(signed_file, **kwargs):
    # Verified up to the Microsoft trusted roots (mscerts, not the image's store: a root added by an
    # attacker gives Invalid). Offline: no revocation check.
    try:
        signed_data, status = signed_file.verify(**kwargs)[0][0], "Signed (Valid)"
    except AuthenticodeNotSignedError:
        return "Unsigned", ""
    except Exception:
        # Fallback: same Microsoft roots, without the per-root usage restrictions of authroot.stl.
        # signify does not try the alternative chains (cross-certificate shipped in the file) that Windows
        # uses when a root is not allowed for this usage (e.g. KeePass's Certum timestamp).
        try:
            signed_data = signed_file.verify(trusted_certificate_store=RELAXED_STORE, **kwargs)[0][0]
            status = "Signed (Valid)"
        except Exception:
            signed_data, status = next(signed_file.iter_signatures(), None), "Invalid"
    if signed_data is None:
        return status, ""
    signer = signed_data.signer_info
    cert = next(signed_data.certificates.find_certificates(
        issuer=signer.issuer, serial_number=signer.serial_number), None)
    return status, next(cert.subject.get_components("CN"), "") if cert else ""


def check_signature(task):
    # hashes None: catalog (signature of the catalog itself); otherwise the file's embedded signature
    path, hashes = task
    try:
        with worker_path(path).open() as fh:
            if hashes is None:
                return verify_signature(AuthenticodeFile.from_stream(fh))
            # Page hashes skipped: one hash per 4 KB page, i.e. hundreds of thousands of small reads in the
            # image for a large PE (MRT.exe, 218 MB). The Authenticode hash of the whole file is still verified.
            return verify_signature(AuthenticodeFile.from_stream(fh, allow_flat=True),
                                    signature_types="embedded", expected_hashes=hashes,
                                    verify_additional_hashes=False)
    except Exception:
        return "Unknown", ""


def reg_keys(target, path):
    # Like registry.keys(), but only on the CurrentControlSet: keys() walks every ControlSet00x
    # and duplicates entries. HKCU returns one key per user.
    try:
        return list(target.registry.key(path))
    except RegistryError:
        return []


def reg_value(target, key, name):
    # Text value of a key (HKLM or HKEY_USERS\<sid>), "" if missing
    try:
        value = target.registry.key(key).value(name).value
    except RegistryError:
        return ""
    return value if isinstance(value, str) else ""


def resolve_clsid(target, name, sid):
    # CLSID or ProgID -> DLL (InprocServer32) or exe (LocalServer32).
    # User classes first (they win, as in Windows), then machine 64 and 32 bits.
    # Machine entry (sid=None): Windows looks in HKCR, which merges the logged-on user's classes with
    # the machine's. A per-user installed class (e.g. OneDrive) only exists in that user's classes:
    # so every user's classes are checked last.
    machine = [r"HKLM\SOFTWARE\Classes", r"HKLM\SOFTWARE\Classes\Wow6432Node"]
    if sid:
        roots = [rf"HKEY_USERS\{sid}\Software\Classes"] + machine
    else:
        roots = machine + [rf"HKEY_USERS\{u.sid}\Software\Classes" for u in target.users() if u.sid]
    clsid = name if GUID_RE.fullmatch(name) else next(
        (c for root in roots if (c := reg_value(target, rf"{root}\{name}\CLSID", "(Default)"))), "")
    for root in roots:
        for server in ("InprocServer32", "LocalServer32"):
            if clsid and (path := reg_value(target, rf"{root}\CLSID\{clsid}\{server}", "(Default)")):
                return path
    return name  # unresolved: keep the CLSID / ProgID so the analyst sees it


def wmi_value(instance, name):
    # WMI property as text, "" if missing, empty or unreadable
    prop = instance.properties.get(name)
    try:
        value = prop.value if prop else None
    except ValueError:
        value = None
    return str(value).strip() if value else ""


def main():
    parser = argparse.ArgumentParser(description="Forensic scan of Windows persistences")
    parser.add_argument("image", help="E01 image or drive letter (e.g. disk.E01, C:, E:)")
    parser.add_argument("-o", "--output", default=os.path.join(BASE_DIR, "Results"),
                        help="Folder where the COMPUTERNAME_timestamp results folder is created "
                             "(default: Results next to the script)")
    args = parser.parse_args()
    start = time.monotonic()
    last_step = start

    def step(name):
        # Duration of each scan step, to know where to optimise
        nonlocal last_step
        now = time.monotonic()
        print(f"[time] {name}: {now - last_step:.1f} s")
        last_step = now

    # Raw volume read (\\.\X:): requires an elevated process (admin or SYSTEM)
    if re.fullmatch(r"[A-Za-z]:\\?", args.image) and not ctypes.windll.shell32.IsUserAnAdmin():
        sys.exit("Administrator rights required to scan a drive letter.")
    target = open_target(args.image)
    drive = (target.props.get("sysvol_drive") or "c:").upper()
    windir = target.expand_env("%windir%")
    if windir.lower().startswith("sysvol\\"):
        windir = drive + windir[6:]
    # The processes open their target and parse the catalogs while persistences are collected
    pool = multiprocessing.Pool(initializer=init_worker, initargs=(args.image,))
    catalog_job = pool.map_async(read_catalog, list_catalogs(target, windir), chunksize=32)
    step("open target + pool")
    # (commandline, persistence_type, user, user_sid to resolve environment variables, source)
    rows = []

    # Registry
    for ptype, path, value_name, depth, is_clsid in REG_ENTRIES:
        for key in reg_keys(target, path):
            user = target.registry.get_user(key)
            username = user.name if user else ("All_Users" if ptype in ALL_USERS_TYPES else "SYSTEM")
            sid = user.sid if user else None
            keys = [(key, path)]
            for level in range(depth + 1):
                # Entry disabled by Autoruns: moved into an AutorunsDisabled subkey, read at the same level
                keys += [(sk, rf"{p}\{sk.name}") for k, p in keys for sk in k.subkeys()
                         if sk.name.lower() == "autorunsdisabled"]
                if level < depth:
                    keys = [(sk, rf"{p}\{sk.name}") for k, p in keys for sk in k.subkeys()
                            if sk.name.lower() != "autorunsdisabled"]
            for k, kpath in keys:
                if value_name is None:
                    values = [(v.name, v.value) for v in k.values()]
                else:
                    try:
                        values = [(value_name, k.value(value_name).value)]
                    except RegistryError:
                        # COM object without a default value: the CLSID is the subkey name (e.g. BHO)
                        values = [(value_name, "")] if is_clsid and value_name == "(Default)" else []
                for vname, data in values:
                    if isinstance(data, bytes):  # e.g. Winsock PackedCatalogItem: leading ANSI path
                        data = data.split(b"\0")[0].decode("latin-1")
                    for item in (data if isinstance(data, list) else [data]):  # REG_MULTI_SZ: one row per item
                        if not isinstance(item, str):
                            continue
                        if is_clsid:
                            # CLSID in the data, else in the value name, else in the key name;
                            # for a default value, the key name can also be a ProgID (Office)
                            guid = next((g.group() for s in (item, vname, k.name) if (g := GUID_RE.search(s))), None)
                            if not guid and value_name != "(Default)":
                                continue
                            item = resolve_clsid(target, guid or k.name, sid)
                        if item.strip(' "'):  # empty value, even quoted (""): no persistence
                            rows.append((item, ptype, username, sid, rf"{kpath}\{vname}"))

    # GPO scripts (Startup, Shutdown, Logon, Logoff): <phase>\<GPO>\<n> with Script + Parameters
    for hive in ("HKLM", "HKCU"):
        for base in GPO_SCRIPTS:
            for phase in ("Startup", "Shutdown", "Logon", "Logoff"):
                for key in reg_keys(target, rf"{hive}\{base}\{phase}"):
                    user = target.registry.get_user(key)
                    for gpo in key.subkeys():
                        for script in gpo.subkeys():
                            values = {v.name.lower(): v.value for v in script.values()}
                            command = f"{values.get('script', '')} {values.get('parameters', '')}".strip()
                            if command:
                                rows.append((command, f"Logon ({hive})", user.name if user else "All_Users",
                                             user.sid if user else None, rf"{hive}\{base}\{phase}\{gpo.name}\{script.name}"))

    # Network Providers: ProviderOrder lists services, each with its NetworkProvider\ProviderPath DLL
    order = reg_value(target, r"HKLM\SYSTEM\CurrentControlSet\Control\NetworkProvider\Order", "ProviderOrder")
    for name in filter(None, (n.strip() for n in order.split(","))):
        provider_key = rf"HKLM\SYSTEM\CurrentControlSet\Services\{name}\NetworkProvider"
        rows.append((reg_value(target, provider_key, "ProviderPath") or name, "Network Providers", "SYSTEM", None,
                     provider_key + r"\ProviderPath"))

    # Services and drivers (disabled ones included)
    for services in reg_keys(target, r"HKLM\SYSTEM\CurrentControlSet\Services"):
        for svc in services.subkeys():
            try:
                image_path = svc.value("ImagePath").value
            except RegistryError:
                continue
            try:
                account = svc.value("ObjectName").value
            except RegistryError:
                account = "SYSTEM"
            try:
                # Type 1 = kernel driver, 2 = file system, 4 = adapter, 8 = recognizer
                ptype = "Drivers" if svc.value("Type").value in (1, 2, 4, 8) else "Services"
            except RegistryError:
                ptype = "Services"
            if ptype == "Drivers":
                account = "SYSTEM"  # kernel; a driver's ObjectName is the driver object name, not an account
            svc_path = rf"HKLM\SYSTEM\CurrentControlSet\Services\{svc.name}"
            rows.append((image_path, ptype, account, None, svc_path + r"\ImagePath"))
            try:
                service_dll = svc.subkey("Parameters").value("ServiceDll").value
                rows.append((service_dll, ptype, account, None, svc_path + r"\Parameters\ServiceDll"))
            except RegistryError:
                pass

    # Scheduled tasks
    tasks_dir = target.fs.path("sysvol/Windows/System32/Tasks")
    if tasks_dir.exists():
        for task_file in tasks_dir.rglob("*"):
            if not task_file.is_file():
                continue
            try:
                root = ET.fromstring(task_file.read_bytes())
            except ET.ParseError:
                continue
            account = (root.findtext(".//t:Principal/t:UserId", default="", namespaces=TASK_NS)
                       or root.findtext(".//t:Principal/t:GroupId", default="", namespaces=TASK_NS)).strip()
            for ex in root.iterfind(".//t:Actions/t:Exec", TASK_NS):
                command = ex.findtext("t:Command", default="", namespaces=TASK_NS).strip()
                arguments = ex.findtext("t:Arguments", default="", namespaces=TASK_NS).strip()
                rows.append((f"{command} {arguments}".strip(), "Scheduled Tasks", account, None, str(task_file)))

    # Legacy .job tasks: after the fixed header (0x44) and the instance count (2 bytes),
    # each string = length in characters (2 bytes) + UTF-16; the first 2 = program and arguments
    jobs_dir = target.fs.path("sysvol/Windows/Tasks")
    if jobs_dir.exists():
        for job_file in jobs_dir.glob("*.job"):
            data, pos, fields = job_file.read_bytes(), 0x46, []
            for _ in range(2):
                length = int.from_bytes(data[pos:pos + 2], "little")
                fields.append(data[pos + 2:pos + 2 + length * 2].decode("utf-16-le", "ignore").rstrip("\0"))
                pos += 2 + length * 2
            command = " ".join(fields).strip()
            if command:
                rows.append((command, "Scheduled Tasks", "", None, str(job_file)))

    # Startup folders (common = Logon (HKLM), user = Logon (HKCU)) and Sidebar Gadgets
    startup_dirs = [(target.fs.path("sysvol/ProgramData").joinpath(STARTUP_SUFFIX), "Logon (HKLM)", "All_Users", None)]
    for ud in target.user_details.all_with_home():
        startup_dirs.append((ud.home_path.joinpath(r"AppData\Roaming", STARTUP_SUFFIX), "Logon (HKCU)", ud.user.name, ud.user.sid))

        # Settings.ini (UTF-16): each installed gadget is listed with the path of its .gadget file
        settings = ud.home_path.joinpath(r"AppData\Local\Microsoft\Windows Sidebar\Settings.ini")
        if settings.exists():
            data = settings.read_bytes()
            text = data.decode("utf-16") if data[:2] in (b"\xff\xfe", b"\xfe\xff") else data.decode("latin-1")
            for line in text.splitlines():
                if ".gadget" in line.lower() and "=" in line:
                    rows.append((line.split("=", 1)[1].strip().strip('"'), "Sidebar Gadgets", ud.user.name,
                                 ud.user.sid, str(settings)))

    for folder, ptype, username, sid in startup_dirs:
        if not folder.exists():
            continue
        for lnk in target.lnk(path=str(folder)):
            rows.append((f"{lnk.lnk_full_path or ''} {lnk.lnk_arguments or ''}".strip(), ptype, username, sid,
                         str(lnk.lnk_path)))
        # target.lnk also walks subfolders (including AutorunsDisabled), iterdir does not
        for d in (folder, folder.joinpath("AutorunsDisabled")):
            for f in d.iterdir() if d.exists() else []:
                if f.is_file() and f.suffix.lower() not in (".lnk", ".ini"):
                    rows.append((str(f), ptype, username, sid, str(f)))

    # WMI subscriptions: every consumer bound to a filter (whatever the filter) that runs something.
    # WMI consumers run as SYSTEM.
    try:
        repo = target.cim.repo()
    except PluginError:
        repo = None
    for ns in (repo.root.namespaces if repo else []):
        # The WMI repository is often partially corrupted: keep going despite read errors
        try:
            bindings = list(ns.class_("__filtertoconsumerbinding").instances)
        except Exception as e:
            print(f"WMI: unreadable bindings in {ns.name} ({e})", file=sys.stderr)
            continue
        for binding in bindings:
            try:
                consumer_ref = binding.properties["Consumer"].value
                consumer = ns.query(consumer_ref)
            except Exception as e:
                print(f"WMI: unreadable consumer in {ns.name} ({e})", file=sys.stderr)
                continue
            source = f"{ns.name}:{consumer_ref}"
            # CommandLineEventConsumer
            executable = wmi_value(consumer, "ExecutablePath")
            command = wmi_value(consumer, "CommandLineTemplate")
            if executable and executable.lower() not in command.lower():
                command = f'"{executable}" {command}'.strip()
            if command:
                rows.append((command, "WMI", "SYSTEM", None, source + r"\CommandLineTemplate"))
            # ActiveScriptEventConsumer: script file and/or inline script
            script_file = wmi_value(consumer, "ScriptFileName")
            if script_file:
                rows.append((script_file, "WMI", "SYSTEM", None, source + r"\ScriptFileName"))
            script_text = wmi_value(consumer, "ScriptText")
            if script_text:
                rows.append((script_text, "WMI", "SYSTEM", None, source + r"\ScriptText"))

    # Tasks, services: the running account (SID, "name" or "MACHINE\name") gives that user's environment
    # (%LocalAppData%...). Otherwise its variables would be resolved with the system ones.
    user_sids = {k.lower(): str(u.sid) for u in target.users() if u.sid for k in (str(u.sid), u.name) if k}
    rows = [(command, ptype, user, sid or user_sids.get(str(user).split("\\")[-1].lower()), source)
            for command, ptype, user, sid, source in rows]

    # Real environment of each involved user (and of the system), built once
    envs = {sid: build_env(target, sid, drive) for sid in {row[3] for row in rows} | {None}}
    # Variables defined in HKCU\Environment (except Windows defaults): malware can redefine a system
    # variable there (e.g. windir) or hide a path / command in it
    hkcu_vars = {v.name.lower() for key in reg_keys(target, r"HKCU\Environment") for v in key.values()} - USER_DEFAULT_ENV
    # LOLBAS (lolbas.json next to the script, https://lolbas-project.github.io/api/lolbas.json): for each .exe
    # with an Execute or Download technique, the switches of its abuse examples (certutil: -urlcache...).
    lolbas = {}
    lolbas_path = os.path.join(BASE_DIR, "lolbas.json")
    if os.path.exists(lolbas_path):
        with open(lolbas_path, encoding="utf-8") as fh:
            for item in json.load(fh):
                name = item["Name"].lower()
                for cmd in item.get("Commands") or []:
                    if name.endswith(".exe") and cmd["Category"] in ("Execute", "Download"):
                        lolbas.setdefault(name[:-4], set()).update(
                            re.split(r"[:=]", s)[0] for s in LOLBAS_SWITCH_RE.findall(cmd["Command"].lower()))
    else:
        print("LOLBAS: no lolbas.json next to the script, LOLBAS rule skipped")
    entries = []  # (paths, commandline, persistence_type, user, source, reason)
    lolbin_args = {}  # file argument of a LOLBin -> LOLBin name
    sid_names ={str(u.sid).lower(): u.name for u in target.users() if u.sid}
    for commandline, ptype, username, sid, source in rows:
        if commandline.strip().lower() in IGNORED_COMMANDLINES:
            continue
        # Source file read through dissect ("sysvol/Windows/..." or "C:/Users/..."): real Windows path
        if re.match(r"(?:sysvol|[a-z]:)/", source, re.IGNORECASE):
            source = re.sub(r"^sysvol", drive, source, flags=re.IGNORECASE).replace("/", "\\")
        # Normalised account (alias), else SID of an image account translated to its name, else as is
        username = str(username or "").strip()
        username = ACCOUNT_ALIASES.get(username.lower()) or sid_names.get(username.lower(), username)
        if ptype == "WMI" and source.endswith(r"\ScriptText"):
            # Inline script run by the WMI host scrcons.exe: the payload does not exist on disk
            paths = [windir + r"\System32\wbem\scrcons.exe"]
            reasons = ["Inline WMI script"]
        else:
            # Like Windows: environment variables are replaced in the whole command before reading it
            env = envs[sid]
            expanded = expand_vars(commandline, env)
            # BootExecute: "autocheck" is a keyword (native program), the program is the next word
            if ptype == "Boot Execute":
                expanded = re.sub(r"^autocheck\s+", "", expanded, flags=re.IGNORECASE)
            # Bare names are searched in System32, System, Windows, then the user's PATH.
            # Wow6432Node entry = 32-bit process: Windows redirects System32 to SysWOW64.
            wow = "wow6432node" in source.lower()
            dirs = [windir + r"\System32", windir + r"\System", windir] + \
                   [d for d in env.get("%path%", "").split(";") if d.strip()]
            if wow:
                dirs = [re.sub(r"\\System32(?=\\|$)", r"\\SysWOW64", d, flags=re.IGNORECASE) for d in dirs]
            # One row per path found in the command (binary + arguments), without duplicates
            paths = [resolve_file_path(target, p, env, windir, drive, dirs, wow) for p in extract_paths(expanded)]
            # An argument that is an existing folder (e.g. %windir%) is not a loaded file
            paths = paths[:1] + [p for p in paths[1:] if not target.fs.path(p).is_dir()]
            paths = list(dict.fromkeys(paths or [""]))
            # File arguments of a LOLBin (mshta x.hta, regsvr32 /i:x.sct, rundll32 x.dat,Entry): possible payload,
            # flagged at CSV time if unsigned, whatever its type or VT score (encrypted .dat, known-clean script...)
            lolbin = LOLBIN_RE.search(expanded)
            for p in paths[1:] if lolbin else []:
                lolbin_args.setdefault(p, lolbin.group(0))

            # Rules applied to the raw command and to its resolved version (payload hidden in a variable)
            reasons = [name for name, rule in SUSPICIOUS_RULES if rule.search(commandline) or rule.search(expanded)]
            used_vars = {v.lower() for v in ENV_VAR_RE.findall(commandline)}
            if any(v.strip("%") not in WINDOWS_ENV_VARS or v.strip("%") in hkcu_vars for v in used_vars):
                reasons.append("Modified environment variable")
            # IFEO Debugger / MonitorProcess: launched instead of (or at the end of) a program, rarely legitimate
            if re.search(r"\\(Image File Execution Options|SilentProcessExit)\\", source, re.IGNORECASE):
                reasons.append("IFEO / SilentProcessExit hijack")
            # Switch = "/" or "-" + a single letter (e.g. msiexec /V): it carries no payload.
            # Any other argument (including -NoProfile) counts as a possible payload.
            tokens = [m.group(0).strip('"') for m in TOKEN_RE.finditer(expanded)]
            args_tokens = tokens[1:]
            has_payload = any(t and not re.fullmatch(r"[/-][A-Za-z]", t) for t in args_tokens)
            if LOLBIN_RE.search(expanded) and has_payload \
                    and not any(target.fs.path(p).exists() for p in paths[1:]):
                reasons.append("LOLBin commandline")
            # LOLBAS technique: the launched binary uses a switch from its abuse examples.
            # Only the launched binary counts (not a "\Google\Update\" folder nor a "--service=update" argument),
            # and only abuse switches (MpCmdRun -DownloadFile, not -IdleTask).
            binary = re.sub(r"\.exe$", "", (tokens or [""])[0].replace("/", "\\").rpartition("\\")[2].lower())
            used = lolbas.get(binary, set()) & {re.split(r"[:=]", t.lower())[0] for t in args_tokens}
            if used:
                reasons.append(f"LOLBAS technique ({binary} {' '.join(sorted(used))})")
        reason = "" if commandline.strip().lower() in SUSPICIOUS_WHITELIST else " | ".join(reasons)
        # Entry disabled by Autoruns (AutorunsDisabled key or folder): own type, the origin stays in source
        if "\\autorunsdisabled\\" in source.lower():
            ptype = "AutorunsDisabled"
        entries.append((paths, commandline, ptype, username, source, reason))
    step("persistence collection")

    # Loaded Dlls: Windows looks for a DLL in the exe's folder first (DLL sideloading).
    # Each DLL in the folder of a persistent .exe is listed once, then checked like the other files.
    dll_dirs = {}  # folder (lowercase) -> (folder, user of the first persistence launching an exe there)
    for paths, _, _, username, _, _ in entries:
        for p in paths:
            if p.lower().endswith(".exe"):
                folder = p.rpartition("\\")[0]
                dll_dirs.setdefault(folder.lower(), (folder, username))
    for folder, username in dll_dirs.values():
        try:
            names = sorted(f.name for f in target.fs.path(folder).iterdir() if f.name.lower().endswith(".dll"))
        except Exception:
            continue
        for name in names:
            entries.append(([folder + "\\" + name], "", "Loaded Dlls", username, folder, ""))
    step("Loaded Dlls listing")

    # Catalogs: hash -> catalog containing it, and hash -> expected names (Hint)
    catalogs, names_of = {}, {}
    for cat, digests, hints in catalog_job.get():
        catalogs.update(dict.fromkeys(digests, cat))
        for digest, names in hints.items():
            names_of.setdefault(digest, set()).update(names)
    step("wait catalogs")

    def replaced(path, hashes):
        # Replaced binary: its hash is known to a catalog under another name (e.g. utilman.exe = copy of cmd.exe)
        expected = set().union(*(names_of.get(d, set()) for d in hashes.values()))
        return set() if path.rpartition("\\")[2].lower() in expected else expected

    # Replaced system binary (e.g. utilman.exe = cmd.exe, SYSTEM shell on the logon screen): the signature
    # stays valid. System32 / SysWOW64 exes are added to the CSVs only when replaced.
    exe_paths = [f"{windir}\\{d}\\{f.name}" for d in ("System32", "SysWOW64")
                 for f in target.fs.path(f"{windir}\\{d}").iterdir() if f.name.lower().endswith(".exe")]
    # Results kept (lowercase key: a persistence may write C:\WINDOWS\system32\...) and reused by the
    # persistence hashing: a system exe is read only once (MRT.exe: 218 MB NTFS-compressed, decompressed
    # by dissect in pure Python, about 40 s per read)
    swept = {}
    for result in pool.imap_unordered(file_hashes, exe_paths, chunksize=16):
        path, hashes = result[0], result[1]
        swept[path.lower()] = result
        if hashes and replaced(path, hashes):
            entries.append(([path], "", "Replaced System Binary", "", path.rpartition("\\")[0], ""))
        elif hashes and not any(d in catalogs for d in hashes.values()):
            # Not in any catalog (e.g. utilman.exe replaced by malware): embedded signature and VirusTotal
            entries.append(([path], "", "Uncataloged System Binary", "", path.rpartition("\\")[0], ""))
    step("system binaries sweep")

    # VirusTotal: lookup by SHA256 (no file uploaded), only for unsigned files or files with an invalid
    # signature. Keys are used in rotation; on a rate limit (429): wait 16 s, then next key.
    # All keys limited twice in a row: quota exhausted, "API Limit" for the remaining files.
    # Local cache (vt_cache.json, SHA256 -> score): a known hash is never asked again.
    config = {}
    config_path = os.path.join(BASE_DIR, "config.ini")
    if os.path.exists(config_path):
        with open(config_path, encoding="utf-8") as fh:
            config = {k.strip(): v.strip() for k, v in (line.split("=", 1) for line in fh if "=" in line)}
    keys = [k.strip() for k in config.get("VIRUSTOTAL_API_KEYS", "").split(",") if k.strip()]
    cache_path = os.path.join(BASE_DIR, "vt_cache.json")
    cache = {}
    if os.path.exists(cache_path):
        with open(cache_path, encoding="utf-8") as fh:
            cache = json.load(fh)
    if not keys:
        print("VirusTotal: no VIRUSTOTAL_API_KEYS in config.ini, cache only")
    key_cycle = itertools.cycle(keys)
    limits = dict.fromkeys(keys, 0)  # consecutive API limits received per key
    vt_scores = {}

    def vt_check(sha256, path):
        if sha256 in cache:
            vt_scores[sha256] = cache[sha256]
            print(f"[VT] {cache[sha256]:>9}  {path} (cache)")
            return
        if not keys:
            return
        score = None
        network_errors = 0
        while score is None and not all(n >= 2 for n in limits.values()):
            key = next(key_cycle)
            request = urllib.request.Request(f"https://www.virustotal.com/api/v3/files/{sha256}",
                                             headers={"x-apikey": key})
            try:
                with urllib.request.urlopen(request, timeout=30) as response:
                    stats = json.load(response)["data"]["attributes"]["last_analysis_stats"]
                score = f"{stats['malicious']}/" \
                        f"{stats['malicious'] + stats['suspicious'] + stats['undetected'] + stats['harmless']}"
            except urllib.error.HTTPError as e:
                if e.code != 429:
                    score = "Unknown" if e.code == 404 else f"Error {e.code}"
            except OSError as e:
                # Network (DNS, connection, timeout): retry after 1 s, give up on the file after 3 failures
                network_errors += 1
                print(f"[VT] Network error ({network_errors}/3): {e}", file=sys.stderr)
                if network_errors == 3:
                    score = "Network Error"
                else:
                    time.sleep(1)
                continue
            except Exception as e:
                print(f"[VT] Error {path}: {e}", file=sys.stderr)
                score = "Error"
            if score is not None:
                limits[key] = 0
                continue
            limits[key] += 1
            if all(n >= 2 for n in limits.values()):
                print("[VT] VirusTotal keys exhausted: API Limit for remaining files")
            else:
                print("[VT] API limit reached, waiting 16 s")
                time.sleep(16)
        score = score or "API Limit"
        vt_scores[sha256] = score
        print(f"[VT] {score:>9}  {path}")
        # Only real answers are cached (not errors nor API Limit)
        if score == "Unknown" or "/" in score:
            cache[sha256] = score
            with open(cache_path, "w", encoding="utf-8") as fh:
                json.dump(cache, fh)

    # Signatures, each file once. A valid catalog or a valid embedded signature is enough.
    # File listed in a catalog (its 20/32-byte hash is in it): the catalog is checked first, once for all
    # the files it covers (most Windows files have no embedded signature). Otherwise, or if the catalog
    # is Invalid, the file's embedded signature decides.
    signatures = {}
    replaced_of = {}  # replaced file -> reason
    sha256_of = {}
    group_of = {}  # Magika group of each file
    times_of = {}  # file -> [creation, modification, MFT change] (UTC)
    paths_of = {}   # authoritative catalog or file -> covered files
    hashes_of = {}  # file covered by a catalog -> its hashes (embedded check if the catalog is Invalid)
    pending = set()  # authoritative catalogs or files whose signature check is running
    done = {}        # authoritative catalog or file -> (status, publisher)
    finished = queue.SimpleQueue()  # (catalog or file, result), filled by the Pool after each finished check

    # A single VirusTotal thread (sequential requests: key rotation, limits), fed as soon as a signature
    # is known, while the processes hash and check the next files.
    # Only executable or code files (per Magika) are looked up: no logs, configs, blobs...
    executor = concurrent.futures.ThreadPoolExecutor(max_workers=1)
    vt_jobs = {}  # SHA256 -> submitted VirusTotal request

    def submit_vt(path):
        sha256 = sha256_of[path]
        if sha256 and group_of[path] in ("executable", "code") and sha256 not in vt_jobs:
            vt_jobs[sha256] = executor.submit(vt_check, sha256, path)

    def set_signature(path, result):
        signatures[path] = result
        if result[0] in ("Unsigned", "Invalid"):
            submit_vt(path)

    def launch_check(signer, hashes):
        # Callbacks run in a Pool thread: they only fill the queue, processed in collect_signatures()
        pending.add(signer)
        pool.apply_async(check_signature, ((signer, hashes),),
                         callback=lambda result, s=signer: finished.put((s, result)),
                         error_callback=lambda e, s=signer: finished.put((s, ("Unknown", ""))))

    def apply_result(path, signer, result):
        # Catalog not trusted (e.g. signed by a self-generated root added by a driver installer):
        # the file's own embedded signature decides
        if signer != path and result[0] == "Invalid":
            paths_of[path] = [path]
            launch_check(path, hashes_of.pop(path))
        else:
            set_signature(path, result)

    def collect_signatures(wait):
        # Finished checks (all of them if wait): result applied to the covered files, then VirusTotal
        while pending and (wait or not finished.empty()):
            signer, result = finished.get()
            pending.discard(signer)
            done[signer] = result
            for path in paths_of[signer]:
                apply_result(path, signer, result)

    # Hash -> signature -> VirusTotal as a pipeline: each authoritative catalog or file is checked (once)
    # as soon as the first file it covers is hashed. Signature tasks queue after the hashes in the Pool,
    # and use the processes freed at the end of hashing (large file).
    # System32 / SysWOW64 exes reuse the previous sweep's result instead of being read again.
    unique_paths = list(dict.fromkeys(p for entry in entries for p in entry[0]))
    hashed = itertools.chain(
        ((p, *swept[p.lower()][1:]) for p in unique_paths if p.lower() in swept),
        pool.imap_unordered(file_hashes, [p for p in unique_paths if p.lower() not in swept], chunksize=8))
    for path, hashes, sha256, group, times, status in hashed:
        sha256_of[path] = sha256
        times_of[path] = times
        group_of[path] = group
        if status:
            signatures[path] = status
            continue
        expected = replaced(path, hashes)
        if expected:
            replaced_of[path] = f"Replaced binary (catalog name: {', '.join(sorted(expected))})"
        cat = next((catalogs[d] for d in hashes.values() if d in catalogs), None)
        signer = cat or path
        if cat:
            hashes_of[path] = hashes
        if signer in done:
            apply_result(path, signer, done[signer])
        else:
            paths_of.setdefault(signer, []).append(path)
            if signer not in pending:
                launch_check(signer, None if cat else hashes)
        collect_signatures(wait=False)
    step("file hashes")
    collect_signatures(wait=True)
    pool.close()
    step("signatures")

    # Isolated publisher: a single distinct SHA256 among the scanned files. Signed malware (stolen or bought
    # certificate) often has a single version of its binary (possibly copied), a legitimate publisher has several.
    # The rule is only known once all files are seen: these requests come last.
    publisher_hashes = {}
    for path, (status, publisher) in signatures.items():
        if status == "Signed (Valid)" and sha256_of.get(path):
            publisher_hashes.setdefault(publisher, set()).add(sha256_of[path])
    for path, (status, publisher) in signatures.items():
        if status == "Signed (Valid)" and sha256_of.get(path) and len(publisher_hashes[publisher]) == 1:
            submit_vt(path)
    executor.shutdown(wait=True)
    for job in vt_jobs.values():
        job.result()  # re-raises any exception of the VirusTotal thread
    print(f"VirusTotal: {len(vt_jobs)} unsigned, invalid or isolated-publisher executable/code files")
    step("wait VirusTotal")

    # Results folder: name of the scanned machine + scan date/time
    output_dir = os.path.join(args.output, f"{target.hostname or 'UNKNOWN'}_{datetime.now():%Y%m%d_%H%M%S}")
    os.makedirs(output_dir)
    with open(os.path.join(output_dir, "persistences.csv"), "w", newline="", encoding="utf-8") as fh, \
            open(os.path.join(output_dir, "Suspicious_Detection.csv"), "w", newline="", encoding="utf-8") as sfh:
        writer = csv.writer(fh)
        header = ["Created_UTC", "Modified_UTC", "MFT_Changed_UTC", "file_path", "SHA256", "signature", "publisher", "VT_Score", "commandline", "persistence_type",
                  "user", "source"]
        writer.writerow(header)
        swriter = csv.writer(sfh)
        swriter.writerow(header + ["reason"])
        for paths, commandline, ptype, username, source, reason in entries:
            for file_path in paths:
                signature, publisher = signatures[file_path]
                sha256 = sha256_of.get(file_path, "")
                vt_score = vt_scores.get(sha256) or ("Trusted" if signature == "Signed (Valid)" else "")
                row = times_of[file_path] + [file_path, sha256, signature, publisher, vt_score, commandline, ptype, username, source]
                writer.writerow(row)
                # Overview of suspicious items: suspicious commandline, file unknown to VirusTotal or detected (score > 0)
                reasons = [reason] if reason else []
                if file_path in replaced_of:
                    reasons.append(replaced_of[file_path])
                if ptype == "Uncataloged System Binary" and signature != "Signed (Valid)":
                    reasons.append("Unsigned system binary")
                if file_path in lolbin_args and signature in ("Unsigned", "Invalid"):
                    reasons.append(f"LOLBin with unsigned payload ({lolbin_args[file_path]})")
                # Wrong hash or certificate chain: tampered file or forged signature, wherever it is
                if signature == "Invalid":
                    reasons.append("Invalid signature")
                # No VirusTotal verdict (no key, quota exhausted, network error): unsigned executable or code
                # outside Program Files, where writing requires admin rights
                elif signature == "Unsigned" and group_of.get(file_path) in ("executable", "code") \
                        and not PROGRAM_FILES_RE.match(file_path) and not (vt_score == "Unknown" or "/" in vt_score):
                    reasons.append("Unsigned outside Program Files (no VT result)")
                if vt_score == "Unknown":
                    reasons.append("Unknown to VirusTotal")
                elif "/" in vt_score and not vt_score.startswith("0/"):
                    reasons.append(f"Detected by VirusTotal ({vt_score})")
                if reasons:
                    swriter.writerow(row + [" | ".join(reasons)])
    step("write CSV")

    print(f"{len(rows)} persistences written to {output_dir}")
    elapsed = time.monotonic() - start
    if elapsed < 60:
        print(f"Time elapsed : {elapsed:.1f} s")
    elif elapsed < 3600:
        print(f"Time elapsed : {elapsed / 60:.1f} min")
    else:
        print(f"Time elapsed : {elapsed / 3600:.1f} h")


if __name__ == "__main__":
    # PyInstaller exe: without this call, every Pool process would run main() again
    multiprocessing.freeze_support()
    main()
