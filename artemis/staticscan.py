"""Static malware analysis: look inside a file without running it.

Pure Python, no dependency, and nothing is ever executed or unpacked to disk. What it reads:

  every file   MD5 / SHA-1 / SHA-256, size, type from the magic bytes, entropy, ASCII and UTF-16 strings, the
               indicators in them (URLs, IPs, domains, registry keys, file paths) and suspicious words
  PE (exe, dll, sys)   headers (machine, compile time, subsystem, DLL / .NET), sections with entropy and W+X
               flags, imports and the import hash (imphash), exports, overlay, Authenticode signature present,
               TLS callbacks, packers (UPX, high entropy), and imported APIs grouped by what they allow
               (injection, keylogging, anti-debugging, persistence, credential access ...) mapped to ATT&CK
  ELF and Mach-O   class, machine, type, interpreter, packer marks
  Office       OLE (doc, xls, ppt): VBA macros and auto-run macro names; OOXML (docx, xlsm ...): vbaProject.bin,
               remote template / external relationships, embedded objects, ActiveX, DDE fields
  RTF          embedded OLE objects, Equation Editor exploits, object auto-update
  PDF          JavaScript, OpenAction / AA, Launch, embedded files, forms, URIs
  LNK          target, arguments and the shell or script host they start
  scripts      PowerShell, VBScript, JScript, batch, HTA, shell, Python: download cradles, Invoke-Expression,
               encoded commands (decoded and shown), obfuscation, script hosts
  HTML         HTML smuggling (blob + base64 + download)
  archives     ZIP entries (encrypted, executables inside, double extensions); ISO / IMG / VHD, 7z, RAR, CAB, GZIP
               recognised (containers that strip Mark-of-the-Web)

Each finding has a severity and, where it fits, an ATT&CK technique. The score adds the severities up to 100;
the verdict is a hint for triage, not a detection. analyze() returns a malware report record for the Malware tab,
so the file's hashes, indicators and techniques flow into the hunt plan."""
import base64
import binascii
import hashlib
import io
import math
import re
import struct
import zipfile
import zlib
from datetime import datetime, timezone

MAX_BYTES = 200 * 1024 * 1024
MAX_STRINGS = 4000
SEV = {"high": 30, "medium": 12, "low": 4, "info": 0}

# ---------------------------------------------------------------------------------------------- helpers


def entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = [0] * 256
    for b in data:
        counts[b] += 1
    n = len(data)
    return round(-sum(c / n * math.log2(c / n) for c in counts if c), 3)


def _entropy_fast(data: bytes) -> float:
    if len(data) > 4 * 1024 * 1024:   # sample big files: 64 chunks of 64 KB
        step = len(data) // 64
        data = b"".join(data[i:i + 65536] for i in range(0, len(data), step))[:4 * 1024 * 1024]
    return entropy(data)


_ASCII = re.compile(rb"[\x20-\x7e]{6,}")
_WIDE = re.compile(rb"(?:[\x20-\x7e]\x00){6,}")


def strings(data: bytes, limit: int = MAX_STRINGS) -> list[str]:
    out, seen = [], set()
    for rx, enc in ((_ASCII, "ascii"), (_WIDE, "utf-16-le")):
        for m in rx.finditer(data[:64 * 1024 * 1024]):
            s = m.group().decode(enc, "replace").strip()
            if len(s) >= 6 and s not in seen:
                seen.add(s)
                out.append(s[:1000])
                if len(out) >= limit:
                    return out
    return out


def _finding(out, sev, title, detail="", technique=""):
    for f in out:
        if f["title"] == title:
            return
    out.append({"severity": sev, "title": title, "detail": str(detail)[:600], "technique": technique})


# ---------------------------------------------------------------------------------------------- type

def file_type(data: bytes, name: str = "") -> str:
    h = data[:8]
    low = name.lower()
    if h[:2] == b"MZ":
        return "pe"
    if h[:4] == b"\x7fELF":
        return "elf"
    if h[:4] in (b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf", b"\xce\xfa\xed\xfe", b"\xcf\xfa\xed\xfe", b"\xca\xfe\xba\xbe"):
        return "macho" if not (h[:4] == b"\xca\xfe\xba\xbe" and low.endswith(".class")) else "java-class"
    if h[:8] == b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1":
        return "ole"
    if h[:4] == b"PK\x03\x04":
        try:
            names = zipfile.ZipFile(io.BytesIO(data)).namelist()
        except Exception:
            return "zip"
        if "[Content_Types].xml" in names:
            return "ooxml"
        if "META-INF/MANIFEST.MF" in names or low.endswith(".jar"):
            return "jar"
        if "AndroidManifest.xml" in names:
            return "apk"
        return "zip"
    if data[:5] == b"%PDF-" or b"%PDF-" in data[:1024]:
        return "pdf"
    if data[:5] == b"{\\rtf" or data[:4] == b"{\\rt":
        return "rtf"
    if data[:4] == b"L\x00\x00\x00" and data[4:20] == b"\x01\x14\x02\x00\x00\x00\x00\x00\xc0\x00\x00\x00\x00\x00\x00\x46":
        return "lnk"
    if data[:6] in (b"7z\xbc\xaf\x27\x1c",):
        return "7z"
    if data[:4] == b"Rar!":
        return "rar"
    if data[:4] == b"MSCF":
        return "cab"
    if data[:2] == b"\x1f\x8b":
        return "gzip"
    if len(data) > 0x8006 and data[0x8001:0x8006] == b"CD001":
        return "iso"
    if data[:8] == b"conectix" or data[-512:-504] == b"conectix":
        return "vhd"
    if data[:4] == b"MSWIM":
        return "wim"
    head = data[:4096].decode("utf-8", "ignore").lower()
    ext = low.rsplit(".", 1)[-1] if "." in low else ""
    if ext in ("ps1", "psm1", "psd1"):
        return "powershell"
    if ext in ("vbs", "vbe"):
        return "vbscript"
    if ext in ("js", "jse", "wsf"):
        return "jscript"
    if ext in ("bat", "cmd"):
        return "batch"
    if ext == "hta":
        return "hta"
    if ext in ("sh", "bash"):
        return "shell"
    if ext == "py":
        return "python"
    if ext in ("html", "htm", "svg", "xhtml") or "<html" in head or "<!doctype html" in head:
        return "html"
    if head.startswith("#!"):
        return "shell" if "sh" in head.split("\n")[0] else "script"
    if re.search(r"\b(param\s*\(|invoke-|\$env:|write-host|new-object\s)", head):
        return "powershell"
    if re.search(r"\b(dim\s|createobject\(|wscript\.)", head):
        return "vbscript"
    try:
        data[:65536].decode("utf-8")
        return "text"
    except UnicodeDecodeError:
        return "data"


TYPE_LABELS = {"pe": "Windows executable (PE)", "elf": "Linux executable (ELF)", "macho": "macOS executable (Mach-O)",
               "ole": "Office document (OLE)", "ooxml": "Office document (OOXML)", "zip": "ZIP archive", "jar": "Java archive",
               "apk": "Android package", "pdf": "PDF document", "rtf": "RTF document", "lnk": "Windows shortcut (LNK)",
               "7z": "7-Zip archive", "rar": "RAR archive", "cab": "Cabinet archive", "gzip": "GZIP archive",
               "iso": "Disk image (ISO)", "vhd": "Virtual disk (VHD)", "wim": "Windows image (WIM)",
               "powershell": "PowerShell script", "vbscript": "VBScript", "jscript": "JScript / JavaScript",
               "batch": "Batch script", "hta": "HTML application (HTA)", "shell": "Shell script", "python": "Python script",
               "html": "HTML page", "script": "Script", "text": "Text", "data": "Unknown binary data",
               "java-class": "Java class"}

# ---------------------------------------------------------------------------------------------- PE

API_GROUPS = [
    ("Process injection", "high", "T1055", {"virtualallocex", "writeprocessmemory", "createremotethread", "createremotethreadex",
                                           "ntcreatethreadex", "queueuserapc", "ntqueueapcthread", "setthreadcontext",
                                           "ntunmapviewofsection", "zwunmapviewofsection", "rtlcreateuserthread",
                                           "ntwritevirtualmemory", "ntmapviewofsection"}),
    ("Keylogging", "high", "T1056.001", {"setwindowshookexa", "setwindowshookexw", "getasynckeystate", "getkeystate",
                                        "getkeyboardstate", "registerrawinputdevices"}),
    ("Credential access", "high", "T1003.001", {"minidumpwritedump", "lsaenumeratelogonsessions", "credenumeratea",
                                               "credenumeratew", "lsaretrieveprivatedata", "cryptunprotectdata"}),
    ("Screen capture", "medium", "T1113", {"bitblt", "getdc", "createcompatiblebitmap", "getwindowdc"}),
    ("Anti-debugging", "medium", "T1622", {"isdebuggerpresent", "checkremotedebuggerpresent", "ntqueryinformationprocess",
                                          "outputdebugstringa", "zwqueryinformationprocess"}),
    ("Service persistence", "medium", "T1543.003", {"createservicea", "createservicew", "changeserviceconfiga",
                                                   "changeserviceconfigw"}),
    ("Registry changes", "low", "T1112", {"regsetvalueexa", "regsetvalueexw", "regcreatekeyexa", "regcreatekeyexw"}),
    ("Downloads files", "medium", "T1105", {"urldownloadtofilea", "urldownloadtofilew", "internetopenurla",
                                           "internetopenurlw", "internetreadfile", "winhttpopen", "winhttpsendrequest",
                                           "httpsendrequesta", "httpsendrequestw"}),
    ("Network sockets", "low", "T1071", {"wsastartup", "connect", "socket", "send", "recv", "gethostbyname", "getaddrinfo"}),
    ("Runs other programs", "low", "T1106", {"createprocessa", "createprocessw", "winexec", "shellexecutea", "shellexecutew",
                                           "shellexecuteexa", "shellexecuteexw", "createprocessasusera", "createprocessasuserw"}),
    ("Encryption", "low", "T1486", {"cryptencrypt", "cryptgenkey", "cryptacquirecontexta", "cryptacquirecontextw",
                                   "bcryptencrypt", "cryptimportkey"}),
    ("Privilege adjustment", "medium", "T1134", {"adjusttokenprivileges", "openprocesstoken", "lookupprivilegevaluea",
                                                "lookupprivilegevaluew", "duplicatetokenex", "impersonateloggedonuser"}),
    ("Dynamic API loading", "low", "T1027.007", {"getprocaddress", "loadlibrarya", "loadlibraryw", "ldrloaddll", "ldrgetprocedureaddress"}),
    ("Clipboard access", "low", "T1115", {"getclipboarddata", "openclipboard"}),
    ("Shadow copy / recovery tampering", "high", "T1490", {"cocreateinstance"}),   # with vss strings only
]
_MACHINES = {0x14c: "x86", 0x8664: "x64", 0x1c0: "ARM", 0xaa64: "ARM64", 0x200: "Itanium"}
_SUBSYS = {1: "native (driver)", 2: "Windows GUI", 3: "Windows console", 9: "Windows CE", 10: "EFI application"}
_ORD = {"ws2_32.dll": {23: "socket", 4: "connect", 19: "send", 16: "recv", 115: "wsastartup", 52: "gethostbyname"},
        "wsock32.dll": {23: "socket", 4: "connect", 19: "send", 16: "recv", 115: "wsastartup", 52: "gethostbyname"},
        "oleaut32.dll": {}}


def _cstr(data: bytes, off: int, limit: int = 256) -> str:
    if off < 0 or off >= len(data):
        return ""
    end = data.find(b"\x00", off, off + limit)
    return data[off:end if end >= 0 else off + limit].decode("latin-1", "replace")


def parse_pe(data: bytes) -> dict:
    if len(data) < 0x40:
        raise ValueError("too short for a PE")
    e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
    if e_lfanew + 24 > len(data) or data[e_lfanew:e_lfanew + 4] != b"PE\x00\x00":
        raise ValueError("no PE header")
    machine, nsec, ts, _, _, opt_size, chars = struct.unpack_from("<HHIIIHH", data, e_lfanew + 4)
    opt = e_lfanew + 24
    magic = struct.unpack_from("<H", data, opt)[0]
    pe64 = magic == 0x20B
    entry = struct.unpack_from("<I", data, opt + 16)[0]
    image_base = struct.unpack_from("<Q" if pe64 else "<I", data, opt + 24)[0]
    subsys = struct.unpack_from("<H", data, opt + 68)[0]
    dllchars = struct.unpack_from("<H", data, opt + 70)[0]
    dd_off = opt + (112 if pe64 else 96)
    ndd = struct.unpack_from("<I", data, dd_off - 4)[0]
    dirs = [struct.unpack_from("<II", data, dd_off + 8 * i) if dd_off + 8 * i + 8 <= len(data) else (0, 0)
            for i in range(min(ndd, 16))]
    sec_off = opt + opt_size
    sections = []
    for i in range(min(nsec, 96)):
        o = sec_off + 40 * i
        if o + 40 > len(data):
            break
        name = data[o:o + 8].rstrip(b"\x00").decode("latin-1", "replace")
        vsize, va, rsize, rptr = struct.unpack_from("<IIII", data, o + 8)
        sch = struct.unpack_from("<I", data, o + 36)[0]
        raw = data[rptr:rptr + rsize] if rptr < len(data) else b""
        sections.append({"name": name, "va": va, "vsize": vsize, "rsize": rsize, "rptr": rptr,
                         "entropy": entropy(raw[:8 * 1024 * 1024]),
                         "exec": bool(sch & 0x20000000), "write": bool(sch & 0x80000000), "read": bool(sch & 0x40000000)})

    def rva(r):
        for s in sections:
            if s["va"] <= r < s["va"] + max(s["vsize"], s["rsize"]):
                return r - s["va"] + s["rptr"]
        return r if r < len(data) else -1

    imports, imp_list = {}, []
    if len(dirs) > 1 and dirs[1][0]:
        o = rva(dirs[1][0])
        for _ in range(512):
            if o < 0 or o + 20 > len(data):
                break
            oft, _t, _f, name_rva, ft = struct.unpack_from("<IIIII", data, o)
            if not (oft or name_rva or ft):
                break
            dll = _cstr(data, rva(name_rva)).lower()
            funcs = []
            t = rva(oft or ft)
            for _j in range(4096):
                if t < 0 or t + (8 if pe64 else 4) > len(data):
                    break
                v = struct.unpack_from("<Q" if pe64 else "<I", data, t)[0]
                if not v:
                    break
                if v & (1 << (63 if pe64 else 31)):
                    ordn = v & 0xFFFF
                    funcs.append(_ORD.get(dll, {}).get(ordn, f"ord{ordn}"))
                else:
                    funcs.append(_cstr(data, rva(v & 0x7FFFFFFF) + 2))
                t += 8 if pe64 else 4
            imports.setdefault(dll, []).extend(f for f in funcs if f)
            for f in funcs:
                if f:
                    base = dll.rsplit(".", 1)[0] if dll.endswith((".dll", ".ocx", ".sys")) else dll
                    imp_list.append(f"{base}.{f.lower()}")
            o += 20
    imphash = hashlib.md5(",".join(imp_list).encode()).hexdigest() if imp_list else ""
    exports = []
    if dirs and dirs[0][0]:
        o = rva(dirs[0][0])
        if 0 <= o and o + 40 <= len(data):
            n_names, _addr, names_rva = struct.unpack_from("<III", data, o + 24)[0], 0, struct.unpack_from("<I", data, o + 32)[0]
            no = rva(names_rva)
            for i in range(min(n_names, 2000)):
                if no < 0 or no + 4 * i + 4 > len(data):
                    break
                exports.append(_cstr(data, rva(struct.unpack_from("<I", data, no + 4 * i)[0])))
    last = max((s["rptr"] + s["rsize"] for s in sections), default=0)
    sec_dir = dirs[4] if len(dirs) > 4 else (0, 0)
    overlay = max(0, len(data) - last - (sec_dir[1] if sec_dir[0] and sec_dir[0] >= last else 0))
    try:
        when = datetime.fromtimestamp(ts, timezone.utc).strftime("%Y-%m-%d %H:%M UTC") if ts else ""
    except (OverflowError, OSError, ValueError):
        when = ""
    return {"machine": _MACHINES.get(machine, hex(machine)), "pe64": pe64, "timestamp": ts, "compiled": when,
            "dll": bool(chars & 0x2000), "subsystem": _SUBSYS.get(subsys, str(subsys)), "entry": entry,
            "image_base": image_base, "sections": sections, "imports": {k: v[:400] for k, v in imports.items()},
            "imphash": imphash, "exports": [e for e in exports if e][:200], "overlay": overlay,
            "signed": bool(sec_dir[0] and sec_dir[1]), "dotnet": bool(len(dirs) > 14 and dirs[14][0]),
            "tls": bool(len(dirs) > 9 and dirs[9][0]), "aslr": bool(dllchars & 0x40), "dep": bool(dllchars & 0x100)}


def _pe_findings(pe: dict, data: bytes, strs: list, out: list):
    funcs = {f.lower() for fs in pe["imports"].values() for f in fs}
    low_strs = " ".join(strs[:3000]).lower()
    for title, sev, tech, apis in API_GROUPS:
        hit = sorted(funcs & apis)
        if title.startswith("Shadow copy"):
            if "vssadmin" in low_strs or "shadowcopy" in low_strs or "win32_shadowcopy" in low_strs:
                _finding(out, "high", "Deletes or touches shadow copies (recovery)", "strings mention vssadmin / ShadowCopy", "T1490")
            continue
        need = 2 if sev != "low" and title not in ("Keylogging", "Credential access") else 1
        if title == "Process injection":
            need = 2 if not ({"writeprocessmemory", "createremotethread"} <= funcs or "ntunmapviewofsection" in funcs) else 1
        if len(hit) >= need:
            _finding(out, sev, f"Imports APIs for {title.lower()}", ", ".join(hit[:8]), tech)
    names = [s["name"].lower() for s in pe["sections"]]
    if any(n.startswith("upx") for n in names) or b"UPX!" in data[:4096]:
        _finding(out, "medium", "Packed with UPX", "section names " + ", ".join(names[:6]), "T1027.002")
    for s in pe["sections"]:
        if s["exec"] and s["write"]:
            _finding(out, "medium", "A section is writable and executable", f"{s['name']} (self-modifying or unpacking code)", "T1027.002")
        if s["entropy"] >= 7.2 and s["rsize"] > 4096:
            _finding(out, "medium", "High-entropy section (packed or encrypted)", f"{s['name']}: entropy {s['entropy']}", "T1027.002")
    known = {".text", ".data", ".rdata", ".rsrc", ".reloc", ".idata", ".edata", ".pdata", ".tls", ".bss", ".crt", "code",
             "data", ".didat", ".gfids", ".00cfg", ".ndata", ".textbss", ".xdata", "init", "page", ".sdata", ".orpc"}
    odd = [n for n in names if n not in known and not n.startswith((".debug", "upx", "/"))]
    if odd:
        _finding(out, "low", "Unusual section names", ", ".join(odd[:6]))
    if not pe["imports"] and not pe["dotnet"]:
        _finding(out, "medium", "No import table (resolves APIs at run time)", "", "T1027.007")
    elif len(funcs) <= 5 and not pe["dotnet"] and {"loadlibrarya", "getprocaddress"} & funcs:
        _finding(out, "medium", "Very few imports with LoadLibrary / GetProcAddress", ", ".join(sorted(funcs)), "T1027.007")
    if pe["tls"]:
        _finding(out, "low", "TLS callbacks (code that runs before the entry point)", "")
    if pe["overlay"] > 1024:
        _finding(out, "low" if pe["signed"] else "medium", "Data appended after the last section (overlay)",
                 f"{pe['overlay']} bytes", "T1027")
    if not pe["signed"]:
        _finding(out, "info", "Not Authenticode-signed", "")
    if pe["timestamp"]:
        y = int(pe["compiled"][:4]) if pe["compiled"] else 0
        if y and (y < 2000 or y > datetime.now(timezone.utc).year + 1):
            _finding(out, "low", "Compile time is forged", pe["compiled"], "T1070.006")
    if pe["dll"] and any(e.lower() in ("dllregisterserver", "dllinstall") for e in pe["exports"]):
        _finding(out, "low", "Exports DllRegisterServer (runs with regsvr32)", "", "T1218.010")
    if pe["dll"] and any(e.lower() in ("servicemain",) for e in pe["exports"]):
        _finding(out, "low", "Exports ServiceMain (a service DLL)", "", "T1543.003")
    if pe["subsystem"].startswith("native"):
        _finding(out, "medium", "Kernel driver", "Check it against the vulnerable driver list (LOLDrivers)", "T1068")


# ---------------------------------------------------------------------------------------------- ELF / Mach-O

def parse_elf(data: bytes) -> dict:
    cls = {1: "32-bit", 2: "64-bit"}.get(data[4], "?")
    end = "<" if data[5] == 1 else ">"
    etype, mach = struct.unpack_from(end + "HH", data, 16)
    interp = ""
    m = re.search(rb"/lib[^\x00]{0,60}ld-[^\x00]{1,40}", data[:8192])
    if m:
        interp = m.group().decode("latin-1")
    return {"class": cls, "type": {1: "relocatable", 2: "executable", 3: "shared object / PIE", 4: "core"}.get(etype, str(etype)),
            "machine": {3: "x86", 62: "x86-64", 40: "ARM", 183: "AArch64", 8: "MIPS", 20: "PowerPC", 243: "RISC-V"}.get(mach, str(mach)),
            "interpreter": interp, "static": not interp}


def parse_macho(data: bytes) -> dict:
    magic = data[:4]
    if magic == b"\xca\xfe\xba\xbe":
        return {"fat": True, "arches": struct.unpack_from(">I", data, 4)[0]}
    end = "<" if magic in (b"\xce\xfa\xed\xfe", b"\xcf\xfa\xed\xfe") else ">"
    cpu, _sub, ftype = struct.unpack_from(end + "iii", data, 4)
    return {"fat": False, "cpu": {7: "x86", 0x1000007: "x86-64", 12: "ARM", 0x100000c: "ARM64"}.get(cpu, str(cpu)),
            "type": {1: "object", 2: "executable", 6: "dylib", 8: "bundle"}.get(ftype, str(ftype))}


# ---------------------------------------------------------------------------------------------- documents

_AUTO = re.compile(rb"(AutoOpen|Auto_Open|Document_Open|DocumentOpen|Workbook_Open|Workbook_Activate|AutoExec|AutoClose|"
                   rb"Document_Close|Auto_Close|Workbook_BeforeClose|Presentation_?Open)", re.I)
_VBA_BAD = re.compile(rb"(Shell|WScript\.Shell|CreateObject|URLDownloadToFile|MSXML2\.XMLHTTP|ADODB\.Stream|Powershell|"
                      rb"CallByName|Environ|GetObject\(\"winmgmts|Lib \"kernel32|VirtualAlloc|RtlMoveMemory)", re.I)


def _office_vba(data: bytes, out: list, where: str):
    vba = b"_\x00V\x00B\x00A\x00_\x00P\x00R\x00O\x00J\x00E\x00C\x00T" in data or b"VBA" in data and b"A\x00t\x00t\x00r\x00i\x00b\x00u\x00t" in data \
        or b"Attribute VB_Name" in data or b"\x00Attribut\x00" in data
    if vba:
        _finding(out, "medium", f"Contains VBA macros ({where})", "", "T1059.005")
        autos = sorted({m.group().decode("latin-1") for m in _AUTO.finditer(data)})
        if autos:
            _finding(out, "high", "Macro runs automatically when the document opens or closes", ", ".join(autos[:6]), "T1204.002")
        bad = sorted({m.group().decode("latin-1") for m in _VBA_BAD.finditer(data)})
        if bad:
            _finding(out, "high", "Macro code calls shells, downloads or Windows APIs", ", ".join(bad[:8]), "T1059.005")
    if b"E\x00q\x00u\x00a\x00t\x00i\x00o\x00n\x00 \x003" in data or b"Equation.3" in data:
        _finding(out, "high", "Embedded Equation Editor object (CVE-2017-11882 family)", "", "T1203")
    if b"\x01\x00O\x00l\x00e\x001\x000\x00N\x00a\x00t\x00i\x00v\x00e" in data or b"Ole10Native" in data:
        _finding(out, "medium", "Embedded OLE package (a file hidden inside the document)", "", "T1027.009")


def analyze_ooxml(data: bytes, out: list, details: dict):
    z = zipfile.ZipFile(io.BytesIO(data))
    names = z.namelist()
    details["entries"] = names[:200]
    for n in names:
        ln = n.lower()
        if ln.endswith("vbaproject.bin"):
            _office_vba(z.read(n), out, n)
            _finding(out, "medium", "Macro-enabled document (vbaProject.bin)", n, "T1059.005")
        elif "/embeddings/" in ln:
            _finding(out, "medium", "Embedded object", n, "T1027.009")
        elif "/activex/" in ln:
            _finding(out, "medium", "ActiveX control", n, "T1559.001")
        if ln.endswith(".rels"):
            rel = z.read(n)[:200_000].decode("utf-8", "replace")
            for m in re.finditer(r'Target="([^"]+)"[^>]*TargetMode="External"|TargetMode="External"[^>]*Target="([^"]+)"', rel):
                tgt = m.group(1) or m.group(2)
                if re.search(r"attachedTemplate|oleObject|frame|subDocument", rel):
                    _finding(out, "high", "Loads a remote template or object (template injection)", tgt, "T1221")
                details.setdefault("external", []).append(tgt)
        if ln in ("word/document.xml", "xl/sharedstrings.xml") or ln.startswith("xl/worksheets/"):
            body = z.read(n)[:5_000_000]
            if re.search(rb"DDEAUTO|\bDDE\b", body):
                _finding(out, "high", "DDE field (runs a command when fields update)", n, "T1559.002")


def analyze_rtf(data: bytes, out: list):
    low = data[:20_000_000].lower()
    if b"\\objdata" in low or b"\\object" in low:
        _finding(out, "medium", "Embedded OLE object in RTF", "", "T1027.009")
    if b"\\objupdate" in low:
        _finding(out, "high", "Object set to update automatically (\\objupdate)", "", "T1203")
    if b"equation.3" in low or b"0002ce02-0000-0000-c000-000000000046" in low or b"02ce020000000000c000000000000046" in low:
        _finding(out, "high", "Equation Editor exploit pattern (CVE-2017-11882 family)", "", "T1203")
    if re.search(rb"[0-9a-f]{20000,}", low[:20_000_000]):
        _finding(out, "low", "Large hex-encoded blob", "", "T1027")


def analyze_pdf(data: bytes, out: list, details: dict):
    keys = {}
    for k in (b"/JavaScript", b"/JS", b"/OpenAction", b"/AA", b"/Launch", b"/EmbeddedFile", b"/URI", b"/AcroForm",
              b"/XFA", b"/ObjStm", b"/RichMedia", b"/SubmitForm", b"/GoToR", b"/Encrypt"):
        n = len(re.findall(re.escape(k) + rb"(?![A-Za-z])", data))
        if n:
            keys[k.decode()[1:]] = n
    details["pdf_keys"] = keys
    if keys.get("JavaScript") or keys.get("JS"):
        _finding(out, "high" if keys.get("OpenAction") or keys.get("AA") else "medium", "PDF contains JavaScript",
                 ", ".join(f"/{k} x{v}" for k, v in keys.items() if k in ("JavaScript", "JS", "OpenAction", "AA")), "T1059.007")
    if keys.get("Launch"):
        _finding(out, "high", "PDF launches a program (/Launch)", "", "T1204.002")
    if keys.get("EmbeddedFile"):
        _finding(out, "medium", "PDF carries an embedded file", "", "T1027.009")
    if keys.get("OpenAction") or keys.get("AA"):
        _finding(out, "low", "PDF runs an action when opened", "", "")
    if keys.get("XFA") or keys.get("RichMedia"):
        _finding(out, "low", "PDF uses XFA forms or rich media", "", "")
    uris = sorted({m.decode("latin-1", "replace") for m in re.findall(rb"/URI\s*\(([^)]{4,400})\)", data)})
    if uris:
        details["uris"] = uris[:100]
        _finding(out, "info", "Links in the PDF", ", ".join(uris[:5]), "T1566.002")


def analyze_lnk(data: bytes, strs: list, out: list, details: dict):
    joined = " ".join(strs)
    tgt = next((s for s in strs if re.search(r"\.(exe|dll|bat|cmd|ps1|vbs|js|hta|scr|msi)\b", s, re.I)), "")
    details["lnk_target"] = tgt
    hosts = re.findall(r"(powershell|pwsh|cmd\.exe|mshta|wscript|cscript|rundll32|regsvr32|msiexec|certutil|bitsadmin|curl)", joined, re.I)
    if hosts:
        _finding(out, "high", "Shortcut starts a shell or script host", ", ".join(sorted({h.lower() for h in hosts})), "T1204.002")
    if re.search(r"\s-(e|en|enc|enco|encodedcommand)\s", joined, re.I) or re.search(r"https?://", joined):
        _finding(out, "high", "Shortcut arguments download or decode a payload", "", "T1105")
    if len(data) > 64 * 1024:
        _finding(out, "medium", "Unusually large shortcut (payload appended)", f"{len(data)} bytes", "T1027")


# ---------------------------------------------------------------------------------------------- scripts

_SCRIPT_RULES = [
    (r"\b(iex|invoke-expression)\b", "high", "Runs a string as code (Invoke-Expression)", "T1059.001"),
    (r"(downloadstring|downloadfile|downloaddata|invoke-webrequest|\biwr\b|invoke-restmethod|net\.webclient|start-bitstransfer|bitsadmin\s+/transfer|certutil\s+-urlcache|msxml2\.(server)?xmlhttp|winhttp\.winhttprequest|urldownloadtofile)",
     "high", "Downloads from the internet", "T1105"),
    (r"(-enc(odedcommand)?\s+[a-z0-9+/=]{20,}|frombase64string)", "high", "Decodes or runs an encoded payload", "T1027"),
    (r"(-w(indowstyle)?\s+h(idden)?|-nop\b|-noprofile|-executionpolicy\s+bypass|-ep\s+bypass)", "medium", "Hidden or policy-bypassing PowerShell", "T1059.001"),
    (r"(wscript\.shell|shell\.application|\.run\s*\(|\.shellexecute|createobject\(\s*\"wscript)", "high", "Starts programs through a script host", "T1059.005"),
    (r"(activexobject|getobject\(\s*\"winmgmts|win32_process)", "medium", "Uses ActiveX or WMI", "T1047"),
    (r"(\beval\s*\(|new\s+function\s*\(|string\.fromcharcode|unescape\s*\()", "medium", "Builds code at run time (eval / char codes)", "T1027"),
    (r"(schtasks\s+/create|register-scheduledtask|new-scheduledtask)", "medium", "Creates a scheduled task", "T1053.005"),
    (r"(currentversion\\run|new-itemproperty.*\\run|reg\s+add\s+.*\\run)", "medium", "Writes an autostart Run key", "T1547.001"),
    (r"(set-mppreference|add-mppreference\s+-exclusion|disablerealtimemonitoring)", "high", "Weakens Microsoft Defender", "T1562.001"),
    (r"(vssadmin\s+delete|wmic\s+shadowcopy\s+delete|bcdedit\s+/set|wbadmin\s+delete)", "high", "Deletes backups or shadow copies", "T1490"),
    (r"(amsiutils|amsiinitfailed|amsiscanbuffer)", "high", "Bypasses AMSI", "T1562.001"),
    (r"(reflection\.assembly\]::load|\[system\.reflection\.assembly\]|add-type\s+-typedefinition)", "medium", "Loads .NET code in memory", "T1620"),
    (r"(mimikatz|sekurlsa|invoke-mimikatz|lsass)", "high", "Credential dumping words", "T1003.001"),
    (r"(curl|wget)\s+[^|;]*\|\s*(ba)?sh", "high", "Downloads and pipes to a shell", "T1059.004"),
    (r"(chmod\s+\+x|nohup\s|crontab\s)", "low", "Makes files executable or schedules jobs", "T1053.003"),
    (r"(base64\s+(-d|--decode)|\|\s*base64\s+-d)", "medium", "Decodes base64 on the command line", "T1140"),
    (r"(\^\w\^|%[a-z]{1,4}:~-?\d+,?\d*%)", "medium", "Command obfuscation (carets / variable slicing)", "T1027.010"),
]


def _decode_ps_enc(text: str) -> list[str]:
    out = []
    for m in re.finditer(r"-e(?:nc(?:odedcommand)?)?\s+([A-Za-z0-9+/=]{20,})", text, re.I):
        try:
            out.append(base64.b64decode(m.group(1) + "===")[:200_000].decode("utf-16-le", "replace"))
        except (binascii.Error, ValueError):
            continue
    for m in re.finditer(r"FromBase64String\(\s*['\"]([A-Za-z0-9+/=]{24,})['\"]", text, re.I):
        try:
            raw = base64.b64decode(m.group(1) + "===")[:200_000]
            txt = raw.decode("utf-16-le", "replace") if raw[1:2] == b"\x00" else raw.decode("utf-8", "replace")
            out.append(txt)
        except (binascii.Error, ValueError):
            continue
    return [re.sub(r"[^\x09\x0a\x0d\x20-\x7e]", ".", x)[:4000] for x in out[:10]]


def analyze_script(text: str, out: list, details: dict):
    low = text.lower()
    for rx, sev, title, tech in _SCRIPT_RULES:
        m = re.search(rx, low)
        if m:
            _finding(out, sev, title, m.group()[:120], tech)
    decoded = _decode_ps_enc(text)
    if decoded:
        details["decoded"] = decoded
        for d in decoded:
            for rx, sev, title, tech in _SCRIPT_RULES:
                m = re.search(rx, d.lower())
                if m:
                    _finding(out, sev, title + " (in the decoded payload)", m.group()[:120], tech)
    longest = max((len(w) for w in re.findall(r"[A-Za-z0-9+/=]{200,}", text)), default=0)
    if longest >= 1000:
        _finding(out, "medium", "Long base64 blob (embedded payload)", f"{longest} characters", "T1027")
    lines = text.splitlines() or [""]
    if max(len(x) for x in lines) > 5000:
        _finding(out, "low", "Very long lines (minified or obfuscated)", "", "T1027")


def analyze_html(text: str, out: list):
    low = text.lower()
    if ("atob(" in low or "base64" in low) and ("new blob" in low or "createobjecturl" in low) and ("download" in low or "msSaveOrOpenBlob".lower() in low):
        _finding(out, "high", "HTML smuggling (builds a file in the browser and downloads it)", "", "T1027.006")
    if re.search(r"<script[^>]*>[^<]{20000,}", low):
        _finding(out, "low", "Very large inline script", "", "T1027")
    if re.search(r"<form[^>]+action=[\"']https?://", low) and re.search(r"type=[\"']password", low):
        _finding(out, "high", "Credential form posting to another site (phishing page)", "", "T1566.002")
    if "<meta http-equiv=\"refresh\"" in low or "window.location" in low:
        _finding(out, "low", "Redirects the browser", "", "")


# ---------------------------------------------------------------------------------------------- archives

_EXEC_EXT = (".exe", ".dll", ".scr", ".com", ".pif", ".bat", ".cmd", ".ps1", ".vbs", ".vbe", ".js", ".jse", ".wsf",
             ".hta", ".lnk", ".msi", ".iso", ".img", ".vhd", ".vhdx", ".jar", ".cpl", ".url", ".chm", ".one", ".xll")


def analyze_zip(data: bytes, out: list, details: dict):
    try:
        z = zipfile.ZipFile(io.BytesIO(data))
    except zipfile.BadZipFile:
        _finding(out, "low", "Damaged ZIP archive", "")
        return
    infos = z.infolist()
    details["entries"] = [i.filename for i in infos[:300]]
    enc = [i.filename for i in infos if i.flag_bits & 0x1]
    if enc:
        _finding(out, "medium", "Password-protected entries (hides the payload from scanners)", ", ".join(enc[:5]), "T1027.013")
    ex = [i.filename for i in infos if i.filename.lower().endswith(_EXEC_EXT)]
    if ex:
        _finding(out, "high" if len(infos) <= 5 else "medium", "Executable or script inside the archive", ", ".join(ex[:6]), "T1204.002")
    dbl = [i.filename for i in infos if re.search(r"\.(pdf|docx?|xlsx?|jpe?g|png|txt|invoice)\s*\.(exe|scr|js|vbs|lnk|bat|cmd|hta)$", i.filename, re.I)]
    if dbl:
        _finding(out, "high", "Double file extension (a program posing as a document)", ", ".join(dbl[:5]), "T1036.007")
    total = sum(i.file_size for i in infos)
    if total > 200 * max(1, len(data)) and total > 500 * 1024 * 1024:
        _finding(out, "medium", "Zip bomb ratio", f"{total} bytes unpacked", "T1499")
    if not enc:
        for i in infos[:50]:
            if i.file_size <= 20 * 1024 * 1024 and i.filename.lower().endswith(_EXEC_EXT):
                try:
                    inner = z.read(i)
                except Exception:
                    continue
                sub = analyze(inner, i.filename, depth=1)
                for f in sub["static"]["findings"]:
                    if f["severity"] in ("high", "medium"):
                        _finding(out, f["severity"], f"{i.filename}: {f['title']}", f["detail"], f["technique"])
                details.setdefault("inner", []).append({"name": i.filename, "sha256": sub["sample"]["sha256"],
                                                       "type": sub["sample"]["type"], "score": sub["static"]["score"]})


# ---------------------------------------------------------------------------------------------- indicators in strings

_URL = re.compile(r"\b(?:https?|ftp)://[^\s\"'<>`]{4,300}", re.I)
_IP = re.compile(r"(?<![\d.])(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)(?![\d.])")
_DOMAIN = re.compile(r"\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:com|net|org|info|biz|ru|cn|top|xyz|io|cc|tk|pw|su|"
                     r"online|site|club|shop|live|icu|space|website|onion|me|co|us|uk|de|in|br|ir|kp|duckdns\.org|ddns\.net|"
                     r"workers\.dev|pages\.dev|ngrok\.io|ngrok-free\.app)\b", re.I)
_REG = re.compile(r"\b(?:HKEY_[A-Z_]+|HK(?:LM|CU|CR|U))\\[^\s\"'<>]{3,200}", re.I)
_PATH = re.compile(r"\b[A-Za-z]:\\[^\s\"'<>|*?]{3,200}|%[A-Za-z]+%\\[^\s\"'<>|*?]{2,200}")
_EMAIL = re.compile(r"\b[A-Za-z0-9._%+-]{2,64}@[A-Za-z0-9.-]{2,100}\.[A-Za-z]{2,10}\b")
_SUSP = [(r"\bcmd(\.exe)?\s+/c\b", "cmd /c", "T1059.003"), (r"\bpowershell\b", "powershell", "T1059.001"),
         (r"\bschtasks\b", "schtasks", "T1053.005"), (r"\bvssadmin\b", "vssadmin", "T1490"),
         (r"\bbcdedit\b", "bcdedit", "T1490"), (r"\bwevtutil\s+cl\b", "wevtutil cl", "T1070.001"),
         (r"\b(sbiedll|vmware|vboxservice|vboxtray|qemu-ga|wireshark|procmon|x64dbg|ollydbg)\b", "sandbox / analysis tool names", "T1497"),
         (r"\bnet\s+(user|group|localgroup)\b", "net user / group", "T1087"), (r"\bwhoami\b", "whoami", "T1033"),
         (r"\bmimikatz|sekurlsa\b", "mimikatz", "T1003.001"), (r"\b(bitcoin|monero|xmr|wallet\.dat|\.onion)\b", "crypto wallet / onion", "T1657"),
         (r"\b(your files (have been|are) encrypted|readme.*decrypt|ransom)\b", "ransom note text", "T1486"),
         (r"\b(login data|cookies\.sqlite|wallet\.dat|local state)\b", "browser / wallet theft paths", "T1555.003"),
         (r"\btelegram\.org/bot|api\.telegram\.org\b", "Telegram bot C2 / exfiltration", "T1102"),
         (r"\bdiscord(app)?\.com/api/webhooks\b", "Discord webhook exfiltration", "T1567"),
         (r"\bpastebin\.com/raw\b", "Pastebin raw (staging)", "T1102.001")]


def indicators(strs: list) -> dict:
    text = "\n".join(strs)
    urls = sorted(set(_URL.findall(text)))[:300]
    ips = sorted({ip for ip in _IP.findall(text) if not ip.startswith(("0.", "127.", "255.", "10.", "192.168.", "169.254.")) and
                  not ip.endswith(".0.0") and
                  not re.match(r"^(1|2|3|4|5|6)\.\d\.\d\.\d$", ip)})[:200]
    doms = sorted({d.lower() for d in _DOMAIN.findall(text) if not re.search(r"\.(dll|exe|sys)$", d.lower())})[:300]
    return {"urls": urls, "ips": ips, "domains": doms, "registry": sorted(set(_REG.findall(text)))[:200],
            "paths": sorted(set(_PATH.findall(text)))[:200], "emails": sorted(set(_EMAIL.findall(text)))[:50]}


# ---------------------------------------------------------------------------------------------- main

def analyze(data: bytes, name: str = "sample", depth: int = 0) -> dict:
    """A malware report record (without id / source) for `data`. The file is never run."""
    if len(data) > MAX_BYTES:
        raise ValueError("the file is larger than 200 MB")
    ftype = file_type(data, name)
    md5, sha1, sha256 = hashlib.md5(data).hexdigest(), hashlib.sha1(data).hexdigest(), hashlib.sha256(data).hexdigest()
    ent = _entropy_fast(data)
    strs = strings(data)
    findings, details = [], {}
    is_text = ftype in ("powershell", "vbscript", "jscript", "batch", "hta", "shell", "python", "html", "script", "text")
    text = data[:20_000_000].decode("utf-8", "replace") if is_text else ""
    if is_text and data[:2] in (b"\xff\xfe", b"\xfe\xff"):
        text = data[:20_000_000].decode("utf-16", "replace")
    try:
        if ftype == "pe":
            pe = parse_pe(data)
            details["pe"] = {k: v for k, v in pe.items() if k not in ("imports",)}
            details["imports"] = pe["imports"]
            _pe_findings(pe, data, strs, findings)
            if pe["dotnet"]:
                _finding(findings, "info", ".NET assembly", "decompile it (dnSpy, ILSpy) for the full logic", "")
        elif ftype == "elf":
            details["elf"] = parse_elf(data)
            if b"UPX!" in data[:4096] or b"UPX!" in data[-4096:]:
                _finding(findings, "medium", "Packed with UPX", "", "T1027.002")
        elif ftype == "macho":
            details["macho"] = parse_macho(data)
        elif ftype == "ole":
            _office_vba(data, findings, "OLE document")
            if b"E\x00n\x00c\x00r\x00y\x00p\x00t\x00e\x00d\x00P\x00a\x00c\x00k\x00a\x00g\x00e" in data:
                _finding(findings, "medium", "Password-encrypted Office document", "", "T1027.013")
        elif ftype == "ooxml":
            analyze_ooxml(data, findings, details)
        elif ftype == "rtf":
            analyze_rtf(data, findings)
        elif ftype == "pdf":
            analyze_pdf(data, findings, details)
        elif ftype == "lnk":
            analyze_lnk(data, strs, findings, details)
        elif ftype in ("zip", "jar", "apk") and depth == 0:
            analyze_zip(data, findings, details)
        elif ftype in ("iso", "vhd", "wim"):
            _finding(findings, "medium", "Disk image container (strips Mark-of-the-Web from what is inside)", TYPE_LABELS[ftype], "T1553.005")
        elif ftype in ("7z", "rar", "cab", "gzip"):
            _finding(findings, "info", "Archive: extract it in a sandbox and analyze what is inside", TYPE_LABELS[ftype], "")
        if ftype in ("powershell", "vbscript", "jscript", "batch", "hta", "shell", "python", "script"):
            analyze_script(text, findings, details)
            if ftype == "hta":
                _finding(findings, "medium", "HTML application (runs with mshta outside the browser sandbox)", "", "T1218.005")
        elif ftype == "html":
            analyze_html(text, findings)
            analyze_script(text, findings, details)
        elif ftype == "text":
            analyze_script(text, findings, details)
    except (struct.error, ValueError, IndexError, zipfile.BadZipFile, zlib.error) as exc:
        _finding(findings, "low", "The file's structure is damaged or unusual", str(exc)[:200])
    if ftype not in ("pe", "zip", "jar", "apk", "iso", "7z", "rar", "cab", "gzip") and ent >= 7.5 and len(data) > 4096 \
            and ftype not in ("pdf", "ooxml"):
        _finding(findings, "low", "High overall entropy (compressed or encrypted content)", f"entropy {ent}", "T1027")
    low_all = "\n".join(strs[:4000]).lower() + ("\n" + text.lower()[:2_000_000] if text else "")
    words = []
    for rx, label, tech in _SUSP:
        if re.search(rx, low_all):
            words.append(label)
            if tech in ("T1490", "T1486", "T1003.001", "T1070.001") and ftype not in ("text",):
                _finding(findings, "medium", f"Strings mention {label}", "", tech)
            elif tech == "T1497":
                _finding(findings, "low", "Checks for sandboxes or analysis tools", label, tech)
            elif tech in ("T1102", "T1567", "T1102.001"):
                _finding(findings, "medium", f"Uses {label}", "", tech)
    ind = indicators(strs + ([text] if text and len(text) < 2_000_000 else []) + list(details.get("decoded") or []))
    if ind["urls"] and ftype not in ("pdf", "html", "text"):
        _finding(findings, "low", "Embedded URLs", ", ".join(ind["urls"][:4]), "T1071.001")
    score = min(100, sum(SEV[f["severity"]] for f in findings))
    verdict = "Likely malicious" if score >= 60 else "Suspicious" if score >= 25 else "No strong signs (static only)"
    order = {"high": 0, "medium": 1, "low": 2, "info": 3}
    findings.sort(key=lambda f: order[f["severity"]])
    techs = []
    for f in findings:
        if f["technique"] and f["technique"] not in techs and f["severity"] != "info":
            techs.append(f["technique"])
    decoded_cmds = details.get("decoded") or []
    cmds = [s for s in strs if re.search(r"(cmd(\.exe)?\s+/c|powershell|mshta|rundll32|regsvr32|schtasks|wmic|certutil|bitsadmin)\s", s, re.I)][:30]
    iocs = [sha256, md5] + ind["urls"] + ind["ips"] + [d for d in ind["domains"] if not d.endswith(("microsoft.com", "windows.com", "w3.org", "xmlsoap.org", "openxmlformats.org", "adobe.com", "purl.org"))]
    for inner in details.get("inner") or []:
        iocs.append(inner["sha256"])
    if ftype == "pe" and details.get("pe"):
        typ = "Windows " + ("DLL" if details["pe"]["dll"] else "driver" if details["pe"]["subsystem"].startswith("native") else
                            "executable") + f" ({details['pe']['machine']}{', .NET' if details['pe']['dotnet'] else ''})"
    else:
        typ = TYPE_LABELS.get(ftype, ftype)
    static = {"file_type": ftype, "type_label": typ, "size": len(data), "entropy": ent, "score": score, "verdict": verdict,
              "findings": findings[:120], "strings_total": len(strs), "strings": _interesting(strs)[:400], "words": words,
              "indicators": ind, "decoded": decoded_cmds}
    for k in ("pe", "imports", "elf", "macho", "entries", "external", "pdf_keys", "uris", "lnk_target", "inner"):
        if k in details:
            static[k] = details[k]
    return {"kind": "static", "format": "Static analysis", "title": name[:200], "family": "", "aliases": [],
            "category": typ, "platforms": ["Windows"] if ftype in ("pe", "ole", "ooxml", "lnk", "powershell", "vbscript", "jscript", "batch", "hta") else
            ["Linux"] if ftype in ("elf", "shell") else ["macOS"] if ftype == "macho" else [],
            "summary": f"{typ}, {len(data)} bytes. Static score {score}/100: {verdict}. " +
                       (f"{len([f for f in findings if f['severity'] == 'high'])} high and "
                        f"{len([f for f in findings if f['severity'] == 'medium'])} medium findings." if findings else "Nothing suspicious found."),
            "listed": techs, "ioc_text": "\n".join(dict.fromkeys(i for i in iocs if i)), "actor_names": [],
            "published": "", "sample": {"name": name[:200], "type": typ, "md5": md5, "sha1": sha1, "sha256": sha256,
                                        "verdict": f"{verdict} ({score}/100)"},
            "behaviour": {"commands": (decoded_cmds + cmds)[:40], "registry": ind["registry"][:60], "files": ind["paths"][:60],
                          "pipes": [s for s in strs if s.lower().startswith("\\\\.\\pipe\\")][:10]},
            "static": static, "tags": [ftype]}


def _interesting(strs: list) -> list:
    """Strings worth a look first: indicators, commands, registry, paths, API names; then the rest."""
    rx = re.compile(r"(https?://|\\\\|HK(LM|CU|EY_)|[A-Za-z]:\\|%\w+%|cmd|powershell|\.exe|\.dll|\.ps1|\.vbs|http|"
                    r"Create|Virtual|Write|Reg[A-Z]|Internet|Crypt|Shell|Wow64|Process|Thread|\.onion|@)", re.I)
    first = [s for s in strs if rx.search(s)]
    rest = [s for s in strs if not rx.search(s) and len(s) >= 8]
    return first + rest
