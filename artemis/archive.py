"""Open password-protected archives that hold a malware sample, in memory, without writing the sample to disk.

ZIP with the classic ZipCrypto password (MalwareBazaar, VirusTotal and most sandboxes share samples as ZIP with the
password "infected") and WinZip AES-128/192/256 (7-Zip's "ZIP AES-256") are read with the standard library and the
small AES below. 7z and RAR need 7-Zip on this computer (7z.exe / 7z / 7za); they are unpacked into a temporary
folder that is deleted at once. Nothing inside is ever run."""
import hashlib
import hmac
import io
import os
import shutil
import struct
import subprocess
import tempfile
import zipfile
import zlib
from pathlib import Path

COMMON_PASSWORDS = ("infected", "malware", "virus", "infected!", "Infected")
MAX_FILES = 20
MAX_MEMBER = 200 * 1024 * 1024
MAX_TOTAL = 500 * 1024 * 1024


class PasswordError(ValueError):
    pass


# ---------------------------------------------------------------------------------------------- AES (encrypt only, for CTR)

def _xt(a):
    return ((a << 1) ^ 0x1B) & 0xFF if a & 0x80 else a << 1


def _sbox():
    inv, s = [0] * 256, [0] * 256
    p = q = 1
    while True:   # generate the S-box from the multiplicative inverse in GF(2^8)
        p = p ^ ((p << 1) & 0xFF) ^ (0x1B if p & 0x80 else 0)
        q ^= q << 1
        q ^= q << 2
        q ^= q << 4
        q &= 0xFF
        if q & 0x80:
            q ^= 0x09
        x = q ^ ((q << 1 | q >> 7) & 0xFF) ^ ((q << 2 | q >> 6) & 0xFF) ^ ((q << 3 | q >> 5) & 0xFF) ^ ((q << 4 | q >> 4) & 0xFF)
        s[p] = x ^ 0x63
        if p == 1:
            break
    s[0] = 0x63
    return s


_S = _sbox()
_T = []
for _i in range(256):
    _s = _S[_i]
    _t = (_xt(_s) << 24) | (_s << 16) | (_s << 8) | (_xt(_s) ^ _s)
    _T.append(_t)
_T1 = [((t >> 8) | (t << 24)) & 0xFFFFFFFF for t in _T]
_T2 = [((t >> 16) | (t << 16)) & 0xFFFFFFFF for t in _T]
_T3 = [((t >> 24) | (t << 8)) & 0xFFFFFFFF for t in _T]


def _expand(key: bytes) -> list:
    nk = len(key) // 4
    nr = nk + 6
    w = list(struct.unpack(">%dI" % nk, key))
    rcon = 1
    for i in range(nk, 4 * (nr + 1)):
        t = w[i - 1]
        if i % nk == 0:
            t = ((t << 8) | (t >> 24)) & 0xFFFFFFFF
            t = (_S[t >> 24] << 24) | (_S[(t >> 16) & 0xFF] << 16) | (_S[(t >> 8) & 0xFF] << 8) | _S[t & 0xFF]
            t ^= rcon << 24
            rcon = _xt(rcon)
        elif nk > 6 and i % nk == 4:
            t = (_S[t >> 24] << 24) | (_S[(t >> 16) & 0xFF] << 16) | (_S[(t >> 8) & 0xFF] << 8) | _S[t & 0xFF]
        w.append(w[i - nk] ^ t)
    return w


def _encrypt_block(w: list, block: bytes) -> bytes:
    nr = len(w) // 4 - 1
    s0, s1, s2, s3 = struct.unpack(">4I", block)
    s0 ^= w[0]; s1 ^= w[1]; s2 ^= w[2]; s3 ^= w[3]
    T0, T1, T2, T3, S = _T, _T1, _T2, _T3, _S
    for r in range(1, nr):
        k = 4 * r
        t0 = T0[s0 >> 24] ^ T1[(s1 >> 16) & 255] ^ T2[(s2 >> 8) & 255] ^ T3[s3 & 255] ^ w[k]
        t1 = T0[s1 >> 24] ^ T1[(s2 >> 16) & 255] ^ T2[(s3 >> 8) & 255] ^ T3[s0 & 255] ^ w[k + 1]
        t2 = T0[s2 >> 24] ^ T1[(s3 >> 16) & 255] ^ T2[(s0 >> 8) & 255] ^ T3[s1 & 255] ^ w[k + 2]
        t3 = T0[s3 >> 24] ^ T1[(s0 >> 16) & 255] ^ T2[(s1 >> 8) & 255] ^ T3[s2 & 255] ^ w[k + 3]
        s0, s1, s2, s3 = t0, t1, t2, t3
    k = 4 * nr
    o = []
    for a, b, c, d, kk in ((s0, s1, s2, s3, w[k]), (s1, s2, s3, s0, w[k + 1]), (s2, s3, s0, s1, w[k + 2]), (s3, s0, s1, s2, w[k + 3])):
        o.append(((S[a >> 24] << 24) | (S[(b >> 16) & 255] << 16) | (S[(c >> 8) & 255] << 8) | S[d & 255]) ^ kk)
    return struct.pack(">4I", *o)


def _ctr_winzip(key: bytes, data: bytes) -> bytes:
    """WinZip AE-x: AES-CTR with a little-endian counter starting at 1."""
    w = _expand(key)
    out = bytearray(len(data))
    n = 1
    for off in range(0, len(data), 16):
        ks = _encrypt_block(w, struct.pack("<QQ", n, 0))
        chunk = data[off:off + 16]
        out[off:off + len(chunk)] = bytes(a ^ b for a, b in zip(chunk, ks))
        n += 1
    return bytes(out)


# ---------------------------------------------------------------------------------------------- ZIP

def _aes_info(zi: zipfile.ZipInfo):
    ex = zi.extra
    i = 0
    while i + 4 <= len(ex):
        hid, size = struct.unpack_from("<HH", ex, i)
        if hid == 0x9901 and size >= 7:
            _ver, _vendor, strength, method = struct.unpack_from("<H2sBH", ex, i + 4)
            return strength, method
        i += 4 + size
    return None


def _read_aes(z: zipfile.ZipFile, raw: bytes, zi: zipfile.ZipInfo, pw: bytes) -> bytes:
    strength, method = _aes_info(zi)
    klen = {1: 16, 2: 24, 3: 32}[strength]
    slen = klen // 2
    # the local header is followed by the encrypted data: salt, 2-byte verifier, data, 10-byte MAC
    off = zi.header_offset
    n, m = struct.unpack_from("<HH", raw, off + 26)
    start = off + 30 + n + m
    body = raw[start:start + zi.compress_size]
    salt, ver, enc, mac = body[:slen], body[slen:slen + 2], body[slen + 2:-10], body[-10:]
    dk = hashlib.pbkdf2_hmac("sha1", pw, salt, 1000, 2 * klen + 2)
    if dk[-2:] != ver:
        raise PasswordError("wrong password")
    if hmac.new(dk[klen:2 * klen], enc, hashlib.sha1).digest()[:10] != mac:
        raise ValueError(f"{zi.filename}: the archive is damaged (authentication code does not match)")
    plain = _ctr_winzip(dk[:klen], enc)
    if method == 0:
        return plain
    if method == 8:
        d = zlib.decompressobj(-15)
        out = d.decompress(plain, MAX_MEMBER + 1)
        if len(out) > MAX_MEMBER:
            raise ValueError(f"{zi.filename} unpacks to more than 200 MB")
        return out
    raise ValueError(f"{zi.filename}: compression method {method} inside AES is not supported (use 7-Zip)")


def _zip_members(data: bytes, passwords) -> tuple[list, str]:
    z = zipfile.ZipFile(io.BytesIO(data))
    infos = [i for i in z.infolist() if not i.is_dir()]
    if sum(i.file_size for i in infos) > MAX_TOTAL:
        raise ValueError("the archive unpacks to more than 500 MB")
    encrypted = any(i.flag_bits & 1 for i in infos)
    tries = list(passwords) if encrypted else [""]
    last = None
    for pw in tries:
        try:
            out = []
            for zi in infos[:MAX_FILES]:
                if zi.file_size > MAX_MEMBER:
                    raise ValueError(f"{zi.filename} is larger than 200 MB")
                if zi.flag_bits & 1 and _aes_info(zi):
                    out.append((zi.filename, _read_aes(z, data, zi, pw.encode("utf-8"))))
                else:
                    try:
                        out.append((zi.filename, z.read(zi, pwd=pw.encode("utf-8") if zi.flag_bits & 1 else None)))
                    except RuntimeError as exc:   # "Bad password for file"
                        raise PasswordError("wrong password") from exc
                    except zlib.error as exc:      # a wrong ZipCrypto password can pass the 1-byte check
                        raise PasswordError("wrong password") from exc
            return out, (pw if encrypted else "")
        except PasswordError as exc:
            last = exc
            continue
    raise PasswordError("none of the passwords opened the archive" if last else "the archive could not be read")


# ---------------------------------------------------------------------------------------------- 7z / RAR through 7-Zip

def seven_zip() -> str:
    for name in ("7z", "7za", "7zz"):
        p = shutil.which(name)
        if p:
            return p
    for p in (r"C:\Program Files\7-Zip\7z.exe", r"C:\Program Files (x86)\7-Zip\7z.exe"):
        if os.path.isfile(p):
            return p
    return ""


def _seven_members(data: bytes, suffix: str, passwords, runner=None) -> tuple[list, str]:
    exe = seven_zip()
    if not exe and runner is None:
        raise ValueError("7z and RAR archives need 7-Zip installed (https://www.7-zip.org); ZIP works without it")
    run = runner or subprocess.run
    with tempfile.TemporaryDirectory(prefix="artemis-") as d:
        src = Path(d) / ("sample" + suffix)
        src.write_bytes(data)
        last = ""
        for pw in passwords:
            out_dir = Path(d) / "out"
            shutil.rmtree(out_dir, ignore_errors=True)
            out_dir.mkdir()
            res = run([exe or "7z", "x", "-y", f"-p{pw}", f"-o{out_dir}", str(src)], capture_output=True, timeout=120,
                      creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
            files = [f for f in sorted(out_dir.rglob("*")) if f.is_file()]
            if res.returncode == 0 and files:
                if sum(f.stat().st_size for f in files) > MAX_TOTAL:
                    raise ValueError("the archive unpacks to more than 500 MB")
                return [(f.relative_to(out_dir).as_posix(), f.read_bytes()) for f in files[:MAX_FILES]
                        if f.stat().st_size <= MAX_MEMBER], pw
            last = (res.stderr or b"").decode("utf-8", "replace")
        raise PasswordError("none of the passwords opened the archive" + (": " + last.strip().splitlines()[-1] if last.strip() else ""))


def open_archive(data: bytes, name: str, password: str = "", runner=None) -> dict:
    """{"members": [(name, bytes)], "password": the one that worked, "format": ...}. Tries `password` first, then the
    usual sample-sharing passwords."""
    tries = [p for p in ([password] if password else []) + list(COMMON_PASSWORDS)]
    tries = list(dict.fromkeys(tries))
    low = name.lower()
    if data[:4] == b"PK\x03\x04":
        members, used = _zip_members(data, tries)
        fmt = "ZIP"
    elif data[:6] == b"7z\xbc\xaf\x27\x1c":
        members, used = _seven_members(data, ".7z", tries, runner)
        fmt = "7z"
    elif data[:4] == b"Rar!":
        members, used = _seven_members(data, ".rar", tries, runner)
        fmt = "RAR"
    else:
        raise ValueError(f"{Path(name).name} is not a ZIP, 7z or RAR archive" + (" (by its content)" if low.endswith((".zip", ".7z", ".rar")) else ""))
    if not members:
        raise ValueError("the archive is empty")
    return {"members": members, "password": used, "format": fmt}
