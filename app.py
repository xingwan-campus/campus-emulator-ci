#!/usr/bin/env python3
# 校园服务教务/一卡通代理服务（纯标准库，Solare Python 容器直接跑）
# 教务：服务器端青果 CAS 登录（形态见 ../KINGO-INVESTIGATION.md），
#       验证码下发 App 回填；密码只在请求内存里用，绝不落盘/记日志，
#       只存 ChaCha20+HMAC 加密后的登录态 cookie。
# 一卡通：直连新开普 Synjones berserker 平台（形态见 ../NONGBAO-REVERSE.md），
#       RSA PKCS#1 v1.5 加密密码 OAuth，公钥走平台接口取，不含任何抄来的密钥。
# 失败一律回显服务端原文（脱敏截断）+ 落点步骤，不猜不吞。
import base64, hashlib, hmac, http.client, json, os, re, secrets, socket, ssl, struct, threading, time
import urllib.request, urllib.parse, urllib.error
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from html.parser import HTMLParser

PORT = int(os.environ.get("PORT", "26050"))
KINGO_BASE = os.environ.get("KINGO_BASE", "https://jw.henau.edu.cn")
CARD_BASE = os.environ.get("CARD_BASE", "https://yktwx.henau.edu.cn")
DATA_DIR = os.environ.get("DATA_DIR", os.path.join(os.path.dirname(os.path.abspath(__file__)), "data"))
UA = ("Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 "
      "(KHTML, like Gecko) Chrome/126.0 Mobile Safari/537.36")

# ------------------------------------------------------------------ DES
IP=[58, 50, 42, 34, 26, 18, 10, 2, 60, 52, 44, 36, 28, 20, 12, 4, 62, 54, 46, 38, 30, 22, 14, 6, 64, 56, 48, 40, 32, 24, 16, 8, 57, 49, 41, 33, 25, 17, 9, 1, 59, 51, 43, 35, 27, 19, 11, 3, 61, 53, 45, 37, 29, 21, 13, 5, 63, 55, 47, 39, 31, 23, 15, 7]
FP=[40, 8, 48, 16, 56, 24, 64, 32, 39, 7, 47, 15, 55, 23, 63, 31, 38, 6, 46, 14, 54, 22, 62, 30, 37, 5, 45, 13, 53, 21, 61, 29, 36, 4, 44, 12, 52, 20, 60, 28, 35, 3, 43, 11, 51, 19, 59, 27, 34, 2, 42, 10, 50, 18, 58, 26, 33, 1, 41, 9, 49, 17, 57, 25]
E=[32, 1, 2, 3, 4, 5, 4, 5, 6, 7, 8, 9, 8, 9, 10, 11, 12, 13, 12, 13, 14, 15, 16, 17, 16, 17, 18, 19, 20, 21, 20, 21, 22, 23, 24, 25, 24, 25, 26, 27, 28, 29, 28, 29, 30, 31, 32, 1]
P=[16, 7, 20, 21, 29, 12, 28, 17, 1, 15, 23, 26, 5, 18, 31, 10, 2, 8, 24, 14, 32, 27, 3, 9, 19, 13, 30, 6, 22, 11, 4, 25]
PC1=[57, 49, 41, 33, 25, 17, 9, 1, 58, 50, 42, 34, 26, 18, 10, 2, 59, 51, 43, 35, 27, 19, 11, 3, 60, 52, 44, 36, 63, 55, 47, 39, 31, 23, 15, 7, 62, 54, 46, 38, 30, 22, 14, 6, 61, 53, 45, 37, 29, 21, 13, 5, 28, 20, 12, 4]
PC2=[14, 17, 11, 24, 1, 5, 3, 28, 15, 6, 21, 10, 23, 19, 12, 4, 26, 8, 16, 7, 27, 20, 13, 2, 41, 52, 31, 37, 47, 55, 30, 40, 51, 45, 33, 48, 44, 49, 39, 56, 34, 53, 46, 42, 50, 36, 29, 32]
SHIFTS=[1, 1, 2, 2, 2, 2, 2, 2, 1, 2, 2, 2, 2, 2, 2, 1]
SBOX=[14, 4, 13, 1, 2, 15, 11, 8, 3, 10, 6, 12, 5, 9, 0, 7, 0, 15, 7, 4, 14, 2, 13, 1, 10, 6, 12, 11, 9, 5, 3, 8, 4, 1, 14, 8, 13, 6, 2, 11, 15, 12, 9, 7, 3, 10, 5, 0, 15, 12, 8, 2, 4, 9, 1, 7, 5, 11, 3, 14, 10, 0, 6, 13, 15, 1, 8, 14, 6, 11, 3, 4, 9, 7, 2, 13, 12, 0, 5, 10, 3, 13, 4, 7, 15, 2, 8, 14, 12, 0, 1, 10, 6, 9, 11, 5, 0, 14, 7, 11, 10, 4, 13, 1, 5, 8, 12, 6, 9, 3, 2, 15, 13, 8, 10, 1, 3, 15, 4, 2, 11, 6, 7, 12, 0, 5, 14, 9, 10, 0, 9, 14, 6, 3, 15, 5, 1, 13, 12, 7, 11, 4, 2, 8, 13, 7, 0, 9, 3, 4, 6, 10, 2, 8, 5, 14, 12, 11, 15, 1, 13, 6, 4, 9, 8, 15, 3, 0, 11, 1, 2, 12, 5, 10, 14, 7, 1, 10, 13, 0, 6, 9, 8, 7, 4, 15, 14, 3, 11, 5, 2, 12, 7, 13, 14, 3, 0, 6, 9, 10, 1, 2, 8, 5, 11, 12, 4, 15, 13, 8, 11, 5, 6, 15, 0, 3, 4, 7, 2, 12, 1, 10, 14, 9, 10, 6, 9, 0, 12, 11, 7, 13, 15, 1, 3, 14, 5, 2, 8, 4, 3, 15, 0, 6, 10, 1, 13, 8, 9, 4, 5, 11, 12, 7, 2, 14, 2, 12, 4, 1, 7, 10, 11, 6, 8, 5, 3, 15, 13, 0, 14, 9, 14, 11, 2, 12, 4, 7, 13, 1, 5, 0, 15, 10, 3, 9, 8, 6, 4, 2, 1, 11, 10, 13, 7, 8, 15, 9, 12, 5, 6, 3, 0, 14, 11, 8, 12, 7, 1, 14, 2, 13, 6, 15, 0, 9, 10, 4, 5, 3, 12, 1, 10, 15, 9, 2, 6, 8, 0, 13, 3, 4, 14, 7, 5, 11, 10, 15, 4, 2, 7, 12, 9, 5, 6, 1, 13, 14, 0, 11, 3, 8, 9, 14, 15, 5, 2, 8, 12, 3, 7, 0, 4, 10, 1, 13, 11, 6, 4, 3, 2, 12, 9, 5, 15, 10, 11, 14, 1, 7, 6, 0, 8, 13, 4, 11, 2, 14, 15, 0, 8, 13, 3, 12, 9, 7, 5, 10, 6, 1, 13, 0, 11, 7, 4, 9, 1, 10, 14, 3, 5, 12, 2, 15, 8, 6, 1, 4, 11, 13, 12, 3, 7, 14, 10, 15, 6, 8, 0, 5, 9, 2, 6, 11, 13, 8, 1, 4, 10, 7, 9, 5, 0, 15, 14, 2, 3, 12, 13, 2, 8, 4, 6, 15, 11, 1, 10, 9, 3, 14, 5, 0, 12, 7, 1, 15, 13, 8, 10, 3, 7, 4, 12, 5, 6, 11, 0, 14, 9, 2, 7, 11, 4, 1, 9, 12, 14, 2, 0, 6, 10, 13, 15, 3, 5, 8, 2, 1, 14, 7, 4, 10, 8, 13, 15, 12, 9, 0, 3, 5, 6, 11]

def _permute(x, table, n):
    r = 0
    for i, p in enumerate(table):
        r |= ((x >> (n - p)) & 1) << (len(table) - 1 - i)
    return r

def _des_block(block, key, encrypt=True):
    k = _permute(key, PC1, 64); c, d = k >> 28, k & 0xFFFFFFF; subs = []
    for s in SHIFTS:
        c = ((c << s) | (c >> (28 - s))) & 0xFFFFFFF
        d = ((d << s) | (d >> (28 - s))) & 0xFFFFFFF
        subs.append(_permute((c << 28) | d, PC2, 56))
    if not encrypt: subs = subs[::-1]
    x = _permute(block, IP, 64); l, r = x >> 32, x & 0xFFFFFFFF
    for sk in subs:
        e = _permute(r, E, 32) ^ sk; out = 0
        for i in range(8):
            chunk = (e >> (42 - 6 * i)) & 0x3F
            row = ((chunk >> 4) & 2) | (chunk & 1); col = (chunk >> 1) & 0xF
            out = (out << 4) | SBOX[i * 64 + row * 16 + col]
        l, r = r, l ^ _permute(out, P, 32)
    return _permute((r << 32) | l, FP, 64)

def _pack4(s, start):
    block = 0
    for i in range(4):
        code = ord(s[start + i]) if start + i < len(s) else 0
        block = (block << 16) | code
    return block

def str_enc(data, key):
    if not data: return ""
    keys = [_pack4(key, i) for i in range(0, len(key), 4)]
    out = []
    for i in range(0, len(data), 4):
        block = _pack4(data, i)
        for k in keys: block = _des_block(block, k, True)
        out.append("%016X" % block)
    return "".join(out)

def md5hex(s): return hashlib.md5(s.encode()).hexdigest()

def password_expression(pw):
    r = 0
    for ch in pw:
        r |= 8 if ch.isdigit() else 4 if ch.islower() else 2 if ch.isupper() else 1
    return r

def build_plain(username, password, session_id, captcha=""):
    rand = captcha.strip().lower()
    ph = md5hex(md5hex(password) + md5hex(rand))
    ue = base64.b64encode(f"{username};;{session_id}".encode()).decode()
    policy = "0" if len(password) < 6 or password == username else "1"
    userzh = "1" if username.lower() in password.lower() else "0"
    return (f"_u{rand}={ue}&_p{rand}={ph}&randnumber={rand}"
            f"&isPasswordPolicy={policy}&txt_mm_expression={password_expression(password)}"
            f"&txt_mm_length={len(password)}&txt_mm_userzh={userzh}"
            f"&hid_flag={'1' if not rand else ''}&hidlag=1&hid_dxyzm=")

# ------------------------------------------------- 加密存储 / JWT
def _secret(name):
    os.makedirs(DATA_DIR, exist_ok=True)
    path = os.path.join(DATA_DIR, name)
    env = os.environ.get(name.upper())
    if env: return env.encode()
    if os.path.exists(path): return open(path, "rb").read().strip()
    val = secrets.token_hex(32).encode()
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    os.write(fd, val); os.close(fd)
    return val

JWT_SECRET = _secret("jwt_secret")
STORE_KEY = hashlib.sha256(_secret("store_secret")).digest()

def _chacha20(key, nonce, data):
    def qr(x, a, b, c, d):
        x[a] = (x[a] + x[b]) & 0xFFFFFFFF; x[d] ^= x[a]; x[d] = ((x[d] << 16) | (x[d] >> 16)) & 0xFFFFFFFF
        x[c] = (x[c] + x[d]) & 0xFFFFFFFF; x[b] ^= x[c]; x[b] = ((x[b] << 12) | (x[b] >> 20)) & 0xFFFFFFFF
        x[a] = (x[a] + x[b]) & 0xFFFFFFFF; x[d] ^= x[a]; x[d] = ((x[d] << 8) | (x[d] >> 24)) & 0xFFFFFFFF
        x[c] = (x[c] + x[d]) & 0xFFFFFFFF; x[b] ^= x[c]; x[b] = ((x[b] << 7) | (x[b] >> 25)) & 0xFFFFFFFF
    consts = [0x61707865, 0x3320646E, 0x79622D32, 0x6B206574]
    kw = [int.from_bytes(key[i:i+4], "little") for i in range(0, 32, 4)]
    nw = [int.from_bytes(nonce[i:i+4], "little") for i in range(0, 12, 4)]
    out = bytearray(); counter = 0
    for off in range(0, len(data), 64):
        state = consts + kw + [counter] + nw; work = state[:]
        for _ in range(10):
            qr(work,0,4,8,12); qr(work,1,5,9,13); qr(work,2,6,10,14); qr(work,3,7,11,15)
            qr(work,0,5,10,15); qr(work,1,6,11,12); qr(work,2,7,8,13); qr(work,3,4,9,14)
        block = b"".join(((work[i] + state[i]) & 0xFFFFFFFF).to_bytes(4, "little") for i in range(16))
        chunk = data[off:off+64]
        out += bytes(a ^ b for a, b in zip(chunk, block)); counter += 1
    return bytes(out)

def encrypt_blob(plain: bytes) -> str:
    nonce = secrets.token_bytes(12)
    ct = _chacha20(STORE_KEY, nonce, plain)
    tag = hmac.new(STORE_KEY, nonce + ct, hashlib.sha256).digest()
    return base64.b64encode(nonce + tag + ct).decode()

def decrypt_blob(blob: str) -> bytes:
    raw = base64.b64decode(blob); nonce, tag, ct = raw[:12], raw[12:44], raw[44:]
    if not hmac.compare_digest(tag, hmac.new(STORE_KEY, nonce + ct, hashlib.sha256).digest()):
        raise ValueError("store blob tampered")
    return _chacha20(STORE_KEY, nonce, ct)

_store_lock = threading.Lock()
def store_path(kind, username):
    h = hashlib.sha256(f"{kind}:{username}".encode()).hexdigest()
    return os.path.join(DATA_DIR, f"{kind}-{h}.enc")

def store_save(kind, username, obj):
    with _store_lock:
        os.makedirs(DATA_DIR, exist_ok=True)
        p = store_path(kind, username)
        fd = os.open(p + ".tmp", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        os.write(fd, encrypt_blob(json.dumps(obj).encode()).encode()); os.close(fd)
        os.replace(p + ".tmp", p)

def store_load(kind, username):
    try:
        return json.loads(decrypt_blob(open(store_path(kind, username)).read()))
    except Exception:
        return None

def store_delete(kind, username):
    try: os.remove(store_path(kind, username))
    except OSError: pass

def _b64u(b): return base64.urlsafe_b64encode(b).rstrip(b"=").decode()
def jwt_issue(username, kind, ttl=7 * 86400):
    head = _b64u(json.dumps({"alg": "HS256", "typ": "JWT"}).encode())
    body = _b64u(json.dumps({"sub": username, "kind": kind,
                              "exp": int(time.time()) + ttl}).encode())
    sig = _b64u(hmac.new(JWT_SECRET, f"{head}.{body}".encode(), hashlib.sha256).digest())
    return f"{head}.{body}.{sig}"

def jwt_verify(token, kind):
    try:
        head, body, sig = token.split(".")
        expect = _b64u(hmac.new(JWT_SECRET, f"{head}.{body}".encode(), hashlib.sha256).digest())
        if not hmac.compare_digest(sig, expect): return None
        payload = json.loads(base64.urlsafe_b64decode(body + "=" * (-len(body) % 4)))
        if payload.get("kind") != kind or payload.get("exp", 0) < time.time(): return None
        return payload["sub"]
    except Exception:
        return None


# ------------------------------------------------------------ DNS 兜底
# Solare 容器内系统 DNS 解析不了 henau 域名（Temporary failure in name
# resolution）。解析顺序：系统 DNS -> 公共 DNS 的 UDP 53 直查 ->
# DoH（IP 字面量端点 1.1.1.1 / 8.8.8.8，证书含 IP SAN）。
# 拿到 IP 后直连 IP，TLS SNI 与证书校验仍用原域名，Host 头用原域名。
_DNS_CACHE = {}
_DNS_LOCK = threading.Lock()
_UDP_DNS = ["223.5.5.5", "114.114.114.114", "8.8.8.8"]
_DOH = [("223.5.5.5", "/resolve", "dns.alidns.com"),
        ("223.6.6.6", "/resolve", "dns.alidns.com"),
        ("1.1.1.1", "/dns-query", "1.1.1.1"), ("8.8.8.8", "/resolve", "8.8.8.8")]
# 学校权威 DNS 对境外解析不友好（Cloudflare DoH SERVFAIL、容器内 DoH
# 返回无 Answer），已知域名硬编码兜底 IP（2026-12-13 阿里 DoH 实测，
# jw 与 yktwx 同 IP 202.196.80.216）；全部解析失败时用它。
_FALLBACK_IPS = {"jw.henau.edu.cn": ["202.196.80.216"],
                 "yktwx.henau.edu.cn": ["202.196.80.216"]}

def _dns_udp(host, server, timeout=4):
    tid = secrets.randbelow(65536)
    qname = b"".join(bytes([len(x)]) + x.encode() for x in host.split(".")) + b"\x00"
    packet = struct.pack(">HHHHHH", tid, 0x0100, 1, 0, 0, 0) + qname + struct.pack(">HH", 1, 1)
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(timeout)
    try:
        sock.sendto(packet, (server, 53))
        data, _ = sock.recvfrom(4096)
    finally:
        sock.close()
    if len(data) < 12 or struct.unpack(">H", data[:2])[0] != tid:
        raise OSError("dns udp bad reply")
    qd, an = struct.unpack(">HH", data[4:8])
    off = 12
    def skip_name(o):
        while True:
            ln = data[o]
            if ln == 0: return o + 1
            if ln & 0xC0 == 0xC0: return o + 2
            o += ln + 1
    for _ in range(qd):
        off = skip_name(off) + 4
    ips = []
    for _ in range(an):
        off = skip_name(off)
        rtype, _cls, _ttl, rdlen = struct.unpack(">HHIH", data[off:off+10])
        off += 10
        if rtype == 1 and rdlen == 4:
            ips.append(socket.inet_ntoa(data[off:off+4]))
        off += rdlen
    if not ips: raise OSError("dns udp no A record")
    return ips

def _dns_doh(host, server, path, sni=None, timeout=6):
    ctx = ssl.create_default_context()
    raw = socket.create_connection((server, 443), timeout=timeout)
    try:
        tls = ctx.wrap_socket(raw, server_hostname=sni or server)
        conn = http.client.HTTPConnection(server, 443, timeout=timeout)
        conn.sock = tls
        q = urllib.parse.urlencode({"name": host, "type": "A"})
        conn.request("GET", f"{path}?{q}",
                     headers={"Host": sni or server, "Accept": "application/dns-json"})
        resp = conn.getresponse(); body = resp.read()
        if resp.status != 200: raise OSError(f"doh http {resp.status}")
    finally:
        raw.close()
    ips = [a["data"] for a in json.loads(body).get("Answer", []) if a.get("type") == 1]
    if not ips: raise OSError("doh no A record")
    return ips

def resolve_host(host, use_system=True):
    """返回 IPv4 列表；host 本身是 IP 时原样返回。结果缓存 10 分钟。"""
    try:
        socket.inet_aton(host); return [host]
    except OSError:
        pass
    now = time.time()
    with _DNS_LOCK:
        hit = _DNS_CACHE.get(host)
        if hit and hit[0] > now: return hit[1]
    errors = []
    if use_system:
        try:
            ips = sorted({a[4][0] for a in socket.getaddrinfo(host, 443, socket.AF_INET)})
            if ips:
                with _DNS_LOCK: _DNS_CACHE[host] = (now + 600, ips)
                return ips
        except Exception as e:
            errors.append(f"system:{e}")
    for server in _UDP_DNS:
        try:
            ips = _dns_udp(host, server)
            with _DNS_LOCK: _DNS_CACHE[host] = (now + 600, ips)
            return ips
        except Exception as e:
            errors.append(f"udp{server}:{e}")
    for server, path, sni in _DOH:
        try:
            ips = _dns_doh(host, server, path, sni)
            with _DNS_LOCK: _DNS_CACHE[host] = (now + 600, ips)
            return ips
        except Exception as e:
            errors.append(f"doh{server}:{e}")
    if host in _FALLBACK_IPS:
        ips = _FALLBACK_IPS[host]
        with _DNS_LOCK: _DNS_CACHE[host] = (now + 600, ips)
        return ips
    raise OSError(f"DNS 解析失败 {host}: " + "; ".join(errors))

def _fetch(url, method, headers, data, timeout):
    """直连解析 IP 的 HTTP(S) 请求：SNI/证书/Host 全部用原域名。"""
    u = urllib.parse.urlparse(url)
    host = u.hostname; port = u.port or (443 if u.scheme == "https" else 80)
    path = u.path or "/"
    if u.query: path += "?" + u.query
    last = None
    for ip in resolve_host(host):
        try:
            raw = socket.create_connection((ip, port), timeout=timeout)
            try:
                if u.scheme == "https":
                    ctx = ssl.create_default_context()
                    sock = ctx.wrap_socket(raw, server_hostname=host)
                else:
                    sock = raw
                conn = http.client.HTTPConnection(host, port, timeout=timeout)
                conn.sock = sock
                hdrs = dict(headers)
                hdrs.setdefault("Host", host if port in (80, 443) else f"{host}:{port}")
                hdrs.setdefault("Accept-Encoding", "identity")
                conn.request(method, path, body=data, headers=hdrs)
                resp = conn.getresponse()
                return resp.status, resp.msg, resp.read()
            finally:
                raw.close()
        except Exception as e:
            last = e
    raise last if last else OSError(f"connect failed {host}")

# ------------------------------------------------------------ HTTP 客户端
class Resp:
    def __init__(self, status, headers, body, final_url):
        self.status, self.headers, self.body, self.final_url = status, headers, body, final_url
    def text(self, encoding=None):
        for enc in ([encoding] if encoding else []) + ["utf-8", "gb18030"]:
            try: return self.body.decode(enc)
            except Exception: pass
        return self.body.decode("utf-8", "replace")

class Session:
    """单主机 cookie jar（path 分键，防 JSESSIONID 互覆）。"""
    def __init__(self, base):
        self.base = base.rstrip("/"); self.cookies = {}
    def _abs(self, path):
        return path if path.startswith("http") else self.base + path
    def _cookie_header(self, url):
        path = urllib.parse.urlparse(url).path or "/"
        pairs = [f"{n}={v}" for (p, n), v in self.cookies.items()
                 if path == p or path.startswith(p.rstrip("/") + "/") or p == "/"]
        return "; ".join(pairs)
    def _absorb(self, headers, url):
        for raw in headers.get_all("Set-Cookie") or []:
            first, _, rest = raw.partition(";")
            if "=" not in first: continue
            name, value = first.split("=", 1)
            m = re.search(r"[Pp]ath=([^;]+)", rest)
            cpath = m.group(1).strip() if m else "/"
            if value.strip() in ("", "deleted"):
                self.cookies.pop((cpath, name.strip()), None)
            else:
                self.cookies[(cpath, name.strip())] = value.strip()
    def request(self, method, path, form=None, raw_form=None, referer=None,
                ajax=False, follow=True, extra=None, timeout=20):
        url = self._abs(path)
        for hop in range(8):
            headers = {"User-Agent": UA, "Accept-Language": "zh-CN,zh;q=0.9"}
            cookie = self._cookie_header(url)
            if cookie: headers["Cookie"] = cookie
            if referer: headers["Referer"] = self._abs(referer)
            if ajax:
                headers["X-Requested-With"] = "XMLHttpRequest"
                headers["Origin"] = self.base
            if extra: headers.update(extra)
            data = None
            if raw_form is not None:
                data = raw_form.encode(); headers["Content-Type"] = "application/x-www-form-urlencoded"
            elif form is not None:
                data = urllib.parse.urlencode(form).encode()
                headers["Content-Type"] = "application/x-www-form-urlencoded"
            status, hdrs, body = _fetch(url, method, headers, data, timeout)
            self._absorb(hdrs, url)
            loc = hdrs.get("Location")
            if follow and status in (301, 302, 303, 307, 308) and loc:
                url = urllib.parse.urljoin(url, loc)
                if status in (301, 302, 303): method, form, raw_form = "GET", None, None
                continue
            return Resp(status, hdrs, body, url)
        raise RuntimeError("too many redirects")

class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k): return None

def redact(text):
    text = re.sub(r"(_s?sessionid|JSESSIONID|deskey|token)([\"'\s:=]+)[A-Za-z0-9._\-]{6,}",
                  r"\1\2…", text, flags=re.I)
    text = re.sub(r"[A-Za-z0-9_\-]{32,}", "…", text)
    return text[:300]

def server_text(body):
    try:
        data = json.loads(body)
        if isinstance(data, dict) and data.get("message"):
            return redact(str(data["message"]))
    except Exception: pass
    flat = re.sub(r"<[^>]+>", " ", body)
    return redact(re.sub(r"\s+", " ", flat).strip())

class KingoError(Exception):
    def __init__(self, message, step, raw=""):
        super().__init__(message); self.message, self.step, self.raw = message, step, raw

# ------------------------------------------------------------ 青果教务
def parse_page_ids(html):
    def grab(name):
        m = re.search(r"(?<![A-Za-z0-9_])%s\s*=\s*[\"']([^\"']+)[\"']" % name, html)
        return m.group(1) if m else ""
    return grab("_sessionid"), grab("_ssessionid")

def page_shows_captcha(html):
    for m in re.finditer(r"<img[^>]*genValidateCode[^>]*>", html, re.I):
        tag = m.group(0).lower().replace(" ", "")
        if "display:none" not in tag and "visibility:hidden" not in tag:
            return True
    return False

def parse_encypt_script(js):
    def grab(name):
        m = re.search(r"(?<![A-Za-z0-9_])%s\s*=\s*[\"']([^\"']*)[\"']" % name, js)
        return m.group(1).strip() if m else ""
    return grab("_deskey"), grab("_nowtime")

def clean_temp(body, is_deskey):
    v = body.strip().strip("\"'").strip()
    if is_deskey:
        return v if re.fullmatch(r"[A-Za-z0-9]{6,64}", v) else ""
    return v if re.fullmatch(r"(\d{10,16}|\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2})", v) else ""

def classify_login(body):
    """返回 (outcome, message, result_path, fail_count)。"""
    try: data = json.loads(body)
    except Exception: data = None
    if not isinstance(data, dict):
        if "无效的访问请求" in body or "无效访问请求" in body:
            return "invalid_request", "教务拒绝了这次登录请求（会话或验证码问题）", "", None
        if "操作成功" in body: return "ok", "登录成功", "", None
        if "账号或密码" in body: return "wrong_password", "账号或密码不正确", "", None
        if not body.strip(): return "unavailable", "教务系统没有返回登录结果", "", None
        return "unknown", "登录失败", "", None
    status, raw = str(data.get("status", "")), str(data.get("message", ""))
    text, _, tail = raw.partition("|")
    fail = int(tail) if tail.isdigit() else None
    if status == "200": return "ok", "登录成功", str(data.get("result", "")), fail
    if "无效的访问请求" in text or "无效访问请求" in text:
        return "invalid_request", "教务拒绝了这次登录请求（会话或验证码问题）", "", fail
    if status == "505" or "短信" in text: return "sms_required", "教务要求先完成短信验证", "", fail
    if "已输错" in text: return "wrong_password", text, "", fail
    if status == "401" or "验证码" in text:
        return "captcha_required", "验证码不正确，请重新输入" if "验证码" in text else "请输入图中的验证码", "", fail
    if "锁定" in text: return "locked", text or "账号已锁定", "", fail
    if "账号或密码" in text: return "wrong_password", "账号或密码不正确", "", fail
    if status in ("407", "410"): return "account_state", text or "账号状态异常", "", fail
    return "unknown", text or "登录失败", "", fail

class KingoClient:
    def __init__(self, cookies=None):
        self.s = Session(KINGO_BASE)
        if cookies:
            self.s.cookies = {(p, n): v for p, n, v in cookies}
        self.page_ids = ("", ""); self.shows_captcha = False
        self.referer = "/cas/login.action"; self.profile = None
    def export_cookies(self):
        return [[p, n, v] for (p, n), v in self.s.cookies.items()]
    def fetch_login_page(self):
        page = self.s.request("GET", "/")
        self.referer = urllib.parse.urlparse(page.final_url).path or "/cas/login.action"
        html = page.text()
        self.shows_captcha = page_shows_captcha(html)
        self.page_ids = parse_page_ids(html)
        if not any(self.page_ids):
            direct = self.s.request("GET", "/cas/login.action")
            self.referer = "/cas/login.action"
            html = direct.text()
            self.shows_captcha = page_shows_captcha(html)
            self.page_ids = parse_page_ids(html)
        return page
    def captcha_image(self):
        r = self.s.request("GET", f"/cas/genValidateCode?v={int(time.time()*1000)}",
                           referer=self.referer)
        return r.body, r.headers.get_content_type() or "image/jpeg"
    def _temp(self, method, is_deskey):
        try:
            r = self.s.request("GET", f"/frame/homepage?method={method}",
                               referer=self.referer, ajax=True)
            return clean_temp(r.text("utf-8"), is_deskey)
        except Exception:
            return ""
    def login(self, username, password, captcha=""):
        """返回 dict；need_captcha 时带图片。密码不保存。"""
        step = "entry"
        try:
            if not captcha or not any(self.page_ids):
                self.fetch_login_page()
            if not captcha and self.shows_captcha:
                img, ct = self.captcha_image()
                return {"need_captcha": True, "message": "请输入图中的验证码",
                        "captcha_image_base64": base64.b64encode(img).decode(),
                        "captcha_content_type": ct, "step": "captcha", "server_text": ""}
            cookie_entry = self.s.cookies.get(("/", "JSESSIONID"), "") or \
                self.s.cookies.get(("/cas", "JSESSIONID"), "")
            step = "encypt"
            rand = str(int(time.time() * 1e6))
            self.s.request("GET", f"/custom/js/GetKingoEncypt.jsp?random={rand}", referer=self.referer)
            script = self.s.request("GET", f"/custom/js/SetKingoEncypt.jsp?random={rand}",
                                    referer=self.referer)
            baked_key, baked_time = parse_encypt_script(script.text())
            step = "temp_key"
            deskey = self._temp("getTempDeskey", True) or clean_temp(baked_key, True)
            timestamp = self._temp("getTempNowtime", False) or clean_temp(baked_time, False)
            if not deskey or not timestamp:
                raise KingoError("教务没有下发临时密钥", step,
                                 "getTempDeskey/getTempNowtime 与 SetKingoEncypt.jsp 均未给出可用值")
            session_id = self.page_ids[0] or self.page_ids[1]
            ssession_id = self.page_ids[1] or self.page_ids[0]
            cookie_now = self.s.cookies.get(("/", "JSESSIONID"), "") or \
                self.s.cookies.get(("/cas", "JSESSIONID"), "")
            if not captcha and cookie_now and cookie_entry and cookie_now != cookie_entry:
                session_id = ssession_id = cookie_now
            plain = build_plain(username, password, session_id, captcha)
            form = {"params": base64.b64encode(str_enc(plain, deskey).encode()).decode(),
                    "token": md5hex(md5hex(plain) + md5hex(timestamp)),
                    "timestamp": timestamp, "deskey": deskey, "ssessionid": ssession_id}
            step = "submit"
            posted = self.s.request("POST", "/cas/logon.action", form=form,
                                    referer=self.referer, ajax=True, follow=False,
                                    extra={"Accept": "*/*"})
            body = posted.text()
            outcome, message, result_path, fail = classify_login(body)
            if outcome == "invalid_request" and not captcha:
                outcome, message = "captcha_required", "请输入图中的验证码"
            if outcome == "captcha_required":
                img, ct = self.captcha_image()
                return {"need_captcha": True, "message": message, "step": "captcha",
                        "captcha_image_base64": base64.b64encode(img).decode(),
                        "captcha_content_type": ct, "fail_count": fail,
                        "server_text": server_text(body)}
            if outcome != "ok":
                return {"need_captcha": False, "ok": False, "outcome": outcome,
                        "message": message, "step": step, "fail_count": fail,
                        "server_text": server_text(body)}
            step = "confirm"
            if result_path:
                try: self.s.request("GET", result_path, referer=self.referer)
                except Exception: pass
            profile = self.fetch_profile()
            return {"ok": True, "message": "登录成功", "profile": profile, "step": step}
        except KingoError:
            raise
        except Exception as e:
            raise KingoError(f"连接教务失败：{e}", step, redact(str(e)))
    def fetch_profile(self):
        r = self.s.request("GET", "/frame/home/js/SetMainInfo.jsp", referer="/frame/homes.action")
        body = r.text()
        def grab(name):
            m = re.search(r"%s\s*=\s*'([^']*)'" % name, body)
            return m.group(1) if m else ""
        code = grab("G_USER_CODE")
        if code == "kingo.guest": code = ""
        if not code:
            raise KingoError("教务登录已失效，需要重新登录", "confirm", server_text(body))
        self.profile = {"user_code": code, "login_id": grab("_loginid"),
                        "current_xn": grab("_currentXn"), "current_xq": grab("_currentXq")}
        return self.profile
    def _data(self, method, path, referer, form=None, raw_form=None):
        r = self.s.request(method, path, form=form, raw_form=raw_form, referer=referer)
        try:
            body = r.body.decode("utf-8")
        except UnicodeDecodeError:
            body = r.body.decode("gb18030", "replace")
        if "kingo.guest" in body or "/cas/login" in r.final_url:
            raise KingoError("教务登录已失效，需要重新登录", "data", server_text(body))
        return body
    def schedule(self, xn=None, xq=None):
        p = self.profile or self.fetch_profile()
        year, term = xn or p["current_xn"], xq or p["current_xq"]
        params = urllib.parse.quote(base64.b64encode(
            f"xn={year}&xq={term}&xh={p['user_code']}".encode()).decode())
        body = self._data("GET", f"/wsxk/xkjg.ckdgxsxdkchj_data10319.jsp?params={params}",
                          "/student/xkjg.wdkb.jsp?menucode=S20301")
        return {"xn": year, "xq": term, "rows": html_rows(body)}
    def exams(self, xn=None, xq=None, exam_type=2):
        p = self.profile or self.fetch_profile()
        year, term = xn or p["current_xn"], xq or p["current_xq"]
        body = self._data("POST", "/taglib/DataTable.jsp?tableId=2538",
                          "/student/ksap.ksapb.html?menucode=JW130603",
                          form={"xh": p["user_code"], "xn": year, "xq": term,
                                "kslcdm": str(exam_type)})
        rows = html_rows(body)
        if not rows:
            body = self._data("GET", "/student/ksap.ksapb_date.jsp", "/frame/homes.action")
            rows = html_rows(body)
        return {"xn": year, "xq": term, "rows": rows}
    def scores(self, xn=None, xq=None, original=False):
        p = self.profile or self.fetch_profile()
        year, term = xn or p["current_xn"], xq or p["current_xq"]
        page = self._data("GET", "/student/xscj.stuckcj.jsp?menucode=S40303",
                          "/frame/homes.action")
        def grab(name):
            m = re.search(r'id="%s"[^>]*value="([^"]*)"' % name, page)
            return m.group(1) if m else ""
        rxnj, nj = grab("rxnj"), grab("nj")
        if not rxnj:
            raise KingoError("教务成绩查询页格式异常", "data", server_text(page))
        form = {"sjxz": "sjxz3", "ysyx": "yscj" if original else "yxcj", "zx": "1",
                "fx": "0", "wz": "0", "rxnj": rxnj, "nj": nj or rxnj,
                "btnExport": "%B5%BC%B3%F6", "xn": year,
                "xn1": str((int(year) if year.isdigit() else 0) + 1), "xq": term,
                "ysyxS": "on", "sjxzS": "on", "zxC": "on", "xsjd": "1",
                "menucode_current": "S40303"}
        raw = "&".join(f"{k}={v}" for k, v in form.items())
        body = self._data("POST", "/student/xscj.stuckcj_data_exp.jsp",
                          "/student/xscj.stuckcj.jsp?menucode=S40303", raw_form=raw)
        if not body.strip():
            body = self._data("POST", "/student/xscj.stuckcj_data.jsp",
                              "/student/xscj.stuckcj.jsp?menucode=S40303", raw_form=raw)
        return {"xn": year, "xq": term, "rows": html_rows(body)}

class _Rows(HTMLParser):
    def __init__(self):
        super().__init__(); self.rows = []; self.row = None; self.cell = None
    def handle_starttag(self, tag, attrs):
        if tag == "tr": self.row = []
        elif tag in ("td", "th") and self.row is not None: self.cell = []
        elif tag == "br" and self.cell is not None: self.cell.append(" ")
    def handle_data(self, data):
        if self.cell is not None: self.cell.append(data)
    def handle_endtag(self, tag):
        if tag in ("td", "th") and self.cell is not None:
            self.row.append(re.sub(r"\s+", " ", "".join(self.cell)).strip()); self.cell = None
        elif tag == "tr" and self.row is not None:
            if any(self.row): self.rows.append(self.row)
            self.row = None

def html_rows(html):
    p = _Rows()
    try: p.feed(html)
    except Exception: pass
    return p.rows

# ------------------------------------------------------------ 一卡通 Synjones
def rsa_pkcs1v15_encrypt(message: bytes, n: int, e: int) -> str:
    k = (n.bit_length() + 7) // 8
    if len(message) > k - 11: raise ValueError("password too long for RSA key")
    ps = bytearray()
    while len(ps) < k - len(message) - 3:
        b = secrets.token_bytes(1)
        if b != b"\x00": ps += b
    em = b"\x00\x02" + bytes(ps) + b"\x00" + message
    return base64.b64encode(pow(int.from_bytes(em, "big"), e, n).to_bytes(k, "big")).decode()

def _parse_rsa_key(text):
    """从平台接口返回里找公钥：PEM / base64 DER / modulus+exponent JSON。"""
    m = re.search(r"-----BEGIN (?:RSA )?PUBLIC KEY-----(.+?)-----END", text, re.S)
    der = None
    if m:
        der = base64.b64decode(re.sub(r"\s", "", m.group(1)))
    else:
        try:
            data = json.loads(text)
            flat = json.dumps(data)
        except Exception:
            flat = text
        mm = re.search(r'"(?:modulus|n|publicKeyModulus)"\s*:\s*"?([0-9a-fA-F]{64,})', flat)
        if mm:
            em = re.search(r'"(?:exponent|e|publicKeyExponent)"\s*:\s*"?([0-9a-fA-F]+)', flat)
            n = int(mm.group(1), 16)
            e = int(em.group(1), 16) if em else 65537
            return n, e
        bm = re.search(r'"(?:publicKey|key|data)"\s*:\s*"([A-Za-z0-9+/=]{100,})"', flat)
        if bm:
            try: der = base64.b64decode(bm.group(1))
            except Exception: der = None
    if der:
        # 极简 DER：找最长 INTEGER 作 modulus，其后 INTEGER 作 exponent
        ints = []; i = 0
        while i < len(der) - 2:
            if der[i] == 0x02:
                ln = der[i + 1]; j = i + 2
                if ln & 0x80:
                    nb = ln & 0x7F; ln = int.from_bytes(der[j:j+nb], "big"); j += nb
                if 0 < ln <= len(der) - j:
                    ints.append(int.from_bytes(der[j:j+ln], "big")); i = j + ln; continue
            i += 1
        ints = [v for v in ints if v > 0]
        if ints:
            n = max(ints); rest = [v for v in ints if v != n and v < 10**7]
            return n, (rest[-1] if rest else 65537)
    return None

class CardClient:
    def __init__(self, token=""):
        self.s = Session(CARD_BASE); self.token = token
    def _headers(self):
        h = {"Accept": "application/json"}
        if self.token: h["Authorization"] = f"Bearer {self.token}"
        return h
    def _call(self, method, path, form=None, json_body=None):
        extra = self._headers(); raw = None
        if json_body is not None:
            raw = json.dumps(json_body); extra["Content-Type"] = "application/json"
        r = self.s.request(method, path, form=form, raw_form=raw,
                           referer="/plat/login?synAccessSource=h5&loginFrom=h5&type=login",
                           extra=extra)
        body = r.text("utf-8")
        try: data = json.loads(body)
        except Exception: data = None
        return r.status, data, body
    def fetch_public_key(self):
        candidates = ["/berserker-secure/keyboard", "/berserker-auth/oauth/publicKey",
                      "/berserker-secure/publicKey", "/berserker-auth/publicKey"]
        errors = []
        for path in candidates:
            try:
                status, data, body = self._call("GET", path)
                key = _parse_rsa_key(body)
                if key: return key
                errors.append(f"{path} -> {status} {server_text(body)}")
            except Exception as e:
                errors.append(f"{path} -> {e}")
        raise KingoError("一卡通平台未下发 RSA 公钥（接口形态待实测对形）",
                         "card_key", redact("；".join(errors)))
    def login(self, username, password):
        n, e = self.fetch_public_key()
        encrypted = rsa_pkcs1v15_encrypt(password.encode(), n, e)
        form = {"username": username, "password": encrypted,
                "grant_type": "password", "scope": "all",
                "loginFrom": "h5", "synAccessSource": "h5"}
        status, data, body = self._call("POST", "/berserker-auth/oauth/token", form=form)
        token = ""
        if isinstance(data, dict):
            token = (data.get("access_token") or
                     (data.get("data") or {}).get("access_token", "") if isinstance(data.get("data"), dict) else "")
        if not token:
            return {"ok": False, "message": "一卡通登录失败", "step": "card_login",
                    "status": status, "server_text": server_text(body)}
        self.token = token
        return {"ok": True, "message": "登录成功"}
    def info(self):
        status, data, body = self._call("POST", "/berserker-app/ykt/tsm/queryCard", json_body={})
        return {"status": status, "data": data, "server_text": server_text(body) if data is None else ""}
    def barcode(self):
        status, data, body = self._call("POST", "/berserker-app/ykt/tsm/batchGetBarCodeGet", json_body={})
        return {"status": status, "data": data, "server_text": server_text(body) if data is None else ""}
    def turnover(self, page=1, size=20):
        status, data, body = self._call(
            "POST", "/berserker-search/search/personal/turnover",
            json_body={"pageNo": page, "pageSize": size})
        return {"status": status, "data": data, "server_text": server_text(body) if data is None else ""}
    def fee_items(self):
        status, data, body = self._call("POST", "/charge/feeitem/singleFeeitem", json_body={})
        return {"status": status, "data": data, "server_text": server_text(body) if data is None else ""}
    def charge_order(self, payload):
        status, data, body = self._call("POST", "/charge/order/thirdOrder", json_body=payload or {})
        return {"status": status, "data": data, "server_text": server_text(body) if data is None else ""}

# ------------------------------------------------------------ API
_pending = {}  # login_token -> (KingoClient, expiry)  验证码会话，不存密码
_pending_lock = threading.Lock()

def _pending_put(client):
    token = secrets.token_urlsafe(24)
    with _pending_lock:
        now = time.time()
        for k in [k for k, (_, exp) in _pending.items() if exp < now]: del _pending[k]
        _pending[token] = (client, now + 300)
    return token

def _pending_get(token):
    with _pending_lock:
        item = _pending.get(token or "")
        if not item or item[1] < time.time(): return None
        return item[0]

def _pending_drop(token):
    with _pending_lock: _pending.pop(token or "", None)

class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def log_message(self, fmt, *args):  # 不记请求体/凭据
        print(f"{self.command} {self.path.split('?')[0]}", flush=True)
    def _send(self, code, obj):
        body = json.dumps(obj, ensure_ascii=False).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers(); self.wfile.write(body)
    def _body(self):
        try:
            n = int(self.headers.get("Content-Length") or 0)
            return json.loads(self.rfile.read(n) or b"{}")
        except Exception:
            return {}
    def _auth(self, kind):
        token = (self.headers.get("Authorization") or "").removeprefix("Bearer ").strip()
        return jwt_verify(token, kind)
    def do_GET(self):
        u = urllib.parse.urlparse(self.path); q = urllib.parse.parse_qs(u.query)
        try:
            if u.path in ("/", "/health"):
                return self._send(200, {"ok": True, "service": "campus-proxy",
                                        "time": int(time.time())})
            if u.path == "/diag/kingo":
                client = KingoClient(); page = client.fetch_login_page()
                html = page.text()
                return self._send(200, {"ok": True, "landing_url": page.final_url,
                    "status": page.status, "shows_captcha": client.shows_captcha,
                    "has_kingo_encypt": "KingoEncypt" in html,
                    "has_session_ids": bool(any(client.page_ids)),
                    "server_text": server_text(html)})
            if u.path.startswith("/academic/"):
                user = self._auth("kingo")
                if not user: return self._send(401, {"ok": False, "message": "未登录或登录已过期"})
                saved = store_load("kingo", user)
                if not saved: return self._send(401, {"ok": False, "message": "教务登录态不存在，请重新登录"})
                client = KingoClient(saved.get("cookies"))
                xn = (q.get("xn") or [None])[0]; xq = (q.get("xq") or [None])[0]
                if u.path == "/academic/schedule": data = client.schedule(xn, xq)
                elif u.path == "/academic/exam": data = client.exams(xn, xq)
                elif u.path == "/academic/score":
                    data = client.scores(xn, xq, original=(q.get("original") or ["0"])[0] == "1")
                elif u.path == "/academic/profile": data = client.fetch_profile()
                else: return self._send(404, {"ok": False, "message": "not found"})
                store_save("kingo", user, {"cookies": client.export_cookies()})
                return self._send(200, {"ok": True, "data": data})
            if u.path.startswith("/card/"):
                user = self._auth("card")
                if not user: return self._send(401, {"ok": False, "message": "未登录或登录已过期"})
                saved = store_load("card", user)
                if not saved: return self._send(401, {"ok": False, "message": "一卡通登录态不存在，请重新登录"})
                client = CardClient(saved.get("token", ""))
                if u.path == "/card/info": data = client.info()
                elif u.path == "/card/barcode": data = client.barcode()
                elif u.path == "/card/turnover":
                    data = client.turnover(int((q.get("page") or ["1"])[0]),
                                           int((q.get("size") or ["20"])[0]))
                elif u.path == "/card/feeitems": data = client.fee_items()
                else: return self._send(404, {"ok": False, "message": "not found"})
                return self._send(200, {"ok": True, "data": data})
            return self._send(404, {"ok": False, "message": "not found"})
        except KingoError as e:
            return self._send(502, {"ok": False, "message": e.message,
                                    "step": e.step, "server_text": e.raw})
        except Exception as e:
            return self._send(500, {"ok": False, "message": f"服务器内部错误：{e}"})
    def do_POST(self):
        u = urllib.parse.urlparse(self.path); body = self._body()
        try:
            if u.path == "/user/login":
                username = str(body.get("username", "")).strip()
                password = str(body.get("password", ""))
                captcha = str(body.get("captcha", "")).strip()
                if not username or not password:
                    return self._send(400, {"ok": False, "message": "学号和密码不能为空"})
                client = _pending_get(body.get("login_token")) if captcha else None
                if captcha and client is None:
                    return self._send(400, {"ok": False, "message": "验证码会话已过期，请重新登录",
                                            "step": "captcha"})
                client = client or KingoClient()
                result = client.login(username, password, captcha)
                password = ""  # 用完即弃，不落盘
                if result.get("need_captcha"):
                    result["login_token"] = _pending_put(client)
                    result["ok"] = False
                    return self._send(200, result)
                _pending_drop(body.get("login_token"))
                if result.get("ok"):
                    store_save("kingo", username, {"cookies": client.export_cookies()})
                    result["token"] = jwt_issue(username, "kingo")
                return self._send(200, result)
            if u.path == "/user/captcha/refresh":
                client = _pending_get(body.get("login_token"))
                if client is None:
                    return self._send(400, {"ok": False, "message": "验证码会话已过期，请重新登录"})
                img, ct = client.captcha_image()
                return self._send(200, {"ok": True,
                    "captcha_image_base64": base64.b64encode(img).decode(),
                    "captcha_content_type": ct})
            if u.path == "/user/logout":
                user = self._auth("kingo")
                if user: store_delete("kingo", user)
                return self._send(200, {"ok": True})
            if u.path == "/card/login":
                username = str(body.get("username", "")).strip()
                password = str(body.get("password", ""))
                if not username or not password:
                    return self._send(400, {"ok": False, "message": "账号和密码不能为空"})
                client = CardClient()
                result = client.login(username, password)
                password = ""
                if result.get("ok"):
                    store_save("card", username, {"token": client.token})
                    result["token"] = jwt_issue(username, "card")
                return self._send(200, result)
            if u.path == "/card/charge/order":
                user = self._auth("card")
                if not user: return self._send(401, {"ok": False, "message": "未登录或登录已过期"})
                saved = store_load("card", user)
                if not saved: return self._send(401, {"ok": False, "message": "一卡通登录态不存在"})
                return self._send(200, {"ok": True,
                    "data": CardClient(saved.get("token", "")).charge_order(body.get("payload"))})
            if u.path == "/card/logout":
                user = self._auth("card")
                if user: store_delete("card", user)
                return self._send(200, {"ok": True})
            return self._send(404, {"ok": False, "message": "not found"})
        except KingoError as e:
            return self._send(502, {"ok": False, "message": e.message,
                                    "step": e.step, "server_text": e.raw})
        except Exception as e:
            return self._send(500, {"ok": False, "message": f"服务器内部错误：{e}"})

if __name__ == "__main__":
    os.makedirs(DATA_DIR, exist_ok=True)
    print(f"campus-proxy listening on 0.0.0.0:{PORT}", flush=True)
    ThreadingHTTPServer(("0.0.0.0", PORT), Handler).serve_forever()
