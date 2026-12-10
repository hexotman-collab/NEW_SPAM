# app.py — API موحّد: 27 حساب للدعوات + 27 حساب لطلبات الصداقة
# يقرأ الحسابات من accounts.txt بصيغة UID:password
# أول نصف (27) → دعوات فريق
# النصف الثاني (27) → طلبات صداقة
# تشغيل: python app.py

import asyncio, httpx, os, json, random, uuid, time, socket, threading
from aiohttp import web
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad, unpad
import urllib3
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

# ═══════════════════════════════════════════════════════════════════
# إعدادات — Railway يدعم PORT تلقائياً
# ═══════════════════════════════════════════════════════════════════

API_KEY  = os.environ.get("API_KEY", "KEEDA")
API_HOST = os.environ.get("API_HOST", "0.0.0.0")
API_PORT = int(os.environ.get("PORT") or os.environ.get("API_PORT") or "3000")

BASE_DIR      = os.path.dirname(os.path.abspath(__file__))
ACCOUNTS_FILE = os.path.join(BASE_DIR, "accounts.txt")
DEVICES_FILE  = os.path.join(BASE_DIR, "devices.json")

AES_KEY = bytes([89,103,38,116,99,37,68,69,117,104,54,37,90,99,94,56])
AES_IV  = bytes([54,111,121,90,68,114,50,50,69,51,121,99,104,106,77,37])

# ─── متغيرات عامة ───
INVITE_ACCOUNTS = []   # أول 27 → دعوات
FRIEND_ACCOUNTS = []   # آخر 27 → صداقة
INVITE_TOKENS   = {}   # {uid: jwt} للدعوات
FRIEND_TOKENS   = {}   # {uid: jwt} للصداقة

FR_READY    = 0
SPAM_RUN    = {}
SPAM_STATS  = {}
SPAM_LOCK   = asyncio.Lock()

client = httpx.AsyncClient(verify=False, timeout=20.0,
    limits=httpx.Limits(max_connections=300, max_keepalive_connections=150))


# ═══════════════════════════════════════════════════════════════════
# Protobuf helpers
# ═══════════════════════════════════════════════════════════════════

def _pb_varint(n):
    out = bytearray()
    while True:
        b = n & 0x7F; n >>= 7
        if n: b |= 0x80
        out.append(b)
        if not n: break
    return bytes(out)

def _pb_tag(f, wt): return _pb_varint((f << 3) | wt)
def _pb_str_field(f, v):
    d = v.encode("utf-8") if isinstance(v, str) else bytes(v)
    return _pb_tag(f, 2) + _pb_varint(len(d)) + d
def _pb_int_field(f, v): return _pb_tag(f, 0) + _pb_varint(int(v))
def _aes_encrypt_sync(payload, key, iv):
    return AES.new(key, AES.MODE_CBC, iv).encrypt(pad(payload, AES.block_size))

class CodecX:
    @staticmethod
    def readvarint(blob, i):
        res = 0; sh = 0
        while i < len(blob):
            b = blob[i]; i += 1
            res |= (b & 0x7F) << sh
            if not (b & 0x80): break
            sh += 7
        return res, i
    @staticmethod
    def decode(blob):
        fields = {}; i = 0; n = len(blob)
        while i < n:
            try: key, i = CodecX.readvarint(blob, i)
            except: break
            fn, wt = key >> 3, key & 0x07
            try:
                if wt == 0: val, i = CodecX.readvarint(blob, i)
                elif wt == 2:
                    ln, i = CodecX.readvarint(blob, i)
                    val = blob[i:i+ln]; i += ln
                elif wt == 5: val = blob[i:i+4]; i += 4
                elif wt == 1: val = blob[i:i+8]; i += 8
                else: break
            except: break
            fields.setdefault(fn, []).append(val)
        return fields

class MajorLoginRes: pass


# ═══════════════════════════════════════════════════════════════════
# قراءة الحسابات + توزيعها (27 دعوات + 27 صداقة)
# ═══════════════════════════════════════════════════════════════════

def read_accounts():
    """يرجع (invite_list, friend_list):
    - أول نصف → دعوات فريق
    - النصف الثاني → طلبات صداقة
    """
    accounts = []
    seen = set()
    if not os.path.exists(ACCOUNTS_FILE):
        print(f"⚠️  {ACCOUNTS_FILE} غير موجود")
        return [], []
    with open(ACCOUNTS_FILE, "r", encoding="utf-8") as f:
        for ln, line in enumerate(f, 1):
            line = line.strip()
            if not line or line.startswith("#") or ":" not in line:
                continue
            parts = line.split(":", 1)
            uid = parts[0].strip(); pwd = parts[1].strip()
            if not uid.isdigit() or not pwd or uid in seen:
                continue
            seen.add(uid)
            accounts.append((uid, pwd))

    half = len(accounts) // 2
    invite_list = accounts[:half]
    friend_list = accounts[half:]

    print(f"\n📊 توزيع الحسابات:")
    print(f"   ├─ {len(invite_list)} للدعوات     (أول {half})")
    print(f"   └─ {len(friend_list)} لطلبات الصداقة (آخر {len(accounts) - half})\n")

    return invite_list, friend_list


# ═══════════════════════════════════════════════════════════════════
# MajorLogin chain
# ═══════════════════════════════════════════════════════════════════

async def version_config():
    try:
        try:
            from google_play_scraper import app as ps
            av = ps('com.dts.freefireth', lang='hi', country='id').get("version", "1.134.21")
        except Exception:
            av = "1.134.21"
        url = (f"https://version.ggwhitehawk.com/live/ver.php?version={av}"
               f"&lang=ar&device=android&channel=android&appstore=googleplay"
               "&region=ME&whitelist_version=1.3.0&whitelist_sp_version=1.0.0")
        r = await client.get(url); r.raise_for_status()
        d = r.json()
        rv = d.get("latest_release_version"); cv = d.get("remote_version"); su = d.get("server_url")
        return (rv, cv, su) if (rv and cv and su) else None
    except Exception as e:
        print(f"[version_config] {e}"); return None


async def get_access_token(uid, password):
    url = "https://100067.connect.garena.com/oauth/guest/token/grant"
    hdrs = {"Host": "100067.connect.garena.com",
            "User-Agent": "Dalvik/2.1.0 (Linux; U; Android 12; SM-G998B Build/SP1A.210812.016)",
            "Content-Type": "application/x-www-form-urlencoded",
            "Accept-Encoding": "gzip, deflate, br", "Connection": "close"}
    data = {"uid": uid, "password": password, "response_type": "token", "client_type": "2",
            "client_secret": "2ee44819e9b4598845141067b281621874d0d5d7af9d8f7e00c1e54715b7d1e3",
            "client_id": "100067"}
    for _ in range(5):
        try:
            r = await client.post(url, headers=hdrs, data=data)
            if r.status_code == 200:
                d = r.json()
                oid = d.get("open_id"); at = d.get("access_token"); pl = d.get("platform", 4)
                if oid and at: return oid, at, pl
            if r.status_code == 429:
                await asyncio.sleep(0.5); continue
        except Exception: pass
        await asyncio.sleep(0.3)
    return None


def get_device_for_account(acc):
    devices = {}
    if os.path.exists(DEVICES_FILE):
        try:
            with open(DEVICES_FILE, "r", encoding="utf-8") as f: devices = json.load(f)
        except Exception: pass
    key = str(acc)
    if key in devices: return devices[key]
    dl = [("Samsung","SM-G998B","Adreno (TM) 660","Android OS 12 / API-31"),
          ("Xiaomi","2201122G","Adreno (TM) 730","Android OS 13 / API-33"),
          ("Realme","RMX3700","Mali-G710","Android OS 14 / API-34"),
          ("OnePlus","CPH2451","Adreno (TM) 740","Android OS 13 / API-33"),
          ("OPPO","CPH2611","Adreno (TM) 720","Android OS 14 / API-34")]
    brand, model, gpu, osv = random.choice(dl)
    dev = {"unique_device_id": f"Google|{uuid.uuid4()}",
           "brand": brand, "model": model, "gpu_renderer": gpu, "system_software": osv,
           "screen_width": random.choice([1080,1440,720,1280]),
           "screen_height": random.choice([2400,3200,1600,2400]),
           "screen_dpi": str(random.randint(300,420)),
           "memory": random.randint(2800,6500),
           "processor_details": f"ARM64 FP ASIMD AES VMH | {random.randint(2200,3200)} | {random.randint(6,12)}",
           "client_ip": f"{random.randint(103,223)}.{random.randint(10,250)}.{random.randint(10,250)}.{random.randint(10,250)}"}
    devices[key] = dev
    try:
        with open(DEVICES_FILE, "w", encoding="utf-8") as f: json.dump(devices, f, indent=4)
    except Exception: pass
    return dev


def build_majorlogin_payload(open_id, access_token, client_version, device_info):
    try:
        reg = str(device_info.get("region") or "ME").upper()
        dev_id = str(device_info.get("unique_device_id") or f"Google|{uuid.uuid4()}")
        ip = str(device_info.get("client_ip") or f"41.235.{random.randint(1,254)}.{random.randint(1,254)}")
        evt = time.strftime("%Y-%m-%d %H:%M:%S")
        p = bytearray()
        p += _pb_str_field(3, evt)
        p += _pb_str_field(4, "free fire")
        p += _pb_int_field(5, 1)
        p += _pb_str_field(7, str(client_version or "1.132.21"))
        p += _pb_str_field(8, "Android OS 9 / API-28 (PQ3A.190605.09022056/3793265)")
        p += _pb_str_field(9, "Handheld"); p += _pb_str_field(10, "Mobinil"); p += _pb_str_field(11, "WIFI")
        p += _pb_int_field(12, 1280); p += _pb_int_field(13, 720); p += _pb_str_field(14, "240")
        p += _pb_str_field(15, "x86-64 SSE3 SSE4.1 SSE4.2 AVX AVX2 | 2865 | 4")
        p += _pb_int_field(16, 3946); p += _pb_str_field(17, "Adreno (TM) 750")
        p += _pb_str_field(18, "OpenGL ES 3.1 v1"); p += _pb_str_field(19, dev_id)
        p += _pb_str_field(20, ip); p += _pb_str_field(21, "ar"); p += _pb_str_field(22, open_id)
        p += _pb_str_field(23, "4"); p += _pb_str_field(24, "Handheld"); p += _pb_str_field(25, "samsung SM-S9110")
        p += _pb_str_field(26, reg); p += _pb_str_field(29, access_token); p += _pb_int_field(30, 1)
        p += _pb_str_field(41, "Mobinil"); p += _pb_str_field(42, "WIFI")
        p += _pb_str_field(57, "7428b253defc164018c604a1ebbfebdf")
        for f, v in [(60,15998),(61,14735),(62,2519),(63,726),(64,1288),(65,2959),(66,15570),(67,15998)]:
            p += _pb_int_field(f, v)
        p += _pb_int_field(73, 2)
        p += _pb_str_field(74, "/data/app/com.dts.freefireth-uqo-9WlWuNQS9LlodHOa2A==/lib/arm")
        p += _pb_int_field(76, 1)
        p += _pb_str_field(77, "b8e0cd5e295eee42f5860d3c86e483dd|/data/app/base.apk")
        p += _pb_int_field(78, 3); p += _pb_int_field(79, 1)
        p += _pb_str_field(81, "32"); p += _pb_str_field(83, "2019121229")
        p += _pb_int_field(85, 3); p += _pb_str_field(86, "OpenGLES2")
        p += _pb_int_field(87, 4095); p += _pb_int_field(88, 4); p += _pb_int_field(92, 18792)
        p += _pb_str_field(93, "android")
        p += _pb_str_field(94, "KqsHT2BX/2X8D1d2lhiN0gx3oSTXPVl0SdvlueDERM8Y2KliSx+YtxKUm8KPsbF00PgiIUbghTF1twyEBwPBRXurbx70UHRUs+bCG4fg4Je/3g8m")
        p += _pb_int_field(95, 111207)
        p += _pb_str_field(96, '{"cur_rate":null,"support_etc2":false}')
        p += _pb_int_field(97, 1); p += _pb_int_field(98, 1)
        p += _pb_str_field(99, "4"); p += _pb_str_field(100, "4")
        p += _pb_str_field(102, "WCXLTFYBWAf]P]VX(Q]![TZj\a")
        p += _pb_int_field(104, 9249); p += _pb_int_field(105, 1)
        p += _pb_str_field(106, "https://dl.gmc.freefiremobile.com/live/ABHotUpdates/|ac2c27398b1d5d95a4b6b6e04fa94066")
        p += _pb_str_field(107, "1.eaed02dd9f66cfa5")
        return _aes_encrypt_sync(bytes(p), AES_KEY, AES_IV)
    except Exception as e:
        print(f"[build_payload] {e}"); return None


def parse_major(raw):
    for off in (0,4,8,12,16,20,24,28,32,48,64):
        blob = raw[off:]
        if len(blob) < 32: continue
        f = CodecX.decode(blob)
        if 1 in f and 8 in f and 22 in f and 23 in f: return f
    return None


HEADERS_BASE = {'User-Agent':'UnityPlayer/2018.4.12f1 (UnityWebRequest/1.0, libcurl/8.5.0-DEV)',
    'Connection':'Keep-Alive','Accept-Encoding':'gzip','Content-Type':'application/x-www-form-urlencoded',
    'Expect':'100-continue','X-Unity-Version':'2018.4.12f1','X-GA-SV':'1789535859',
    'X-GA':'v1 1','ReleaseVersion':'OB55'}


async def send_majorlogin(data, release_version, server_url):
    try:
        url = f"{server_url}MajorLogin" if server_url.endswith('/') else f"{server_url}/MajorLogin"
        hdrs = dict(HEADERS_BASE); hdrs["ReleaseVersion"] = str(release_version)
        r = await client.post(url, headers=hdrs, data=data)
        if r.status_code != 200: return None
        content = r.content
        if len(content) < 40: return None
        f = parse_major(content)
        if not f: return None
        acc_id = int(f[1][0]) if (1 in f and isinstance(f[1][0], int) and f[1][0] > 0) else None
        tok = None
        if 8 in f and isinstance(f[8][0], (bytes, bytearray)):
            try: tok = f[8][0].decode("utf-8", "ignore")
            except: pass
        if not acc_id or not tok: return None
        res = MajorLoginRes()
        res.account_id = acc_id
        res.token = tok
        res.server_time = int(f[21][0]) if (21 in f and isinstance(f[21][0], int)) else int(time.time())
        res.aes_ak = bytes(f[22][0]) if (22 in f and isinstance(f[22][0], (bytes,bytearray))) else AES_KEY
        res.iv_i = bytes(f[23][0]) if (23 in f and isinstance(f[23][0], (bytes,bytearray))) else AES_IV
        res.url = f[10][0].decode("utf-8","ignore") if (10 in f and isinstance(f[10][0], (bytes,bytearray))) else server_url
        return res
    except Exception as e:
        print(f"[send_majorlogin] {e}"); return None


async def GeTLoginDaTa(client_url, payload, jwt):
    url = f"{client_url}/GetLoginData"
    headers = {"User-Agent":"UnityPlayer/2018.4.12f1 (UnityWebRequest/1.0, libcurl/8.5.0-DEV)",
        "Accept":"*/*","Accept-Encoding":"deflate, gzip","X-GA-SV":str(int(time.time())),
        "Authorization":f"Bearer {jwt}","X-GA":"v1 1","ReleaseVersion":"OB55",
        "Content-Type":"application/x-www-form-urlencoded","X-Unity-Version":"2018.4.12f1"}
    try:
        R = await client.post(url, headers=headers, data=payload)
        return R.content if R.status_code == 200 and R.content else None
    except: return None


def parse_logindata(raw, key, iv):
    for off in (0,4,8,12,16,24,32,48,64):
        blob = raw[off:]
        if len(blob) < 16: continue
        try: dec = unpad(AES.new(key, AES.MODE_CBC, iv).decrypt(blob), 16)
        except: continue
        if dec:
            f = CodecX.decode(dec)
            if f and (14 in f or 32 in f or 4 in f): return f
    for off in (0,4,8,16,32,64):
        f = CodecX.decode(raw[off:])
        if f and (14 in f or 32 in f or 4 in f): return f
    return None


# ═══════════════════════════════════════════════════════════════════
# SendSq (دعوات فريق)
# ═══════════════════════════════════════════════════════════════════

def EnC_Vr(N):
    H = []
    while True:
        b = N & 0x7F; N >>= 7
        if N: b |= 0x80
        H.append(b)
        if not N: break
    return bytes(H)

def CrEaTe_VarianT(f, v): return EnC_Vr((f << 3) | 0) + EnC_Vr(v)
def CrEaTe_LenGTh(f, v):
    d = v.encode() if isinstance(v, str) else v
    return EnC_Vr((f << 3) | 2) + EnC_Vr(len(d)) + d
def CrEaTe_ProTo(fields):
    p = bytearray()
    for f, v in fields.items():
        if isinstance(v, dict): p.extend(CrEaTe_LenGTh(f, CrEaTe_ProTo(v)))
        elif isinstance(v, int): p.extend(CrEaTe_VarianT(f, v))
        elif isinstance(v, (str, bytes)): p.extend(CrEaTe_LenGTh(f, v))
    return p

def EnC_PacKeT(HeX, K, V):
    return AES.new(K, AES.MODE_CBC, V).encrypt(pad(bytes.fromhex(HeX), 16)).hex()

def DecodE_HeX(H):
    F = str(hex(H))[2:]
    return "0" + F if len(F) == 1 else F

def GeneRaTePk(Pk, N, K, V):
    PkEnc = EnC_PacKeT(Pk, K, V)
    _ = DecodE_HeX(int(len(PkEnc) // 2))
    if len(_) == 2: HeadEr = N + "000000"
    elif len(_) == 3: HeadEr = N + "00000"
    elif len(_) == 4: HeadEr = N + "0000"
    elif len(_) == 5: HeadEr = N + "000"
    else: HeadEr = N + "00000"
    return bytes.fromhex(HeadEr + _ + PkEnc)

def SendSq(bot_uid, uid, K, V):
    r = random.choice([1048576,32768,2048,64,11233,262144])
    fields = {1:33, 2:{1:int(uid),2:"ME",3:1,4:1,6:"yyt",7:330,8:1000,9:100,10:"DZ",
        12:1,13:int(uid),16:1,17:{2:159,4:"y[WW",6:11,8:"1.132.9",9:3,10:1},
        18:306,19:18,24:902027027,26:{},27:{1:11,2:int(bot_uid),3:1000},28:{},
        31:{1:1,2:r},32:r,34:{1:int(bot_uid),2:8,
        3:"\u0010\u0015\b\n\u000b\u0013\f\u000f\u0011\u0004\u0007\u0002\u0003\r\u000e\u0012\u0001\u0005\u0006"}}}
    return GeneRaTePk(str(CrEaTe_ProTo(fields).hex()), '0515', K, V)

def BuildAuthToken(uid, jwt_str, ts, key, iv, mode="online"):
    ah = f"{int(uid):x}".zfill(16)
    enc = AES.new(key, AES.MODE_CBC, iv).encrypt(pad(jwt_str.encode(), 16)).hex()
    th = f"{int(ts):x}"
    if len(th) % 2: th = "0" + th
    tsz = f"{len(enc)//2:02x}"
    pad_ = "00000" if mode == "chat" else "0000000000000"
    return f"9015{ah}{th}{pad_}{tsz}{enc}"

def _TuneSock(s):
    s.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
    try:
        s.setsockopt(socket.IPPROTO_TCP, socket.TCP_KEEPIDLE, 30)
        s.setsockopt(socket.IPPROTO_TCP, socket.TCP_KEEPINTVL, 10)
        s.setsockopt(socket.IPPROTO_TCP, socket.TCP_KEEPCNT, 3)
    except: pass


# ═══════════════════════════════════════════════════════════════════
# تسجيل دخول حساب
# ═══════════════════════════════════════════════════════════════════

async def login_account(uid, password):
    try:
        vc = await version_config()
        if not vc: return None, "version_config"
        rv, cv, su = vc
        tok = await get_access_token(uid, password)
        if not tok: return None, "token failed"
        oid, at, pl = tok
        dev = get_device_for_account(uid)
        payload = build_majorlogin_payload(oid, at, cv, dev)
        if not payload: return None, "build payload"
        ml = await send_majorlogin(payload, rv, su)
        if not ml: return None, "MajorLogin"
        url = ml.url or su
        if not url.startswith(("http://","https://")): url = "https://" + url
        ld = await GeTLoginDaTa(url, payload, ml.token)
        if not ld: return None, "GetLoginData"
        gl = parse_logindata(ld, ml.aes_ak, ml.iv_i)
        if not gl: return None, "parse_logindata"

        def gv(n):
            v = gl.get(n)
            if v is None: return None
            if isinstance(v, list): v = v[0]
            return v
        def gs(n):
            v = gv(n)
            return v.decode() if isinstance(v, bytes) else v

        fa = gs(14); ia = gs(32); name = gs(4) or ""
        if not fa or not ia: return None, "missing ip:port"
        ip, port = fa.split(":")
        ip2, port2 = ia.split(":")
        return {"uid": uid, "name": name, "jwt": ml.token, "ts": ml.server_time,
                "key": ml.aes_ak, "iv": ml.iv_i,
                "ip": ip, "port": port, "ip2": ip2, "port2": port2}, None
    except Exception as e:
        return None, str(e)


# ═══════════════════════════════════════════════════════════════════
# طلبات الصداقة (HTTP)
# ═══════════════════════════════════════════════════════════════════

def _enc_id(x):
    n = int(x); out = bytearray()
    while True:
        b = n & 0x7F; n >>= 7
        if n: b |= 0x80
        out.append(b)
        if not n: break
    return bytes(out).hex()

def enc_friend_payload(target_id):
    return "08c8b5cfea1810" + _enc_id(target_id) + "18012008"

def encrypt_hex(hex_str):
    return AES.new(AES_KEY, AES.MODE_CBC, AES_IV).encrypt(pad(bytes.fromhex(hex_str), AES.block_size)).hex()

async def send_friend_req(target_id, token):
    try:
        body = bytes.fromhex(encrypt_hex(enc_friend_payload(target_id)))
        r = await client.post("https://clientbp.ppmainecoonghj.com/RequestAddingFriend",
            headers={"Content-Type":"application/x-www-form-urlencoded","X-GA":"v1 1",
                "ReleaseVersion":"OB55","Host":"clientbp.ppmainecoonghj.com",
                "Accept-Encoding":"gzip, deflate",
                "User-Agent":"UnityPlayer/2018.4.12f1 (UnityWebRequest/1.0, libcurl/8.5.0-DEV)",
                "Connection":"keep-alive","Authorization":f"Bearer {token}",
                "X-Unity-Version":"2018.4.12f1","Accept":"*/*"},
            content=body, timeout=10)
        return r.status_code == 200
    except: return False


# ═══════════════════════════════════════════════════════════════════
# جلسة الدعوات (Socket)
# ═══════════════════════════════════════════════════════════════════

def _invite_session(acc, target_uid, stop_event):
    fails = 0
    while not stop_event.is_set():
        s = None
        try:
            s = socket.create_connection((acc["ip"], int(acc["port"])), timeout=15)
            s.settimeout(20)
            _TuneSock(s)
            s.sendall(bytes.fromhex(BuildAuthToken(acc["uid"], acc["jwt"], acc["ts"],
                                                    acc["key"], acc["iv"], mode="online")))
            time.sleep(0.4)
            pkt = SendSq(acc["uid"], target_uid, acc["key"], acc["iv"])
            s.settimeout(0.3)
            for _ in range(50):
                if stop_event.is_set(): break
                try:
                    s.sendall(pkt)
                    with SPAM_LOCK:
                        SPAM_STATS[target_uid]["invites_sent"] += 1
                        SPAM_STATS[target_uid]["total"] += 1
                except: break
                try:
                    r = s.recv(9999)
                    if not r or len(r) < 20:
                        fails += 1
                        if fails >= 3: break
                    else: fails = 0
                except socket.timeout: pass
                except: break
                time.sleep(0.15)
        except: pass
        finally:
            if s:
                try: s.close()
                except: pass
        if not stop_event.is_set():
            time.sleep(0.5)


# ═══════════════════════════════════════════════════════════════════
# combined_worker: 27 دعوات + 27 صداقة معاً
# ═══════════════════════════════════════════════════════════════════

async def combined_worker(target_uid, duration):
    SPAM_RUN[target_uid] = True
    SPAM_STATS[target_uid] = {"success":0, "failed":0, "total":0,
                               "friends_sent":0, "invites_sent":0}
    end_time = time.time() + duration
    loop = asyncio.get_running_loop()
    stop_event = threading.Event()

    # ─── Task 1: طلبات الصداقة (FRIEND_ACCOUNTS — 27 حساب) ───
    async def friend_task():
        while not stop_event.is_set() and time.time() < end_time:
            for uid_str, tok in list(FRIEND_TOKENS.items()):
                if stop_event.is_set() or time.time() >= end_time:
                    break
                ok = await send_friend_req(target_uid, tok)
                with SPAM_LOCK:
                    if ok:
                        SPAM_STATS[target_uid]["success"] += 1
                        SPAM_STATS[target_uid]["friends_sent"] += 1
                    else:
                        SPAM_STATS[target_uid]["failed"] += 1
                    SPAM_STATS[target_uid]["total"] += 1
                await asyncio.sleep(0.15)

    # ─── Task 2: دعوات الفريق (INVITE_ACCOUNTS — 27 حساب) ───
    async def invite_task():
        def run_one(acc):
            try: _invite_session(acc, target_uid, stop_event)
            except: pass
        tasks = [loop.run_in_executor(None, run_one, acc)
                 for acc in INVITE_ACCOUNTS if isinstance(acc, dict) and acc.get("ip")]
        if tasks:
            await asyncio.gather(*tasks, return_exceptions=True)

    try:
        await asyncio.gather(friend_task(), invite_task(), return_exceptions=True)
    finally:
        stop_event.set()
        SPAM_RUN[target_uid] = False


# ═══════════════════════════════════════════════════════════════════
# init_tokens — تسجيل دخول 27 + 27
# ═══════════════════════════════════════════════════════════════════

async def init_tokens():
    global INVITE_ACCOUNTS, FRIEND_ACCOUNTS, INVITE_TOKENS, FRIEND_TOKENS, FR_READY

    invite_raw, friend_raw = read_accounts()
    if not invite_raw and not friend_raw:
        print("❌ لا توجد حسابات في accounts.txt")
        return

    total = len(invite_raw) + len(friend_raw)

    print(f"{'='*60}")
    print(f"  🔐 تسجيل دخول {total} حساب...")
    print(f"{'='*60}\n")

    ready = 0
    counter = 0
    new_invite = []
    new_friend = []

    # ─── 1. حسابات الدعوات ───
    for i, (uid, pwd) in enumerate(invite_raw, 1):
        counter += 1
        print(f"┌─ [{counter}/{total}] 🎯 INVITE | {uid}")
        print(f"│  ⏳ جاري...", end="", flush=True)
        try:
            res, err = await asyncio.wait_for(login_account(uid, pwd), timeout=30)
        except asyncio.TimeoutError:
            print(f"\r│  ❌ timeout")
            print(f"└─{'─'*50}\n")
            continue
        if res:
            INVITE_TOKENS[str(uid)] = res["jwt"]
            new_invite.append(res)
            ready += 1
            print(f"\r│  ✅ {res.get('name','—')} | {res.get('uid','—')}")
            print(f"└─{'─'*50}\n")
        else:
            print(f"\r│  ❌ {err}")
            print(f"└─{'─'*50}\n")
        await asyncio.sleep(0.3)

    # ─── 2. حسابات الصداقة ───
    for i, (uid, pwd) in enumerate(friend_raw, 1):
        counter += 1
        print(f"┌─ [{counter}/{total}] 👥 FRIEND | {uid}")
        print(f"│  ⏳ جاري...", end="", flush=True)
        try:
            res, err = await asyncio.wait_for(login_account(uid, pwd), timeout=30)
        except asyncio.TimeoutError:
            print(f"\r│  ❌ timeout")
            print(f"└─{'─'*50}\n")
            continue
        if res:
            FRIEND_TOKENS[str(uid)] = res["jwt"]
            new_friend.append(res)
            ready += 1
            print(f"\r│  ✅ {res.get('name','—')} | {res.get('uid','—')}")
            print(f"└─{'─'*50}\n")
        else:
            print(f"\r│  ❌ {err}")
            print(f"└─{'─'*50}\n")
        await asyncio.sleep(0.3)

    INVITE_ACCOUNTS = new_invite
    FRIEND_ACCOUNTS = new_friend
    FR_READY = ready

    print(f"\n{'='*60}")
    print(f"  🎯 دعوات جاهزة:     {len(new_invite)}/{len(invite_raw)}")
    print(f"  👥 صداقة جاهزة:     {len(new_friend)}/{len(friend_raw)}")
    print(f"  📊 المجموع:         {ready}/{total}")
    print(f"{'='*60}\n")


# ═══════════════════════════════════════════════════════════════════
# API
# ═══════════════════════════════════════════════════════════════════

def check_key(req):
    return (req.query.get("api_key") or req.headers.get("X-API-Key")) == API_KEY


async def api_spam(request):
    if not check_key(request):
        return web.json_response({"ok": False, "error": "Invalid api_key"}, status=401)
    uid = request.query.get("uid", "").strip()
    minutes = int(request.query.get("minutes", "5"))
    if not uid.isdigit():
        return web.json_response({"ok": False, "error": "uid required"}, status=400)
    if SPAM_RUN.get(uid):
        return web.json_response({"ok": True, "message": "already running",
                                  "stats": SPAM_STATS.get(uid, {})})
    if not INVITE_ACCOUNTS and not FRIEND_ACCOUNTS:
        return web.json_response({"ok": False, "error": "no accounts ready"}, status=400)

    asyncio.create_task(combined_worker(uid, minutes * 60))
    return web.json_response({"ok": True, "message": "combined spam started",
        "target": uid, "mode": "27 invite + 27 friend",
        "duration_seconds": minutes * 60,
        "invite_accounts": len(INVITE_ACCOUNTS),
        "friend_accounts": len(FRIEND_ACCOUNTS)})


async def api_stop(request):
    if not check_key(request):
        return web.json_response({"ok": False, "error": "Invalid api_key"}, status=401)
    uid = request.query.get("uid", "").strip()
    if not uid.isdigit():
        return web.json_response({"ok": False, "error": "uid required"}, status=400)
    if not SPAM_RUN.get(uid):
        return web.json_response({"ok": False, "error": "not running"}, status=400)
    SPAM_RUN[uid] = False
    return web.json_response({"ok": True, "message": "stopped",
                              "stats": SPAM_STATS.get(uid, {})})


async def api_status(request):
    if not check_key(request):
        return web.json_response({"ok": False, "error": "Invalid api_key"}, status=401)
    uid = request.query.get("uid", "").strip()
    if uid:
        return web.json_response({"ok": True, "target": uid,
                                  "running": bool(SPAM_RUN.get(uid)),
                                  "stats": SPAM_STATS.get(uid, {}),
                                  "invite_accounts": len(INVITE_ACCOUNTS),
                                  "friend_accounts": len(FRIEND_ACCOUNTS),
                                  "accounts_ready": FR_READY})
    return web.json_response({"ok": True, "accounts_ready": FR_READY,
                              "invite_accounts": len(INVITE_ACCOUNTS),
                              "friend_accounts": len(FRIEND_ACCOUNTS),
                              "running": {k: bool(v) for k, v in SPAM_RUN.items() if v},
                              "stats": SPAM_STATS})


async def api_relogin(request):
    if not check_key(request):
        return web.json_response({"ok": False, "error": "Invalid api_key"}, status=401)
    await init_tokens()
    return web.json_response({"ok": True,
                              "invite_ready": len(INVITE_ACCOUNTS),
                              "friend_ready": len(FRIEND_ACCOUNTS),
                              "total_ready": FR_READY})


# ═══════════════════════════════════════════════════════════════════
# Health + Root (Railway)
# ═══════════════════════════════════════════════════════════════════

async def health_check(request):
    return web.json_response({
        "status": "ok",
        "invite_accounts": len(INVITE_ACCOUNTS),
        "friend_accounts": len(FRIEND_ACCOUNTS),
        "accounts_ready": FR_READY,
        "spam_running": len([k for k, v in SPAM_RUN.items() if v]),
    })


async def root_page(request):
    return web.Response(
        text=f"MA9BARA API is running ✅\n"
             f"Invite accounts: {len(INVITE_ACCOUNTS)}\n"
             f"Friend accounts: {len(FRIEND_ACCOUNTS)}\n"
             f"Total ready: {FR_READY}\n"
             f"Use /status?api_key=YOUR_KEY",
        content_type="text/plain"
    )


async def start_server():
    app = web.Application()
    app.router.add_get("/",         root_page)
    app.router.add_get("/health",   health_check)
    app.router.add_get("/spam",     api_spam)
    app.router.add_get("/stop",     api_stop)
    app.router.add_get("/status",   api_status)
    app.router.add_get("/relogin",  api_relogin)

    runner = web.AppRunner(app)
    await runner.setup()
    site = web.TCPSite(runner, API_HOST, API_PORT)
    await site.start()

    print(f"\n{'='*60}")
    print(f"  MA9BARA IS RUN => http://{API_HOST}:{API_PORT}")
    print(f"{'='*60}")
    print(f"  ROOT           : /")
    print(f"  HEALTH         : /health")
    print(f"  SPAM COMBINED  : /spam?uid=TARGET&minutes=5&api_key={API_KEY}")
    print(f"  STOP           : /stop?uid=TARGET&api_key={API_KEY}")
    print(f"  STATUS         : /status?api_key={API_KEY}")
    print(f"  RELOGIN        : /relogin?api_key={API_KEY}")
    print(f"  DEV BY KEEDA_UP => IG:keeda_gas")
    print(f"{'='*60}\n")


# ═══════════════════════════════════════════════════════════════════
# main
# ═══════════════════════════════════════════════════════════════════

async def main():
    os.system('cls' if os.name == 'nt' else 'clear')

    # 1. تسجيل الدخول
    await init_tokens()

    # 2. ملخص
    print(f"{'='*60}")
    print(f"  📋 ملخص:")
    print(f"{'='*60}")
    print(f"  🎯 حسابات الدعوات:    {len(INVITE_ACCOUNTS)}")
    print(f"  👥 حسابات الصداقة:    {len(FRIEND_ACCOUNTS)}")
    print(f"  📊 الإجمالي:          {FR_READY}")
    print(f"{'='*60}\n")

    # 3. بدء الخادم
    await start_server()

    while True:
        await asyncio.sleep(3600)


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        pass