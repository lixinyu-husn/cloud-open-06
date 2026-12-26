#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Second-pass static-only download & triage of existing closed-source QQ group-join tools.
Disposable cloud runner only. NEVER executes samples, NEVER transfers them to Windows host.
"""
import hashlib, json, os, re, ssl, struct, time, urllib.parse, urllib.request
from pathlib import Path

BASE = Path("/tmp/qqgrp_closed2")
BASE.mkdir(parents=True, exist_ok=True)
CTX = ssl._create_unverified_context()
UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36"

PAGES = [
    ("千鱼QQ群搜索与批量加群专家", "https://www.crsky.com/soft/24506.html"),
    ("小烤包2014QQ批量自动加群", "https://www.crsky.com/soft/70869.html"),
    ("戈壁QQ自动批量加群加好友", "https://www.crsky.com/soft/73630.html"),
    ("阿杰模拟加群软件", "https://www.crsky.com/soft/80604.html"),
    ("天缘QQ批量加群软件", "https://www.crsky.com/soft/69518.html"),
    ("十二路QQ批量加群软件", "https://www.crsky.com/soft/68622.html"),
    ("精软QQ批量加群软件", "https://www.crsky.com/soft/73765.html"),
    ("易信QQ批量加群工具", "https://www.crsky.com/soft/41050.html"),
    ("随风QQ全自动加群", "https://www.crsky.com/soft/45664.html"),
    ("小汉堡免费批量QQ加群", "https://www.crsky.com/soft/70716.html"),
]
DIRECT = [
    ("白纸Robot", "https://www.jb51.net/201307/game/bzrobot_94138.rar"),
]
DANGER_KEYS = ["password", "passwd", "login.qq", "cookie", "token", "cmd.exe", "powershell",
               "regedit", "CurrentVersion\\Run", "svchost", "backdoor", "trojan", "keylog",
               "inject", "ransom", "encrypt", "bitcoin", "wallet", "upx", "themida", "vmp",
               "CreateRemoteThread", "VirtualAllocEx", "WriteProcessMemory", "http://", "https://",
               "qqgroup", "加群", "验证码", "打码", "群号", "采集"]

def fetch(url, timeout=20, maxbytes=40_000_000, ref=None):
    h = {"User-Agent": UA, "Accept": "*/*", "Accept-Language": "zh-CN,zh;q=0.9"}
    if ref:
        h["Referer"] = ref
    req = urllib.request.Request(url, headers=h)
    with urllib.request.urlopen(req, timeout=timeout, context=CTX) as r:
        return r.status, r.headers, r.read(maxbytes)

def pe_info(b):
    if len(b) < 0x40 or b[:2] != b'MZ':
        return {"format": "NOT_MZ", "magic": b[:16].hex()}
    off = struct.unpack_from('<I', b, 0x3C)[0]
    if off + 24 > len(b) or b[off:off+4] != b'PE\x00\x00':
        return {"format": "MZ_NO_PE"}
    machine, nsec, ts = struct.unpack_from('<HHI', b, off+4)
    opt_off = off + 24
    opt_size = struct.unpack_from('<H', b, off+20)[0]
    dllchars = struct.unpack_from('<H', b, opt_off+70)[0] if opt_size >= 72 and opt_off+72 <= len(b) else 0
    secs = []
    for i in range(min(nsec, 24)):
        so = opt_off + opt_size + i*40
        if so+40 <= len(b):
            secs.append(b[so:so+8].rstrip(b'\x00').decode('ascii', 'replace'))
    return {"format": "PE", "machine": hex(machine), "sections": secs,
            "pe_timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(ts)) if ts else "0",
            "aslr": bool(dllchars & 0x40), "dep": bool(dllchars & 0x100)}

def triage(title, name, b):
    rec = {"tool": title, "sample": name, "size": len(b),
           "sha256": hashlib.sha256(b).hexdigest(), "md5": hashlib.md5(b).hexdigest(),
           "pe": pe_info(b)}
    strs = [s.decode('ascii', 'ignore') for s in re.findall(rb'[\x20-\x7e]{5,}', b)]
    strs += [s.decode('utf-16le', 'ignore') for s in re.findall(rb'(?:[\x20-\x7e]\x00){4,}', b)]
    blob = '\n'.join(strs)
    rec["urls"] = sorted(set(re.findall(r'https?://[^\s\x00-\x1f"<>]{4,160}', blob)))[:30]
    rec["ips"] = sorted(set(re.findall(r'\b(?:\d{1,3}\.){3}\d{1,3}\b', blob)))[:20]
    hits = sorted(set(s[:160] for s in strs if any(k.lower() in s.lower() for k in DANGER_KEYS)))
    rec["danger_key_hits"] = hits[:40]
    rec["danger_key_total"] = len(hits)
    rec["packer_hints"] = sorted(set(k for k in ("UPX", "Themida", "VMProtect", "ASPack", "MPRESS", "Enigma")
                                      if k.lower() in b.lower()))
    try:
        import shutil, subprocess
        fp = BASE / (re.sub(r'[^A-Za-z0-9_.-]', '_', title)[:40] + "_" + rec["sha256"][:8] + ".bin")
        fp.write_bytes(b)
        if shutil.which("clamscan"):
            p = subprocess.run(["clamscan", "--no-summary", str(fp)], capture_output=True, text=True, timeout=60)
            rec["clamav"] = (p.stdout + p.stderr)[-500:]
        else:
            rec["clamav"] = "not_installed"
        # 7z / unzip listing ONLY (no execution)
        if shutil.which("7z"):
            p = subprocess.run(["7z", "l", str(fp)], capture_output=True, text=True, timeout=60)
            rec["archive_list"] = (p.stdout + p.stderr)[-1500:]
    except Exception as e:
        rec["analysis_err"] = type(e).__name__
    return rec

def main():
    res = {"direct": [], "pages": [], "feijipan": {}}
    for title, url in DIRECT:
        r = {"tool": title, "url": url}
        try:
            st, h, b = fetch(url, ref="https://www.jb51.net/softs/94138.html")
            r["http"] = st
            if st == 200 and len(b) > 1024:
                r["triage"] = triage(title, url.rsplit("/", 1)[-1], b)
            else:
                r["note"] = "binary unavailable or too small"
        except Exception as e:
            r["error"] = f"{type(e).__name__}: {str(e)[:200]}"
        res["direct"].append(r)
        print("DIRECT", title, r.get("http"), r.get("error", ""), flush=True)

    for title, url in PAGES:
        r = {"tool": title, "page": url}
        try:
            st, h, b = fetch(url, timeout=15, maxbytes=2_000_000)
            txt = b.decode('utf-8', 'replace')
            if 'charset=gb' in txt[:2000].lower():
                txt = b.decode('gb18030', 'replace')
            r["http"] = st
            # Look for down-section and JS-generated download URLs
            down_part = txt[txt.find('id="down"')-200:txt.find('id="down"')+8000] if 'id="down"' in txt else txt[-12000:]
            pat = r'''(?:href|src|url|downurl|downUrl|data-url)\s*[=:]\s*["']?([^"'\s<>]+)'''
            cands = []
            for m in re.finditer(pat, down_part, re.I):
                u = urllib.parse.urljoin(url, m.group(1).strip().strip("'\""))
                if re.search(r'\.(exe|zip|rar|7z)|/down/|down\.php|down\.asp', u, re.I) and u not in cands:
                    cands.append(u)
            r["down_candidates"] = cands[:12]
            r["down_section_hits"] = [ln.strip()[:220] for ln in down_part.splitlines()
                                      if re.search(r'down|rar|zip|exe|地址|下载', ln, re.I)][:12]
            for lu in cands[:3]:
                try:
                    s2, h2, b2 = fetch(lu, timeout=25, ref=url)
                    if s2 == 200 and len(b2) > 2048:
                        r["sample_url"] = lu
                        r["triage"] = triage(title, lu.rsplit("/", 1)[-1], b2)
                        break
                except Exception as e:
                    r.setdefault("dl_errors", []).append(f"{lu}: {type(e).__name__}")
        except Exception as e:
            r["error"] = f"{type(e).__name__}: {str(e)[:200]}"
        res["pages"].append(r)
        print("PAGE", title, r.get("http"), "cands", len(r.get("down_candidates", [])),
              "sample", bool(r.get("triage")), flush=True)

    # Feijipan SPA API discovery (read-only)
    try:
        st, h, b = fetch("https://share.feijipan.com/js/app.af9fef98.js", timeout=20, maxbytes=3_000_000)
        js = b.decode('utf-8', 'replace')
        apis = sorted(set(re.findall(r'["\'](/api/[^"\']{3,120})["\']', js)))
        res["feijipan"] = {"app_js_http": st, "apis": apis[:40],
                           "share_endpoints": [x for x in apis if 'share' in x.lower()][:20]}
    except Exception as e:
        res["feijipan"] = {"error": f"{type(e).__name__}: {str(e)[:200]}"}

    out = Path(os.environ.get("CLOUD_RESULT_DIR", ".")) / "closed_probe2.json"
    out.write_text(json.dumps(res, ensure_ascii=False, indent=2), encoding="utf-8")
    print("DONE ->", out, flush=True)

if __name__ == "__main__":
    main()
