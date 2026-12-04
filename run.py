# -*- coding: utf-8 -*-
"""
run.py —— 节点池清洗流水线（在 GitHub Actions 上每天跑一次）

流程：
  1. collect  拉全网订阅源，解析成 mihomo proxies
  2. probe    用 mihomo 内核并发测延迟 + 抽样测带宽，只留真能用的
  3. build    生成极简配置（2 个策略组），写到 dist/clash.yaml

用法：
  python run.py              # 全流程
  python run.py collect      # 只拉源
  python run.py probe        # 只测速（需已有 pool.json）
  python run.py build        # 只生成配置（需已有 alive.json）
"""
import base64
import collections
import io
import json
import os
import queue
import re
import shutil
import socket
import subprocess
import sys
import threading
import time
import urllib.parse
import urllib.request

import yaml

HERE = os.path.dirname(os.path.abspath(__file__))
POOL_JSON = os.path.join(HERE, "pool.json")
ALIVE_JSON = os.path.join(HERE, "alive.json")
DIST_DIR = os.path.join(HERE, "dist")
WORK = os.path.join(HERE, "_work")

API = "http://127.0.0.1:19090"
MIXED = 17890
TEST_URL = "https://www.gstatic.com/generate_204"
SPEED_URL = "https://speed.cloudflare.com/__down?bytes=30000000"
UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/120.0 Safari/537.36"

KEEP_TYPES = {"ss", "vmess", "vless", "trojan", "hysteria2", "hysteria", "tuic", "anytls"}


def log(msg):
    print(msg, flush=True)


# ----------------------------------------------------------------------------
# 1. 采集
# ----------------------------------------------------------------------------

def _b64(s):
    s = s.strip().replace("-", "+").replace("_", "/")
    s += "=" * (-len(s) % 4)
    try:
        return base64.b64decode(s).decode("utf-8", "ignore")
    except Exception:
        return ""


def parse_share_link(line):
    try:
        if line.startswith("ss://"):
            body = line[5:]
            name = ""
            if "#" in body:
                body, frag = body.split("#", 1)
                name = urllib.parse.unquote(frag)
            body = body.split("?")[0]
            if "@" in body:
                userpart, hostport = body.rsplit("@", 1)
                dec = _b64(userpart)
                method, password = (dec.split(":", 1) if ":" in dec else userpart.split(":", 1))
            else:
                dec = _b64(body)
                userpart, hostport = dec.rsplit("@", 1)
                method, password = userpart.split(":", 1)
            host, port = hostport.rsplit(":", 1)
            return {"name": name or f"{host}:{port}", "type": "ss", "server": host,
                    "port": int(port), "cipher": method, "password": password, "udp": True}

        if line.startswith("vmess://"):
            j = json.loads(_b64(line[8:]))
            port = int(j.get("port", 0))
            if not j.get("add") or not port:
                return None
            return {"name": j.get("ps") or f'{j["add"]}:{port}', "type": "vmess",
                    "server": j["add"], "port": port, "uuid": j.get("id", ""),
                    "alterId": int(j.get("aid", 0) or 0), "cipher": "auto",
                    "tls": str(j.get("tls", "")).lower() == "tls",
                    "servername": j.get("sni") or "", "network": j.get("net", "tcp") or "tcp",
                    "skip-cert-verify": True, "udp": True}

        if line.startswith("vless://"):
            u = urllib.parse.urlparse(line)
            if not u.hostname or not u.port:
                return None
            q = {k: v[0] for k, v in urllib.parse.parse_qs(u.query).items()}
            px = {"name": urllib.parse.unquote(u.fragment) or f"{u.hostname}:{u.port}",
                  "type": "vless", "server": u.hostname, "port": u.port,
                  "uuid": u.username or "", "udp": True, "skip-cert-verify": True}
            sec = q.get("security", "none")
            if sec in ("tls", "reality"):
                px["tls"] = True
                px["servername"] = q.get("sni") or q.get("host") or ""
                if sec == "reality":
                    px["reality-opts"] = {"public-key": q.get("pbk", ""),
                                          "short-id": q.get("sid", "")}
                    px["client-fingerprint"] = q.get("fp", "chrome")
            if q.get("flow"):
                px["flow"] = q["flow"]
            net = q.get("type", "tcp")
            if net == "ws":
                px["network"] = "ws"
                px["ws-opts"] = {"path": q.get("path", "/"),
                                 "headers": {"Host": q["host"]} if q.get("host") else {}}
            elif net == "grpc":
                px["network"] = "grpc"
                px["grpc-opts"] = {"grpc-service-name": q.get("serviceName", "")}
            else:
                px["network"] = "tcp"
            return px

        if line.startswith("trojan://"):
            u = urllib.parse.urlparse(line)
            if not u.hostname or not u.port:
                return None
            q = {k: v[0] for k, v in urllib.parse.parse_qs(u.query).items()}
            return {"name": urllib.parse.unquote(u.fragment) or f"{u.hostname}:{u.port}",
                    "type": "trojan", "server": u.hostname, "port": u.port,
                    "password": u.username or "", "udp": True, "skip-cert-verify": True,
                    "sni": q.get("sni") or q.get("peer") or ""}

        if line.startswith(("hysteria2://", "hy2://")):
            u = urllib.parse.urlparse(line)
            if not u.hostname or not u.port:
                return None
            q = {k: v[0] for k, v in urllib.parse.parse_qs(u.query).items()}
            return {"name": urllib.parse.unquote(u.fragment) or f"{u.hostname}:{u.port}",
                    "type": "hysteria2", "server": u.hostname, "port": u.port,
                    "password": u.username or "", "sni": q.get("sni", ""),
                    "skip-cert-verify": True}

        if line.startswith("tuic://"):
            u = urllib.parse.urlparse(line)
            if not u.hostname or not u.port:
                return None
            return {"name": urllib.parse.unquote(u.fragment) or f"{u.hostname}:{u.port}",
                    "type": "tuic", "server": u.hostname, "port": u.port,
                    "uuid": u.username or "", "password": u.password or "",
                    "skip-cert-verify": True}
    except Exception:
        return None
    return None


def load_source(url, timeout=25):
    """一个源可能返回 clash yaml、分享链接列表、或整段 base64"""
    req = urllib.request.Request(url, headers={"User-Agent": "clash-meta/1.19"})
    raw = urllib.request.urlopen(req, timeout=timeout).read()
    text = raw.decode("utf-8", "ignore")

    # 尝试 clash yaml
    try:
        d = yaml.safe_load(text)
        if isinstance(d, dict) and isinstance(d.get("proxies"), list):
            return d["proxies"]
    except Exception:
        pass

    # 尝试整段 base64
    if "://" not in text:
        dec = _b64(text)
        if "://" in dec:
            text = dec

    out = []
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        if "://" not in line:
            dec = _b64(line)
            if "://" not in dec:
                continue
            line = dec.strip().splitlines()[0].strip()
        px = parse_share_link(line)
        if px:
            out.append(px)
    return out


def collect():
    src_file = os.path.join(HERE, "sources.txt")
    urls = [l.strip() for l in io.open(src_file, encoding="utf-8")
            if l.strip() and not l.strip().startswith("#")]
    log(f"订阅源数量: {len(urls)}")

    # ---- 并发拉取（45 个源串行要 19 分钟，并发 30 秒搞定）----
    from concurrent.futures import ThreadPoolExecutor, as_completed
    import threading

    results = {}
    def fetch_one(idx_url):
        idx, url = idx_url
        try:
            return idx, url, load_source(url, timeout=12), None
        except Exception as e:
            return idx, url, None, type(e).__name__

    with ThreadPoolExecutor(max_workers=20) as ex:
        futs = [ex.submit(fetch_one, (i, u)) for i, u in enumerate(urls)]
        for f in as_completed(futs):
            idx, url, got, err = f.result()
            results[idx] = (url, got, err)

    nodes, seen = [], set()
    stat = []
    for i in sorted(results):
        url, got, err = results[i]
        name = urllib.parse.urlparse(url).netloc + urllib.parse.urlparse(url).path[-28:]
        if err or got is None:
            stat.append((name, 0, err or "err"))
            log(f"  [{i+1}/{len(urls)}] {name[:44]:46s} 失败 {err}")
            continue
        added = 0
        for px in got:
            if not isinstance(px, dict):
                continue
            if px.get("type") not in KEEP_TYPES:
                continue
            srv, port = px.get("server"), px.get("port")
            if not srv or not port:
                continue
            try:
                port = int(port)
            except (TypeError, ValueError):
                continue
            key = (str(srv), port, px["type"])
            if key in seen:
                continue
            seen.add(key)
            nm = str(px.get("name") or f"{srv}:{port}").strip()[:60]
            px["name"] = nm
            nodes.append(px)
            added += 1
        stat.append((name, added, "ok"))
        log(f"  [{i}/{len(urls)}] {name[:46]:48s} +{added:<5d} 累计 {len(nodes)}")

    # 重名去重（同名会让 mihomo 报错）
    counter = collections.Counter()
    for px in nodes:
        counter[px["name"]] += 1
        if counter[px["name"]] > 1:
            px["name"] = f'{px["name"]}#{counter[px["name"]]}'

    # 记录每个源的产出（给 prune.py 判断健康度）
    src_result = {}
    for i in sorted(results):
        url, got, err = results[i]
        src_result[url] = {"count": (len(got) if got else 0), "error": err}
    json.dump(src_result,
              io.open(os.path.join(HERE, "collect_result.json"), "w", encoding="utf-8"),
              ensure_ascii=False)

    json.dump(nodes, io.open(POOL_JSON, "w", encoding="utf-8"), ensure_ascii=False)
    log(f"\n采集完成：{len(nodes)} 个节点 -> pool.json")
    log("协议分布: " + str(dict(collections.Counter(n["type"] for n in nodes))))
    return nodes


# ----------------------------------------------------------------------------
# 2. 测速
# ----------------------------------------------------------------------------

def get_mihomo():
    os.makedirs(WORK, exist_ok=True)
    exe = os.path.join(WORK, "mihomo.exe" if sys.platform.startswith("win") else "mihomo")

    # 本地已有内核直接用（离线/复用）
    if os.path.exists(exe):
        return exe
    local = os.path.join(os.path.dirname(HERE), "tools", "mihomo",
                         "mihomo-windows-amd64-compatible.exe")
    if sys.platform.startswith("win") and os.path.exists(local):
        shutil.copy(local, exe)
        return exe

    ver = "v1.19.34"
    if sys.platform.startswith("win"):
        fname = f"mihomo-windows-amd64-compatible-{ver}.zip"
    else:
        fname = f"mihomo-linux-amd64-{ver}.gz"
    urls = [
        f"https://ghfast.top/https://github.com/MetaCubeX/mihomo/releases/download/{ver}/{fname}",
        f"https://github.com/MetaCubeX/mihomo/releases/download/{ver}/{fname}",
    ]
    import gzip
    import zipfile
    for u in urls:
        try:
            log(f"  下载内核: {u.split('/')[2]}")
            req = urllib.request.Request(u, headers={"User-Agent": "Mozilla/5.0"})
            data = urllib.request.urlopen(req, timeout=180).read()
            if fname.endswith(".zip"):
                zp = os.path.join(WORK, "mihomo.zip")
                open(zp, "wb").write(data)
                with zipfile.ZipFile(zp) as z:
                    for nm in z.namelist():
                        if nm.lower().endswith(".exe"):
                            open(exe, "wb").write(z.read(nm))
                            break
            else:
                raw = gzip.decompress(data) if data[:2] == b"\x1f\x8b" else data
                open(exe, "wb").write(raw)
            if not sys.platform.startswith("win"):
                os.chmod(exe, 0o755)
            return exe
        except Exception as e:
            log(f"  失败 {type(e).__name__}")
    raise RuntimeError("mihomo 内核下载失败")


def _api(path, timeout=8):
    return json.load(urllib.request.urlopen(API + path, timeout=timeout))


def _wait_api(sec=180):
    """内核加载大量节点需要时间，最多等 180 秒；每 15 秒打印一次进度"""
    for i in range(sec):
        try:
            _api("/version", timeout=3)
            if i > 0:
                log(f"  内核就绪（等了 {i}s）")
            return True
        except Exception:
            if i and i % 15 == 0:
                log(f"  等待内核... {i}s")
            time.sleep(1)
    return False


def probe(max_nodes=6000, max_test_bandwidth=400, batch_size=1200):
    """测延迟 + 测带宽（两阶段分离）

    阶段 1：分批测延迟（每批 1200 个，内核稳定）
    阶段 2：所有通过延迟的节点统一测带宽（不再每批只挑 25 个）

    这是关键改进：之前每批只挑最快 25 个测带宽，
    导致 100 多个通过延迟的节点被白白丢掉。
    """
    all_nodes = json.load(io.open(POOL_JSON, encoding="utf-8"))
    log(f"池中共 {len(all_nodes)} 个节点")

    # ---- TCP 预筛 ----
    try:
        import tcpscreen
        pool = tcpscreen.prescreen(
            all_nodes, timeout=6.0, concurrency=1500,
            top_n=max_nodes, log=log)
        if not pool:
            log("TCP 预筛后无可用节点，回退到原逻辑")
            pool = all_nodes[:max_nodes]
    except Exception as e:
        log(f"TCP 预筛失败（{type(e).__name__}: {e}），回退到原逻辑")
        pool = all_nodes[:max_nodes]

    log(f"预筛后共 {len(pool)} 个待测")

    byname = {n["name"]: n for n in pool}

    # ============ 阶段 1：分批测延迟 ============
    batches = [pool[i:i + batch_size] for i in range(0, len(pool), batch_size)]
    log(f"\n【阶段 1】测延迟，分 {len(batches)} 批")

    all_delays = {}
    for bi, batch in enumerate(batches, 1):
        log(f"  第 {bi}/{len(batches)} 批：{len(batch)} 个")
        delays = _probe_delay(batch, bi)
        all_delays.update(delays)
        log(f"  第 {bi} 批通过 {len(delays)} 个，累计 {len(all_delays)} 个")

    log(f"\n第一阶段完成：延迟通过 {len(all_delays)} 个")

    if not all_delays:
        return []

    # ============ 阶段 2：统一测带宽 ============
    passed = [(n, all_delays[n]) for n in all_delays if n in byname]
    passed.sort(key=lambda x: x[1])          # 按延迟排序（快的优先）

    # 只测延迟最快的 max_test_bandwidth 个（带宽测试串行，每个 4.5s）
    if len(passed) > max_test_bandwidth:
        log(f"\n【阶段 2】延迟通过 {len(passed)} 个，只测最快 {max_test_bandwidth} 个带宽")
        passed = passed[:max_test_bandwidth]
    else:
        log(f"\n【阶段 2】测带宽，候选 {len(passed)} 个")

    bw_batches = [passed[i:i + batch_size] for i in range(0, len(passed), batch_size)]
    log(f"  分 {len(bw_batches)} 批")

    alive = []
    for bi, batch in enumerate(bw_batches, 1):
        log(f"  带宽第 {bi}/{len(bw_batches)} 批：{len(batch)} 个")
        got = _probe_bandwidth(batch, byname, bi + 100)
        alive.extend(got)
        log(f"  带宽第 {bi} 批达标 {len(got)} 个，累计 {len(alive)} 个")

    # 去重（同名只留带宽最高的）
    seen = {}
    for n in alive:
        k = n["name"]
        if k not in seen or n.get("_bps", 0) > seen[k].get("_bps", 0):
            seen[k] = n
    final = sorted(seen.values(), key=lambda x: -x.get("_bps", 0))

    log(f"\n全部完成：{len(alive)} 个 → 去重后 {len(final)} 个")
    return final


def _probe_delay(nodes, batch_idx):
    """只测延迟（不测带宽）"""
    if not nodes:
        return {}

    os.makedirs(WORK, exist_ok=True)
    cfg = {
        "mixed-port": MIXED, "allow-lan": False, "mode": "global", "log-level": "warning",
        "external-controller": "127.0.0.1:19090", "secret": "",
        "proxies": nodes,
        "proxy-groups": [{"name": "ALL", "type": "url-test", "url": TEST_URL,
                          "interval": 3600, "tolerance": 5, "lazy": True,
                          "proxies": [n["name"] for n in nodes] + ["DIRECT"]}],
        "rules": ["MATCH,ALL"],
    }
    cfg_path = os.path.join(WORK, f"delay_{batch_idx}.yaml")
    io.open(cfg_path, "w", encoding="utf-8").write(
        yaml.safe_dump(cfg, allow_unicode=True, sort_keys=False,
                       default_flow_style=False, width=100000))

    exe = get_mihomo()
    proc = subprocess.Popen([exe, "-d", WORK, "-f", cfg_path],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        if not _wait_api():
            log("    内核未就绪，跳过")
            return {}

        d = _api("/proxies")["proxies"]
        skip = {"Selector", "URLTest", "Fallback", "LoadBalance", "Direct",
                "Reject", "Compatible", "Pass", "RejectDrop", "PassRule"}
        targets = [k for k, v in d.items() if v.get("type") not in skip]

        results, lock = {}, threading.Lock()
        q = queue.Queue()
        for n in targets:
            q.put(n)
        done = [0]

        def worker():
            while True:
                try:
                    n = q.get_nowait()
                except queue.Empty:
                    return
                path = (f"/proxies/{urllib.parse.quote(n)}/delay"
                        f"?timeout=3000&url={urllib.parse.quote(TEST_URL)}")
                try:
                    r = _api(path, timeout=8)
                    dl = r.get("delay", 0)
                except Exception:
                    dl = 0
                with lock:
                    done[0] += 1
                    if dl and dl > 0:
                        results[n] = dl

        ths = [threading.Thread(target=worker, daemon=True) for _ in range(200)]
        t0 = time.time()
        for t in ths:
            t.start()
        for t in ths:
            t.join()
        log(f"    延迟 {time.time()-t0:.0f}s，通过 {len(results)}")
        return results
    finally:
        try:
            proc.terminate()
            proc.wait(timeout=5)
        except Exception:
            try:
                proc.kill()
            except Exception:
                pass


def _probe_bandwidth(passed_pairs, byname, batch_idx):
    """测带宽（passed_pairs 是 [(name, delay)]）"""
    if not passed_pairs:
        return []

    nodes = [byname[n] for n, _ in passed_pairs if n in byname]
    if not nodes:
        return []

    os.makedirs(WORK, exist_ok=True)
    cfg = {
        "mixed-port": MIXED, "allow-lan": False, "mode": "global", "log-level": "warning",
        "external-controller": "127.0.0.1:19090", "secret": "",
        "proxies": nodes,
        "proxy-groups": [{"name": "ALL", "type": "url-test", "url": TEST_URL,
                          "interval": 3600, "tolerance": 5, "lazy": True,
                          "proxies": [n["name"] for n in nodes] + ["DIRECT"]}],
        "rules": ["MATCH,ALL"],
    }
    cfg_path = os.path.join(WORK, f"bw_{batch_idx}.yaml")
    io.open(cfg_path, "w", encoding="utf-8").write(
        yaml.safe_dump(cfg, allow_unicode=True, sort_keys=False,
                       default_flow_style=False, width=100000))

    exe = get_mihomo()
    proc = subprocess.Popen([exe, "-d", WORK, "-f", cfg_path],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    alive = []
    try:
        if not _wait_api():
            log("    内核未就绪，跳过")
            return []

        delay_map = dict(passed_pairs)

        def switch(name):
            body = json.dumps({"name": name}).encode()
            req = urllib.request.Request(API + "/proxies/GLOBAL", data=body, method="PUT",
                                         headers={"Content-Type": "application/json"})
            urllib.request.urlopen(req, timeout=10).read()

        def measure(sec=2.5):
            proxy = f"http://127.0.0.1:{MIXED}"
            op = urllib.request.build_opener(
                urllib.request.ProxyHandler({"http": proxy, "https": proxy}))
            t0 = time.time()
            got = 0
            try:
                r = op.open(urllib.request.Request(
                    SPEED_URL, headers={"User-Agent": UA, "Accept": "*/*"}), timeout=12)
                while time.time() - t0 < sec:
                    c = r.read(131072)
                    if not c:
                        break
                    got += len(c)
            except Exception:
                pass
            return got / max(time.time() - t0, 0.001)

        for nm, dl in passed_pairs:
            if nm not in byname:
                continue
            try:
                switch(nm)
                time.sleep(0.5)
                bps = measure()
            except Exception:
                bps = 0
            if bps > 8000:
                px = dict(byname[nm])
                px["_delay"] = dl
                px["_bps"] = int(bps)
                alive.append(px)
                log(f"    OK {bps*8/1048576:6.2f} Mbps  {dl:>4d}ms  {nm[:38]}")

        return alive
    finally:
        try:
            proc.terminate()
            proc.wait(timeout=5)
        except Exception:
            try:
                proc.kill()
            except Exception:
                pass


def _probe_batch(nodes, max_test_bandwidth, batch_idx=1):
    """单批测速（内核一次只装这一批）"""
    if not nodes:
        return []

    os.makedirs(WORK, exist_ok=True)
    cfg = {
        "mixed-port": MIXED, "allow-lan": False, "mode": "global", "log-level": "warning",
        "external-controller": "127.0.0.1:19090", "secret": "",
        "proxies": nodes,
        "proxy-groups": [{"name": "ALL", "type": "url-test", "url": TEST_URL,
                          "interval": 3600, "tolerance": 5, "lazy": True,
                          "proxies": [n["name"] for n in nodes] + ["DIRECT"]}],
        "rules": ["MATCH,ALL"],
    }
    cfg_path = os.path.join(WORK, f"test_{batch_idx}.yaml")
    io.open(cfg_path, "w", encoding="utf-8").write(
        yaml.safe_dump(cfg, allow_unicode=True, sort_keys=False,
                       default_flow_style=False, width=100000))

    exe = get_mihomo()
    log(f"  启动内核（第 {batch_idx} 批）...")
    proc = subprocess.Popen([exe, "-d", WORK, "-f", cfg_path],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        if not _wait_api():
            log("  内核 API 未就绪，跳过本批")
            return []

        d = _api("/proxies")["proxies"]
        skip = {"Selector", "URLTest", "Fallback", "LoadBalance", "Direct",
                "Reject", "Compatible", "Pass", "RejectDrop", "PassRule"}
        targets = [k for k, v in d.items() if v.get("type") not in skip]
        log(f"  内核加载 {len(targets)} 个")

        results, lock = {}, threading.Lock()
        q = queue.Queue()
        for n in targets:
            q.put(n)
        done = [0]

        def worker():
            while True:
                try:
                    n = q.get_nowait()
                except queue.Empty:
                    return
                path = (f"/proxies/{urllib.parse.quote(n)}/delay"
                        f"?timeout=3000&url={urllib.parse.quote(TEST_URL)}")
                try:
                    r = _api(path, timeout=8)
                    dl = r.get("delay", 0)
                except Exception:
                    dl = 0
                with lock:
                    done[0] += 1
                    if dl and dl > 0:
                        results[n] = dl

        ths = [threading.Thread(target=worker, daemon=True) for _ in range(200)]
        t0 = time.time()
        for t in ths:
            t.start()
        for t in ths:
            t.join()
        log(f"  延迟测试 {time.time()-t0:.0f}s，通过 {len(results)} 个")

        if not results:
            return []

        # 抽样测带宽
        byname = {n["name"]: n for n in nodes}
        order = sorted(results.items(), key=lambda x: x[1])[:max_test_bandwidth]

        def switch(name):
            body = json.dumps({"name": name}).encode()
            req = urllib.request.Request(API + "/proxies/GLOBAL", data=body, method="PUT",
                                         headers={"Content-Type": "application/json"})
            urllib.request.urlopen(req, timeout=10).read()

        def measure(sec=2.5):
            proxy = f"http://127.0.0.1:{MIXED}"
            op = urllib.request.build_opener(
                urllib.request.ProxyHandler({"http": proxy, "https": proxy}))
            t0 = time.time()
            got = 0
            try:
                r = op.open(urllib.request.Request(
                    SPEED_URL, headers={"User-Agent": UA, "Accept": "*/*"}), timeout=12)
                while time.time() - t0 < sec:
                    c = r.read(131072)
                    if not c:
                        break
                    got += len(c)
            except Exception:
                pass
            return got / max(time.time() - t0, 0.001)

        alive = []
        for name, dl in order:
            try:
                switch(name)
                time.sleep(0.6)
                bps = measure()
            except Exception:
                bps = 0
            if bps > 8000:
                px = dict(byname[name])
                px["_delay"] = dl
                px["_bps"] = int(bps)
                alive.append(px)
                log(f"    OK {bps*8/1048576:6.2f} Mbps  {dl:>4d}ms  {name[:40]}")

        return alive

    finally:
        try:
            proc.terminate()
            proc.wait(timeout=5)
        except Exception:
            try:
                proc.kill()
            except Exception:
                pass

# ----------------------------------------------------------------------------
# 3. 生成配置
# ----------------------------------------------------------------------------

def _ascii_name(s):
    """FlClash 解析带中文的 txt 会报 invalid leading UTF-8 octet，统一转 ASCII"""
    s = re.sub(r"[^\x20-\x7E]", "", str(s))
    s = re.sub(r"\s+", " ", s).strip(" -|")
    return s or "node"


# ---- 地区权重：从中国大陆访问，亚洲节点质量远高于欧美 ----
REGION_WEIGHT = {
    # 亚洲（低延迟、回程好）
    "JP": 1.00, "HK": 1.00, "SG": 0.95, "TW": 0.95, "KR": 0.95,
    "MY": 0.75, "TH": 0.70, "VN": 0.70, "PH": 0.65, "IN": 0.55,
    # 北美（绕地球半圈，晚高峰拥堵）
    "US": 0.45, "CA": 0.45,
    # 欧洲（更远）
    "DE": 0.35, "NL": 0.40, "FR": 0.35, "GB": 0.35, "IT": 0.30,
    "PL": 0.30, "RO": 0.30, "ES": 0.30, "SE": 0.30, "FI": 0.30,
    "CH": 0.30, "AT": 0.30, "RU": 0.30,
    # 其他
    "AU": 0.40, "BR": 0.20, "AR": 0.20, "ZA": 0.20,
}

# ---- IP 地理位置查询（不依赖节点名，准确率 95%+）----
ASIA_CODES = {"JP", "HK", "SG", "TW", "KR", "MO", "MY", "TH", "VN", "PH", "ID", "IN"}

def geo_lookup(servers, batch=90):
    """用 ip-api.com 批量查 IP 国家（免费版 45 次/分钟，batch 算 1 次）"""
    result = {}
    uniq = list(dict.fromkeys([s for s in servers if s]))
    for i in range(0, len(uniq), batch):
        chunk = uniq[i:i + batch]
        try:
            req = urllib.request.Request(
                "http://ip-api.com/batch?fields=query,countryCode",
                data=json.dumps([{"query": ip} for ip in chunk]).encode(),
                headers={"Content-Type": "application/json"})
            op = urllib.request.build_opener(urllib.request.ProxyHandler({}))
            resp = json.loads(op.open(req, timeout=25).read().decode())
            for item in resp:
                q = item.get("query")
                cc = item.get("countryCode") or "??"
                if q:
                    result[q] = cc
            log(f"  地理位置查询 {i+len(chunk)}/{len(uniq)} 完成")
        except Exception as e:
            log(f"  地理查询批次失败: {type(e).__name__}")
        time.sleep(1.2)   # 限速
    return result

def region_of(node):
    """从节点名里猜地区代码"""
    name = (node.get("name") or "") + " " + str(node.get("server") or "")
    up = name.upper()
    for code in ("HK", "JP", "SG", "TW", "KR", "US", "CA", "DE", "NL",
                 "FR", "GB", "IT", "PL", "RO", "ES", "SE", "FI", "CH",
                 "RU", "AU", "MY", "TH", "VN", "PH", "IN", "BR", "AR", "ZA"):
        if code in up:
            return code
    # 常见国家英文名
    for code, kw in [("JP","JAPAN"),("HK","HONG"),("SG","SINGAPORE"),("TW","TAIWAN"),
                     ("KR","KOREA"),("US","UNITED STATE"),("DE","GERMANY"),
                     ("NL","NETHERLAND"),("FR","FRANCE"),("GB","BRITAIN")]:
        if kw in up:
            return code
    return "??"

def score(node):
    """综合评分：带宽为主，地区权重放大，延迟惩罚"""
    bps = node.get("_bps", 0) / 1048576.0          # MB/s
    delay = node.get("_delay", 999)
    w = REGION_WEIGHT.get(region_of(node), 0.40)
    return bps * w / (1 + delay / 300.0)


def build(max_nodes=120):
    alive = json.load(io.open(ALIVE_JSON, encoding="utf-8")) if os.path.exists(ALIVE_JSON) else []
    if not alive:
        log("没有可用节点，使用兜底节点 + WARP")

    proxies, names = [], []
    seen = set()

    def add(px, alias=None):
        nm = _ascii_name(alias or px["name"])
        base, k = nm, 2
        while nm in seen:
            nm = f"{base}-{k}"
            k += 1
        seen.add(nm)
        q = {k2: v for k2, v in px.items() if not k2.startswith("_")}
        q["name"] = nm
        proxies.append(q)
        names.append(nm)

    # 1) 实测可用节点；若一个都没有，用 assets/fallback.yaml 兜底
    if alive:
        for px in alive[:max_nodes]:
            mbps = int(px["_bps"] * 8 / 1048576)
            reg = px.get("_region", "??")
            add(px, f'{reg}-{px["name"][:18]} {mbps}M {px["_delay"]}ms')
    else:
        fb = os.path.join(HERE, "assets", "fallback.yaml")
        if os.path.exists(fb):
            items = (yaml.safe_load(io.open(fb, encoding="utf-8")) or {}).get("proxies", [])
            for px in items:
                add(px, px.get("name") or "fallback")
            log(f"  使用兜底节点 {len(items)} 个")

    # 2) WARP（Cloudflare 官方，不失效）
    warp_file = os.path.join(HERE, "assets", "warp.yaml")
    if os.path.exists(warp_file):
        for w in (yaml.safe_load(io.open(warp_file, encoding="utf-8")) or {}).get("proxies", []):
            add(w, "WARP-CF")
    else:
        add({
            "type": "wireguard", "server": "162.159.192.9", "port": 2408,
            "ip": "172.16.0.2",
            "private-key": "MDu1BL3B2IqNF+GliBdV28jBqHS3S8ZgmC/eIkAKMJM=",
            "public-key": "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=",
            "reserved": [242, 213, 200], "mtu": 1280, "udp": True,
        }, "WARP-CF")

    # 3) 自建 Hysteria2（有 assets/hy2.yaml 才加，放最前面优先用）
    hy2_names = []
    hy2_file = os.path.join(HERE, "assets", "hy2.yaml")
    if os.path.exists(hy2_file):
        for h in (yaml.safe_load(io.open(hy2_file, encoding="utf-8")) or {}).get("proxies", []):
            before = len(names)
            add(h, h.get("name") or "SelfHost-Hy2")
            hy2_names = names[before:]

    # ---- 完整策略组 + 分流规则（10 组 + 40 条规则）----
    pool = list(dict.fromkeys(hy2_names + names))
    if not pool:
        pool = ["DIRECT"]
    top8 = pool[:8] if len(pool) >= 8 else list(pool)

    cfg = {
        "mixed-port": 7890,
        "socks-port": 7891,
        "allow-lan": True,
        "bind-address": "*",
        "mode": "rule",
        "log-level": "warning",
        "ipv6": False,
        "external-controller": "127.0.0.1:9090",
        "dns": {
            "enable": True,
            "ipv6": False,
            "enhanced-mode": "fake-ip",
            "fake-ip-range": "198.18.0.1/16",
            "nameserver": ["223.5.5.5", "119.29.29.29", "8.8.8.8"],
        },
        "proxies": proxies,
        "proxy-groups": [
            {"name": "🚀 节点选择", "type": "select",
             "proxies": ["♻️ 自动选择", "🔯 故障转移"] + pool + ["DIRECT"]},
            {"name": "♻️ 自动选择", "type": "url-test",
             "url": TEST_URL, "interval": 300, "tolerance": 50, "lazy": False,
             "proxies": pool},
            {"name": "🔯 故障转移", "type": "fallback",
             "url": TEST_URL, "interval": 300, "proxies": top8},
            {"name": "🌍 国外媒体", "type": "select",
             "proxies": ["🚀 节点选择", "♻️ 自动选择", "DIRECT"]},
            {"name": "📲 电报消息", "type": "select",
             "proxies": ["🚀 节点选择", "♻️ 自动选择", "DIRECT"]},
            {"name": "Ⓜ️ 微软服务", "type": "select",
             "proxies": ["DIRECT", "🚀 节点选择"]},
            {"name": "🍎 苹果服务", "type": "select",
             "proxies": ["DIRECT", "🚀 节点选择"]},
            {"name": "🎯 全球直连", "type": "select",
             "proxies": ["DIRECT", "🚀 节点选择"]},
            {"name": "🛑 广告拦截", "type": "select",
             "proxies": ["REJECT", "DIRECT"]},
            {"name": "🐟 漏网之鱼", "type": "select",
             "proxies": ["🚀 节点选择", "DIRECT"]},
        ],
        "rules": [
            "GEOIP,LAN,🎯 全球直连,no-resolve",
            "DOMAIN-SUFFIX,doubleclick.net,🛑 广告拦截",
            "DOMAIN-SUFFIX,googlesyndication.com,🛑 广告拦截",
            "DOMAIN-SUFFIX,googleadservices.com,🛑 广告拦截",
            "DOMAIN-SUFFIX,adservice.google.com,🛑 广告拦截",
            "DOMAIN-SUFFIX,telegram.org,📲 电报消息",
            "DOMAIN-SUFFIX,t.me,📲 电报消息",
            "DOMAIN-SUFFIX,tdesktop.com,📲 电报消息",
            "DOMAIN-SUFFIX,telegram.me,📲 电报消息",
            "GEOIP,telegram,📲 电报消息,no-resolve",
            "DOMAIN-SUFFIX,youtube.com,🌍 国外媒体",
            "DOMAIN-SUFFIX,googlevideo.com,🌍 国外媒体",
            "DOMAIN-SUFFIX,ytimg.com,🌍 国外媒体",
            "DOMAIN-SUFFIX,ggpht.com,🌍 国外媒体",
            "DOMAIN-SUFFIX,youtu.be,🌍 国外媒体",
            "DOMAIN-SUFFIX,netflix.com,🌍 国外媒体",
            "DOMAIN-SUFFIX,nflxvideo.net,🌍 国外媒体",
            "DOMAIN-SUFFIX,nflximg.net,🌍 国外媒体",
            "DOMAIN-SUFFIX,disneyplus.com,🌍 国外媒体",
            "DOMAIN-SUFFIX,hbomax.com,🌍 国外媒体",
            "DOMAIN-SUFFIX,spotify.com,🌍 国外媒体",
            "DOMAIN-SUFFIX,tiktokv.com,🌍 国外媒体",
            "DOMAIN-SUFFIX,microsoft.com,Ⓜ️ 微软服务",
            "DOMAIN-SUFFIX,office.com,Ⓜ️ 微软服务",
            "DOMAIN-SUFFIX,live.com,Ⓜ️ 微软服务",
            "DOMAIN-SUFFIX,bing.com,Ⓜ️ 微软服务",
            "DOMAIN-SUFFIX,msn.com,Ⓜ️ 微软服务",
            "DOMAIN-SUFFIX,skype.com,Ⓜ️ 微软服务",
            "DOMAIN-SUFFIX,apple.com,🍎 苹果服务",
            "DOMAIN-SUFFIX,icloud.com,🍎 苹果服务",
            "DOMAIN-SUFFIX,cdn-apple.com,🍎 苹果服务",
            "DOMAIN-SUFFIX,mzstatic.com,🍎 苹果服务",
            "DOMAIN-SUFFIX,cn,🎯 全球直连",
            "DOMAIN-SUFFIX,bilibili.com,🎯 全球直连",
            "DOMAIN-SUFFIX,qq.com,🎯 全球直连",
            "DOMAIN-SUFFIX,taobao.com,🎯 全球直连",
            "DOMAIN-SUFFIX,alipay.com,🎯 全球直连",
            "DOMAIN-SUFFIX,baidu.com,🎯 全球直连",
            "DOMAIN-SUFFIX,jd.com,🎯 全球直连",
            "DOMAIN-SUFFIX,zhihu.com,🎯 全球直连",
            "DOMAIN-SUFFIX,weibo.com,🎯 全球直连",
            "DOMAIN-SUFFIX,163.com,🎯 全球直连",
            "GEOIP,CN,🎯 全球直连",
            "MATCH,🐟 漏网之鱼",
        ],
    }

    os.makedirs(DIST_DIR, exist_ok=True)
    body = yaml.safe_dump(cfg, allow_unicode=True, sort_keys=False,
                          default_flow_style=False, width=100000)
    header = ("# auto-generated " + time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime()) + "\n"
              f"# available {len(alive)} nodes after cleaning\n"
              f"# {len(proxies)} proxies / {len(cfg['proxy-groups'])} groups / {len(cfg['rules'])} rules\n")
    out = os.path.join(DIST_DIR, "clash.yaml")
    io.open(out, "w", encoding="utf-8", newline="\n").write(header + body)

    # 同时输出一份「排版更漂亮」的完整版（供订阅用）
    out2 = os.path.join(DIST_DIR, "clash-pro.yaml")
    io.open(out2, "w", encoding="utf-8", newline="\n").write(header + body)

    # 订阅用 base64
    b64 = base64.b64encode((header + body).encode()).decode()
    io.open(os.path.join(DIST_DIR, "sub.txt"), "w", encoding="ascii").write(b64)

    log(f"已生成 {out}")
    log(f"  节点 {len(proxies)} 个，策略组 {len(cfg['proxy-groups'])} 个，规则 {len(cfg['rules'])} 条")
    return out


if __name__ == "__main__":
    stage = sys.argv[1] if len(sys.argv) > 1 else "all"
    t0 = time.time()
    if stage in ("all", "collect"):
        collect()
    if stage in ("all", "probe"):
        probe()
    if stage in ("all", "build"):
        build()
    log(f"\n总耗时 {time.time()-t0:.0f}s")
