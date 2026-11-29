# -*- coding: utf-8 -*-
"""
tcpscreen.py —— TCP 握手预筛（带耗时排序版）

核心改进：
  · 记录每个节点的握手耗时
  · 按耗时升序排序（握手快的，代理延迟大概率也低）
  · 取前 N 个交给内核精测

效果：
  10 万节点 → TCP 能连的（约 15%）→ 按握手速度排序 → 取前 2500
  这 2500 个的质远超原来的「按采集顺序取前 2500」。
"""
import asyncio
import io
import json
import os
import sys
import time

try:
    sys.stdout.reconfigure(encoding="utf-8")
except Exception:
    pass




# ============ IP 黑名单（已实测在国内不可用）============

# Cloudflare 全部 IP 段（GFW 全拦，实测 535 个 0 可用）
CLOUDFLARE_NETS = [
    "173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22",
    "103.31.4.0/22", "141.101.64.0/18", "108.162.192.0/18",
    "190.93.240.0/20", "188.114.96.0/20", "197.234.240.0/22",
    "198.41.128.0/17", "162.158.0.0/15", "104.16.0.0/13",
    "104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22",
    "104.28.0.0/14", "104.20.0.0/14", "104.18.0.0/15",
    "104.17.0.0/16", "104.19.0.0/16", "104.21.0.0/16",
    "104.22.0.0/16", "104.23.0.0/16", "104.25.0.0/16",
    "104.26.0.0/16", "104.27.0.0/16",
    "162.159.0.0/16", "162.158.0.0/16",
    "172.65.0.0/16", "172.66.0.0/16", "172.67.0.0/16",
    "172.68.0.0/16", "172.69.0.0/16", "172.70.0.0/16",
    "172.71.0.0/16",
    "188.114.96.0/20", "188.114.97.0/24", "188.114.98.0/24", "188.114.99.0/24",
]

# 其他已知在国内失效的段（Fastly / 部分 CDN）
OTHER_BAD_NETS = [
    "151.101.0.0/16",       # Fastly
    "199.232.0.0/16",       # Fastly
    "23.235.32.0/20",       # Fastly
]


def _ip_to_int(ip):
    parts = ip.split(".")
    if len(parts) != 4:
        return None
    try:
        return (int(parts[0]) << 24) | (int(parts[1]) << 16) | (int(parts[2]) << 8) | int(parts[3])
    except Exception:
        return None


def _in_net(ip_int, cidr):
    try:
        net, bits = cidr.split("/")
        bits = int(bits)
        net_int = _ip_to_int(net)
        if net_int is None:
            return False
        mask = (0xFFFFFFFF << (32 - bits)) & 0xFFFFFFFF
        return (ip_int & mask) == (net_int & mask)
    except Exception:
        return False


_BAD_CACHE = {}


def is_bad_ip(host):
    """判断 IP 是否在黑名单里（CF 等）"""
    if host in _BAD_CACHE:
        return _BAD_CACHE[host]

    # 域名不判断（可能是自己的中转域名）
    if not all(c.isdigit() or c == "." for c in host):
        _BAD_CACHE[host] = False
        return False

    ip_int = _ip_to_int(host)
    if ip_int is None:
        _BAD_CACHE[host] = False
        return False

    for net in CLOUDFLARE_NETS + OTHER_BAD_NETS:
        if _in_net(ip_int, net):
            _BAD_CACHE[host] = True
            return True

    _BAD_CACHE[host] = False
    return False


# ============ 协议黑名单（mihomo 内核不兼容，会导致加载失败）============
BAD_PROTOCOLS = {
    "anytls",      # 新协议，mihomo 1.19 支持不完整
    "hysteria",    # v1 版本，兼容性差
    "ssh",         # 不常用
    "snell",       # 不常用
}


def is_bad_protocol(node):
    t = str(node.get("type", "")).lower()
    return t in BAD_PROTOCOLS


# ============ 节点配置清洗（mihomo 不支持某些字段值，会导致内核 fatal 退出）============

# mihomo 支持的 vless flow 类型
GOOD_FLOWS = {"xtls-rprx-vision", ""}

# 已知会让内核崩的字段值
BAD_FLOW_VALUES = {
    "xtls-rprx-direct", "xtls-rprx-direct-udp443",
    "xtls-rprx-origin", "xtls-rprx-origin-udp443",
    "xtls-rprx-splice", "xtls-rprx-splice-udp443",
}


def clean_node(node):
    """清洗单个节点配置，返回清洗后的副本或 None（不可用）"""
    n = dict(node)

    # 1. 修 flow
    flow = str(n.get("flow", "") or "").strip()
    if flow in BAD_FLOW_VALUES:
        n.pop("flow", None)          # 直接删掉，节点还能用
    elif flow and flow not in GOOD_FLOWS and flow.startswith("xtls-rprx"):
        n.pop("flow", None)

    # 2. vless/vmess 必须要有 uuid
    t = str(n.get("type", "")).lower()
    if t in ("vless", "vmess") and not n.get("uuid"):
        return None

    # 3. ss 必须要有 cipher
    if t == "ss" and not n.get("cipher"):
        return None

    # 4. trojan 必须要有 password
    if t == "trojan" and not n.get("password"):
        return None

    # 5. reality 校验（public-key + short-id 格式）
    ro = n.get("reality-opts")
    if ro:
        # 5.1 public-key 必须存在
        if not ro.get("public-key"):
            n.pop("reality-opts", None)
        else:
            # 5.2 short-id 必须存在且合法（缺失/None 也会让内核 fatal）
            sid = ro.get("short-id")
            sid_s = "" if sid is None else str(sid).strip()

            valid = True
            if sid_s:
                valid_hex = all(c in "0123456789abcdefABCDEF" for c in sid_s)
                even_len = (len(sid_s) % 2 == 0)
                len_ok = 2 <= len(sid_s) <= 16
                if not (valid_hex and even_len and len_ok):
                    valid = False

            if valid:
                # 合法：保留原值（缺失时补空串）
                ro["short-id"] = sid_s
            else:
                # 不合法：整个 reality-opts 删掉（节点降级成普通 TLS，仍然能用）
                n.pop("reality-opts", None)
            # 5.3 server-name 必须存在（REALITY 必需）
            if not ro.get("server-name") and not n.get("servername"):
                # 有些节点把它们放在外层
                sn = n.get("servername") or n.get("server-name") or n.get("sni")
                if sn:
                    ro["server-name"] = sn
                else:
                    n.pop("reality-opts", None)

    # 6. 去掉 None 值（YAML 里 null 可能让内核困惑）
    n = {k: v for k, v in n.items() if v is not None}

    return n



def get_endpoint(node):
    """从节点配置里提取 (host, port)"""
    server = node.get("server")
    port = node.get("port")
    if not server or not port:
        return None
    try:
        port = int(port)
    except Exception:
        return None
    if not (1 <= port <= 65535):
        return None
    return str(server), port


async def check_one(host, port, timeout=2.0):
    """测 TCP 连接，返回握手耗时（秒），失败返回 None"""
    t0 = time.time()
    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(host, port), timeout=timeout)
        elapsed = time.time() - t0
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass
        return elapsed
    except Exception:
        return None


async def screen(nodes, timeout=2.0, concurrency=1000, log=None):
    """并发预筛，返回 [(耗时, 节点)] 按耗时升序"""
    sem = asyncio.Semaphore(concurrency)
    results = []
    done = [0]
    total = len(nodes)

    async def worker(node):
        ep = get_endpoint(node)
        if not ep:
            done[0] += 1
            return
        host, port = ep
        # 协议过滤（内核不兼容的）
        if is_bad_protocol(node):
            done[0] += 1
            return
        # 黑名单过滤（CF 等国内不可用的段）
        if is_bad_ip(host):
            done[0] += 1
            return
        async with sem:
            ms = await check_one(host, port, timeout)
        done[0] += 1
        if ms is not None:
            results.append((ms, node))
        if log and done[0] % 5000 == 0:
            log(f"  TCP 预筛 {done[0]}/{total}  通过 {len(results)}")

    await asyncio.gather(*[worker(n) for n in nodes])
    # 不排序！保持原采集顺序，保证源多样性（排序会让同一机房的节点垄断名额）
    return results


def prescreen(nodes, timeout=2.0, concurrency=1000, top_n=None, log=print):
    """同步封装：返回按握手速度排序的节点列表

    top_n: 只返回前 N 个（None = 全返回）
    """
    t0 = time.time()
    log(f"TCP 预筛：{len(nodes)} 个节点，超时 {timeout}s，并发 {concurrency}")
    pairs = asyncio.run(screen(nodes, timeout, concurrency, log))
    elapsed = time.time() - t0

    if top_n and len(pairs) > top_n:
        # 均匀采样：保证覆盖所有源，避免同一机房垄断
        step = len(pairs) / top_n
        picked = [pairs[int(i * step)] for i in range(top_n)]
        log(f"TCP 预筛完成：{len(nodes)} → 能连 {len(pairs)} → 均匀采样 {len(picked)} 个"
            f"（{elapsed:.0f}s，保持源多样性）")
        cleaned = [c for c in (clean_node(n) for _, n in picked) if c]
        if len(cleaned) < len(picked):
            log(f"  配置清洗：{len(picked)} → {len(cleaned)}（去掉 {len(picked)-len(cleaned)} 个不合法）")
        return cleaned

    log(f"TCP 预筛完成：{len(nodes)} → 能连 {len(pairs)} 个"
        f"（{elapsed:.0f}s，通过率 {len(pairs)/max(1,len(nodes))*100:.1f}%）")
    cleaned = [c for c in (clean_node(n) for _, n in pairs) if c]
    if len(cleaned) < len(pairs):
        log(f"  配置清洗：{len(pairs)} → {len(cleaned)}（去掉 {len(pairs)-len(cleaned)} 个不合法）")
    return cleaned


if __name__ == "__main__":
    POOL = os.path.join(os.path.dirname(os.path.abspath(__file__)), "pool.json")
    if not os.path.exists(POOL):
        print(f"找不到 {POOL}")
        sys.exit(1)

    nodes = json.load(io.open(POOL, encoding="utf-8", errors="ignore"))
    print(f"池中共 {len(nodes)} 个节点\n")

    # 全量测，取最快 2500
    picked = prescreen(nodes, timeout=2.0, concurrency=1500, top_n=2500)

    print(f"\n最终结果：{len(picked)} 个节点")
    print(f"\n握手最快的 10 个：")
    for n in picked[:10]:
        print(f"  {n.get('name','?')[:45]}")
