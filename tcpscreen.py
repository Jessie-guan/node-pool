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
        async with sem:
            ms = await check_one(host, port, timeout)
        done[0] += 1
        if ms is not None:
            results.append((ms, node))
        if log and done[0] % 5000 == 0:
            log(f"  TCP 预筛 {done[0]}/{total}  通过 {len(results)}")

    await asyncio.gather(*[worker(n) for n in nodes])
    results.sort(key=lambda x: x[0])     # 按握手耗时升序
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
        picked = pairs[:top_n]
        log(f"TCP 预筛完成：{len(nodes)} → 能连 {len(pairs)} → 取最快 {len(picked)} "
            f"（{elapsed:.0f}s，最快 {pairs[0][0]*1000:.0f}ms，第 {top_n} 名 {picked[-1][0]*1000:.0f}ms）")
        return [n for _, n in picked]

    log(f"TCP 预筛完成：{len(nodes)} → 能连 {len(pairs)} 个"
        f"（{elapsed:.0f}s，通过率 {len(pairs)/max(1,len(nodes))*100:.1f}%）")
    return [n for _, n in pairs]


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
