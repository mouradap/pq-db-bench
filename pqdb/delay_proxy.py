"""Userspace WAN emulator: a TCP proxy that delays every chunk by a fixed one-way delay in each direction.

The box's kernel is built without sch_netem (CONFIG_NET_SCH_NETEM is not set), so 'tc qdisc ... netem' is
unavailable. This proxy is the closest sound substitute for *latency* (not loss, jitter or bandwidth): each chunk
read from one side is forwarded to the other side delay seconds after it was received, preserving order, so a
request/response exchange costs one extra RTT = 2 * delay. Chunks are not serialised behind each other's delay.

Usage: python -m pqdb.delay_proxy --listen 55433 --target 55432 --rtt-ms 20
"""
from __future__ import annotations

import argparse
import asyncio
import socket


async def pipe(reader: asyncio.StreamReader, writer: asyncio.StreamWriter, delay: float) -> None:
    loop = asyncio.get_running_loop()
    q: asyncio.Queue = asyncio.Queue()

    async def sender() -> None:
        while True:
            due, data = await q.get()
            if data is None:
                break
            wait = due - loop.time()
            if wait > 0:
                await asyncio.sleep(wait)
            writer.write(data)
            await writer.drain()
        try:
            writer.write_eof()
        except (OSError, RuntimeError):
            pass

    task = asyncio.create_task(sender())
    try:
        while True:
            data = await reader.read(65536)
            q.put_nowait((loop.time() + delay, data if data else None))
            if not data:
                break
    except (ConnectionError, OSError):
        q.put_nowait((loop.time(), None))
    try:
        await task
    except (ConnectionError, OSError):
        pass


async def handle(cr: asyncio.StreamReader, cw: asyncio.StreamWriter, target: int, delay: float) -> None:
    try:
        sr, sw = await asyncio.open_connection("127.0.0.1", target)
    except OSError:
        cw.close()
        return
    for w in (cw, sw):
        s = w.get_extra_info("socket")
        if s is not None:
            s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    # the TCP handshake to the proxy is instant; charge the client the SYN/SYN-ACK round trip explicitly
    await asyncio.sleep(2 * delay)
    await asyncio.gather(pipe(cr, sw, delay), pipe(sr, cw, delay))
    for w in (cw, sw):
        try:
            w.close()
        except OSError:
            pass


async def main(listen: int, target: int, rtt_ms: float) -> None:
    delay = rtt_ms / 2000.0
    server = await asyncio.start_server(lambda r, w: handle(r, w, target, delay), "127.0.0.1", listen,
                                        reuse_address=True, backlog=256)
    print(f"delay proxy :{listen} -> :{target}, RTT {rtt_ms} ms", flush=True)
    async with server:
        await server.serve_forever()


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--listen", type=int, required=True)
    ap.add_argument("--target", type=int, required=True)
    ap.add_argument("--rtt-ms", type=float, default=0.0)
    a = ap.parse_args()
    asyncio.run(main(a.listen, a.target, a.rtt_ms))
