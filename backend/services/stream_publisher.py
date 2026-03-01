import asyncio, json
from fastapi import WebSocket

_clients = []
_lk = asyncio.Lock()


async def add(ws: WebSocket):
    await ws.accept()
    async with _lk:
        _clients.append(ws)


async def remove(ws: WebSocket):
    async with _lk:
        if ws in _clients:
            _clients.remove(ws)


async def push(data):
    msg = json.dumps(data, default=str)
    async with _lk:
        dead = []
        for c in _clients:
            try:
                await c.send_text(msg)
            except Exception:
                dead.append(c)
        for c in dead:
            _clients.remove(c)


def count():
    return len(_clients)
