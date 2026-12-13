"""Local web UI. Serves one page on 127.0.0.1 and drives the same engine as the CLI."""
import asyncio, dataclasses, json, queue, re, secrets, shutil, tempfile, threading, time, webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

from p2pssh.account import delete_account
from p2pssh.chat import prepare_outgoing, sanitize_incoming
from p2pssh.beacon import Beacon
from p2pssh.config import config_path, load_config, save_config
from p2pssh.discovery import Discovery, parse_hostport
from p2pssh.errors import P2PSSHError
from p2pssh.files import MAX_FILE_SIZE, receive_file, send_file, _validate_filename
from p2pssh.handshake import perform_handshake
from p2pssh.identity import TrustStore, fingerprint, load_or_create_identity
from p2pssh.services import SERVICE_CHAT, SERVICE_FILE, request_service, serve_service
from p2pssh.session import SecureSession
from p2pssh.transport import Node
from p2pssh.ui_page import PAGE


class Watched:
    """Wraps a session to report file progress; the first record is the offer."""
    def __init__(self, session, direction, report):
        self.s, self.direction, self.report = session, direction, report
        self.count, self.done, self.total = 0, 0, 0

    def _step(self, data):
        self.count += 1
        if self.count == 1:
            try:
                self.total = json.loads(data)["size"]
            except (ValueError, KeyError, TypeError):
                pass
            return
        self.done += len(data)
        pct = min(100, self.done * 100 // self.total) if self.total else 100
        self.report(pct)

    async def send(self, data):
        await self.s.send(data)
        if self.direction == "out":
            self._step(data)

    async def recv(self):
        data = await self.s.recv()
        if self.direction == "in" and (self.count == 0 or self.done < self.total):
            self._step(data)
        return data

    async def close(self):
        await self.s.close()


class App:
    def __init__(self):
        self.cfg = load_config()
        self.ident = load_or_create_identity(self.cfg.key_dir)
        self.fp = fingerprint(self.ident.public_bytes())
        self.trust = TrustStore(self.cfg.trust_path)
        self.downloads = Path(self.cfg.key_dir) / "downloads"
        self.items, self.chats, self.asks, self.names = [], {}, {}, {}
        self.clients, self.lock, self.port = set(), threading.RLock(), 0
        self.addrs = {}   # addresses we dialled ourselves
        self.discovery = None
        self.beacon = None
        self.loop = asyncio.new_event_loop()

    # ---- state for the browser
    def peers(self):
        seen = {}      # beacon first: its address is the real sender address
        for src in (self.beacon, self.discovery):
            for p in (src.peers() if src else []):
                seen.setdefault(p.fingerprint, p)
        found = list(seen.values())
        out = {}
        for p in found:
            if p.fingerprint != self.fp:
                self.names[p.fingerprint] = sanitize_incoming(p.name, 40)
                out[p.fingerprint] = {"id": p.fingerprint, "addr": f"{p.host}:{p.port}"}
        for fp in list(self.chats) + [i["peer"] for i in self.items]:
            out.setdefault(fp, {"id": fp, "addr": ""})
        for fp, p in out.items():
            p.update(name=self.names.get(fp, fp[:15]), online=bool(p["addr"]) or fp in self.chats,
                     connected=fp in self.chats,
                     trusted=self.trust.find_by_fingerprint(fp) is not None)
            p["addr"] = p["addr"] or self.addrs.get(fp, "")
        return list(out.values())

    def state(self):
        with self.lock:
            return json.dumps({
                "me": {"name": self.cfg.name, "fp": self.fp, "port": self.port,
                       "downloads": str(self.downloads),
                       "first": not config_path().exists()},
                "peers": self.peers(), "items": self.items,
                "asks": [a["view"] for a in self.asks.values()]})

    def rename(self, raw):
        name = re.sub(r"[^A-Za-z0-9._-]", "-", str(raw).strip())[:32]
        if not name.strip("-"):
            raise ValueError("Please type a name using letters or numbers.")
        cfg = dataclasses.replace(self.cfg, name=name)
        save_config(cfg)
        self.cfg = cfg
        self.announce_again()
        return name

    def push(self):
        data = self.state()
        for q in list(self.clients):
            q.put(data)

    def add(self, peer, kind, **extra):
        item = dict(peer=peer, kind=kind, time=time.strftime("%H:%M"), **extra)
        with self.lock:
            self.items.append(item)
        self.push()
        return item

    async def set_port(self, raw):
        """Listen on exactly this port from now on. On failure the old port stays."""
        text = str(raw).strip()
        if not text.isdigit() or not 1 <= int(text) <= 65535:
            raise ValueError("Type a port number from 1 to 65535.")
        port = int(text)
        if port != self.port:
            node = Node()
            await node.listen("0.0.0.0", port, self.on_conn)    # raises if busy
            self.node.stop_accepting()                          # open chats stay open
            self.node, self.port = node, node.port
        self.cfg = dataclasses.replace(self.cfg, port=port)
        save_config(self.cfg)
        return port

    def announce_again(self):
        """Tell nearby devices about a new name or port."""
        if self.beacon:
            self.beacon.set_info(self.cfg.name, self.port, self.fp)
        if self.discovery:
            try:
                self.discovery.reannounce(self.cfg.name, self.port, self.fp)
            except Exception:
                pass
        self.push()

    # ---- questions for the person (trust a key, accept a file)
    async def ask(self, **view):
        key = secrets.token_hex(8)
        answer = self.loop.create_future()
        self.asks[key] = {"view": dict(view, key=key), "answer": answer}
        self.push()
        try:
            return await asyncio.wait_for(answer, 50)
        except asyncio.TimeoutError:
            return False
        finally:
            self.asks.pop(key, None)
            self.push()

    def answer(self, key, yes):
        a = self.asks.get(key)
        if a and not a["answer"].done():
            a["answer"].set_result(yes)

    async def confirm(self, fp, name):
        return await self.ask(type="trust", fp=fp, name=self.names.get(fp, str(name)))

    async def secure(self, conn, role):
        keys = await perform_handshake(conn, self.ident, self.trust, role,
                                       self.cfg.allow_self, confirm=self.confirm)
        session = SecureSession(conn, keys)
        session.start_keepalive()
        return session, keys.peer_fingerprint

    # ---- chat
    async def read_chat(self, fp, session):
        self.chats[fp] = session
        self.push()
        try:
            while True:
                text = sanitize_incoming((await session.recv()).decode("utf-8", "replace"))
                if text.strip():
                    self.add(fp, "in", text=text)
        except Exception:
            pass
        finally:
            if self.chats.get(fp) is session:
                del self.chats[fp]
                self.add(fp, "note", text="Chat disconnected")
            await session.close()

    async def dial(self, addr, name, service):
        host, port = parse_hostport(addr)
        conn = await Node().dial(host, port, name=name or addr)
        try:
            session, fp = await self.secure(conn, "initiator")
            await request_service(session, service)
        except BaseException:
            await conn.close()
            raise
        return session, fp

    async def connect(self, addr, name=None):
        session, fp = await self.dial(addr, name, SERVICE_CHAT)
        self.names.setdefault(fp, name or addr)
        self.addrs[fp] = addr
        self.loop.create_task(self.read_chat(fp, session))
        return fp

    async def say(self, fp, text):
        data, problem = prepare_outgoing(text)
        if problem:
            raise ValueError(problem)
        if data:
            if fp not in self.chats:
                raise ValueError("Not connected. Press Connect first.")
            await self.chats[fp].send(data)
            self.add(fp, "out", text=sanitize_incoming(text))

    # ---- files
    def progress(self, item):
        def report(pct):
            if pct != item.get("pct"):
                item["pct"] = pct
                self.push()
        return report

    async def send(self, fp, path, addr):
        item = self.add(fp, "file-out", text=path.name, pct=0, status="Waiting for them to accept")
        try:
            session, got = await self.dial(addr, self.names.get(fp), SERVICE_FILE)
            try:
                if got != fp:
                    raise ValueError("A different key answered at that address")
                result = await send_file(Watched(session, "out", self.progress(item)), path)
                item["status"] = "Delivered and verified as " + result["saved_as"]
            finally:
                await session.close()
        except Exception as e:
            item["status"] = f"Not delivered: {e}"
        finally:
            shutil.rmtree(path.parent, ignore_errors=True)
            self.push()

    async def on_conn(self, conn):
        try:
            session, fp = await self.secure(conn, "responder")
        except Exception:
            return await conn.close()

        async def chat(s):
            await self.read_chat(fp, s)

        async def files(s):
            item = None
            watched = Watched(s, "in", lambda pct: item and self.progress(item)(pct))

            async def accept(meta):
                nonlocal item
                yes = await self.ask(type="file", name=self.names.get(fp, fp[:15]),
                                     file=meta["filename"], size=meta["size"])
                if yes:
                    item = self.add(fp, "file-in", text=meta["filename"], pct=0, status="Receiving")
                return yes
            try:
                saved = await receive_file(watched, self.downloads, accept=accept)
                item.update(pct=100, status=f"Verified and saved to {saved}")
            except Exception as e:
                if item:
                    item["status"] = f"Failed: {e}"
            self.push()

        try:
            await serve_service(session, {SERVICE_CHAT: chat, SERVICE_FILE: files})
        except Exception:
            pass
        finally:
            await session.close()

    # ---- start
    async def listen(self):
        self.node = Node()
        if self.cfg.port:           # a chosen port is strict: use it or fail
            await self.node.listen("0.0.0.0", self.cfg.port, self.on_conn)
        else:
            try:
                await self.node.listen("0.0.0.0", 5555, self.on_conn)
            except Exception:       # no port chosen and 5555 busy: take any free one
                await self.node.listen("0.0.0.0", 0, self.on_conn)
        self.port = self.node.port

    def run(self, coro, timeout=None):
        return asyncio.run_coroutine_threadsafe(coro, self.loop).result(timeout)


def make_server(app, token):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def reply(self, code, body=b"", kind="application/json"):
            self.send_response(code)
            self.send_header("Content-Type", kind)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Referrer-Policy", "no-referrer")
            self.end_headers()
            self.wfile.write(body)

        def checked(self):
            url = urlparse(self.path)
            q = {k: v[0] for k, v in parse_qs(url.query).items()}
            local = f"127.0.0.1:{self.server.server_port}"
            ok = (self.headers.get("Host") == local and
                  secrets.compare_digest(q.get("t", "").encode(), token.encode()))
            if not ok:
                self.reply(403)
            return ok, url.path, q

        def do_GET(self):
            ok, path, _ = self.checked()
            if not ok:
                return
            if path == "/":
                return self.reply(200, PAGE.encode(), "text/html; charset=utf-8")
            if path != "/events":
                return self.reply(404)
            box = queue.Queue()
            app.clients.add(box)
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.end_headers()
            try:
                data = app.state()
                while True:
                    self.wfile.write(f"data: {data}\n\n".encode())
                    self.wfile.flush()
                    try:
                        data = box.get(timeout=3)
                    except queue.Empty:
                        data = app.state()   # refreshes the peer list
            except OSError:
                pass
            finally:
                app.clients.discard(box)

        def do_POST(self):
            ok, path, q = self.checked()
            if not ok:
                return
            try:
                size = int(self.headers.get("Content-Length", 0))
                if path == "/file":
                    if size > MAX_FILE_SIZE:
                        raise ValueError("File is over the 100 MiB limit")
                    name = _validate_filename(q["name"])
                    addr = next((p["addr"] for p in app.peers() if p["id"] == q["peer"]), "") or q.get("addr")
                    if not addr:
                        raise ValueError("Their address is unknown. Add them by IP address first.")
                    target = Path(tempfile.mkdtemp()) / name
                    with target.open("wb") as f:
                        while size > 0:
                            chunk = self.rfile.read(min(size, 65536))
                            if not chunk:
                                raise ValueError("Upload interrupted")
                            f.write(chunk)
                            size -= len(chunk)
                    asyncio.run_coroutine_threadsafe(app.send(q["peer"], target, addr), app.loop)
                    return self.reply(200, b"{}")
                body = json.loads(self.rfile.read(min(size, 65536)) or b"{}")
                result = {}
                if path == "/connect":
                    result["id"] = app.run(app.connect(body["addr"], body.get("name")), 90)
                elif path == "/rename":
                    result["name"] = app.rename(body["name"])
                elif path == "/port":
                    result["port"] = app.run(app.set_port(body["port"]), 10)
                    app.announce_again()       # zeroconf: outside the asyncio thread
                elif path == "/delete":
                    if body.get("name") != app.cfg.name:
                        raise ValueError("That is not your name. Nothing was deleted.")
                    delete_account(app.cfg)
                    self.reply(200, b"{}")
                    print("account deleted; p2pssh is closing")
                    return self.server.shutdown()
                elif path == "/say":
                    app.run(app.say(body["peer"], body["text"]), 15)
                elif path == "/answer":
                    app.loop.call_soon_threadsafe(app.answer, body["key"], body["yes"] is True)
                else:
                    return self.reply(404)
                self.reply(200, json.dumps(result).encode())
            except Exception as e:
                msg = str(e) or "Could not reach them. Check the address and that p2pssh is open there."
                self.reply(400, json.dumps({"error": msg}).encode())

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    server.daemon_threads = True
    return server


def run_ui(open_browser=True) -> int:
    app = App()
    threading.Thread(target=app.loop.run_forever, daemon=True).start()
    try:
        app.run(app.listen())
    except P2PSSHError as e:
        print(f"error: {e}\nPort {app.cfg.port} is not available. Close the program using it, "
              "or choose another: p2pssh config set port <number>")
        return 1
    try:   # broadcast beacon: works where mDNS is blocked
        app.beacon = Beacon()
        app.beacon.start(app.cfg.name, app.port, app.fp)
    except Exception as e:
        app.beacon = None
        print(f"note: broadcast discovery is unavailable ({e})")
    try:   # zeroconf must be used outside the asyncio loop thread
        app.discovery = Discovery()
        app.discovery.browse()
        app.discovery.announce(app.cfg.name, app.port, app.fp)
    except Exception as e:
        print(f"note: mDNS discovery is unavailable ({e})")
    if not (app.beacon or app.discovery):
        print("note: nearby discovery is unavailable; connect by IP address")
    token = secrets.token_urlsafe(24)
    server = make_server(app, token)
    url = f"http://127.0.0.1:{server.server_port}/?t={token}"
    print(f"p2pssh is running. Keep this window open.\nOpen: {url}\nPrefer the terminal? Press Ctrl+C, then run: p2pssh console")
    if open_browser:
        webbrowser.open(url)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nstopped")
    finally:
        if app.beacon:
            app.beacon.close()
        if app.discovery:
            app.discovery.close()
    return 0