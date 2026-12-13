"""UDP broadcast beacon: a second way for devices on one network to find each other.

mDNS (discovery.py) is often blocked or flaky on phone hotspots, VPNs and some
Windows setups. This sends a tiny "I am here" packet to the whole LAN every
2 seconds and listens for the same from others.

Many hotspots drop broadcast between devices, so it also asks every address in
the local /24 directly ("who is there?") and the p2pssh there answers back.

Like mDNS it only *finds* peers. The fingerprint in a packet is a hint; trust is
decided later by the handshake + TrustStore, so a fake packet cannot impersonate anyone.
"""
import ipaddress
import json
import socket
import threading
import time

from p2pssh.discovery import _FP_RE, _NAME_RE, Discovery, PeerInfo

BEACON_PORT = 5354
INTERVAL = 2.0     # seconds between announcements
EXPIRE = 12.0      # forget a peer not heard from for this long
SWEEP = 4.0        # seconds between direct searches of the subnet


def _local_ips() -> list:
    ips = set()
    try:
        for info in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET):
            ips.add(info[4][0])
    except OSError:
        pass
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("10.255.255.255", 1))      # no packet is sent
        ips.add(s.getsockname()[0])
    except OSError:
        pass
    finally:
        s.close()
    return sorted(ip for ip in ips if not ip.startswith(("127.", "169.254.", "0.")))


def _sweep_targets(ips) -> list:
    """Every other address in the /24 of each private address we have."""
    targets = set()
    for ip in ips:
        if ipaddress.ip_address(ip).is_private:
            net = ipaddress.ip_network(ip + "/24", strict=False)
            targets.update(str(h) for h in net.hosts())
    return sorted(targets)


def _is_query(data: bytes) -> bool:
    try:
        d = json.loads(data.decode("utf-8"))
        return d.get("p2pssh") == 1 and d.get("q") == 1
    except Exception:
        return False


def parse_beacon(data: bytes, host: str):
    """Packet from the network -> PeerInfo, or None if anything looks wrong."""
    try:
        d = json.loads(data.decode("utf-8"))
        name, port, fp = d["name"], d["port"], d["fp"]
        if d.get("p2pssh") != 1 or not isinstance(name, str) or not _NAME_RE.match(name):
            return None
        if not isinstance(port, int) or isinstance(port, bool) or not (1 <= port <= 65535):
            return None
        if not isinstance(fp, str) or not _FP_RE.match(fp):
            return None
        return PeerInfo(name, host, port, fp)
    except Exception:       # malformed packets must never crash us
        return None


class Beacon:
    def __init__(self, port: int = BEACON_PORT):
        self._port = port
        self._lock = threading.Lock()
        self._seen = {}              # fingerprint -> (PeerInfo, last_heard)
        self._msg = b""
        self._fp = ""
        self._stop = threading.Event()
        self._rx = None
        self._tx = None

    def set_info(self, name: str, port: int, fp: str) -> None:
        self._fp = fp
        self._msg = json.dumps({"p2pssh": 1, "name": name, "port": port, "fp": fp}).encode()

    def start(self, name: str = "", port: int = 0, fp: str = "") -> None:
        """With a name: be visible and search. Without: search only."""
        if name:
            self.set_info(name, port, fp)
            rx = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            rx.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            rx.bind(("", self._port))
            rx.settimeout(1.0)
            self._rx = rx
        tx = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        tx.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        tx.bind(("", 0))             # answers to our questions come back here
        tx.settimeout(0.5)
        self._tx = tx
        jobs = [(self._listen, tx), (self._search,)]
        if name:
            jobs += [(self._listen, self._rx), (self._announce,)]
        for fn, *args in jobs:
            threading.Thread(target=fn, args=args, daemon=True).start()

    def _announce(self) -> None:
        while not self._stop.is_set():
            for ip in _local_ips():        # one send per network card (hotspot, wifi, ...)
                s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                try:
                    s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
                    s.bind((ip, 0))
                    for dest in ("255.255.255.255", ip.rsplit(".", 1)[0] + ".255"):
                        try:
                            s.sendto(self._msg, (dest, self._port))
                        except OSError:
                            pass
                except OSError:
                    pass
                finally:
                    s.close()
            self._stop.wait(INTERVAL)

    def _search(self) -> None:
        query = json.dumps({"p2pssh": 1, "q": 1}).encode()
        while not self._stop.is_set():
            for dest in ["255.255.255.255"] + _sweep_targets(_local_ips()):
                if self._stop.is_set():
                    return
                try:
                    self._tx.sendto(query, (dest, self._port))
                except OSError:
                    pass
            self._stop.wait(SWEEP)

    def _listen(self, sock) -> None:
        while not self._stop.is_set():
            try:
                data, addr = sock.recvfrom(1024)
            except (socket.timeout, ConnectionResetError):
                continue             # Windows reports "nobody there" as a reset
            except OSError:
                break
            if _is_query(data):
                if sock is self._rx:
                    try:
                        sock.sendto(self._msg, addr)
                    except OSError:
                        pass
                continue
            peer = parse_beacon(data, addr[0])      # addr[0] = real sender address
            if peer and peer.fingerprint != self._fp:
                with self._lock:
                    self._seen[peer.fingerprint] = (peer, time.monotonic())

    def peers(self) -> list:
        now = time.monotonic()
        with self._lock:
            for fp, (_, t) in list(self._seen.items()):
                if now - t > EXPIRE:
                    del self._seen[fp]
            return [p for p, _ in self._seen.values()]

    def close(self) -> None:
        self._stop.set()
        for sock in (self._rx, self._tx):
            if sock:
                sock.close()


def find_peers(wait: float = 3.0) -> list:
    """One-off search using both mDNS and the beacon, for the terminal commands."""
    found, sources = {}, []
    try:
        for make, begin in ((Beacon, "start"), (Discovery, "browse")):
            try:
                src = make()
                sources.append(src)
                getattr(src, begin)()
            except Exception:       # one method failing must not stop the other
                pass
        time.sleep(wait)
        for src in sources:
            for p in src.peers():
                found.setdefault(p.fingerprint, p)
    finally:
        for src in sources:
            src.close()
    return list(found.values())
