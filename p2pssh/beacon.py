"""UDP broadcast beacon: a second way for devices on one network to find each other.

mDNS (discovery.py) is often blocked or flaky on phone hotspots, VPNs and some
Windows setups. This sends a tiny "I am here" packet to the whole LAN every
2 seconds and listens for the same from others.

Like mDNS it only *finds* peers. The fingerprint in a packet is a hint; trust is
decided later by the handshake + TrustStore, so a fake packet cannot impersonate anyone.
"""
import json
import socket
import threading
import time

from p2pssh.discovery import _FP_RE, _NAME_RE, PeerInfo

BEACON_PORT = 5354
INTERVAL = 2.0     # seconds between announcements
EXPIRE = 8.0       # forget a peer not heard from for this long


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

    def set_info(self, name: str, port: int, fp: str) -> None:
        self._fp = fp
        self._msg = json.dumps({"p2pssh": 1, "name": name, "port": port, "fp": fp}).encode()

    def start(self, name: str, port: int, fp: str) -> None:
        self.set_info(name, port, fp)
        rx = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        rx.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        rx.bind(("", self._port))
        rx.settimeout(1.0)
        self._rx = rx
        for fn in (self._listen, self._announce):
            threading.Thread(target=fn, daemon=True).start()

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

    def _listen(self) -> None:
        while not self._stop.is_set():
            try:
                data, (host, _) = self._rx.recvfrom(1024)
            except socket.timeout:
                continue
            except OSError:
                break
            peer = parse_beacon(data, host)      # host = real sender address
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
        if self._rx:
            self._rx.close()