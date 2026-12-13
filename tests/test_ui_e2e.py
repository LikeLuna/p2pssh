"""End-to-end test of the web UI.

Starts two real p2pssh UI processes and drives them through the same HTTP API the
browser uses: trust prompts, chat, and a file transfer with an accept prompt.
"""
import json
import os
import queue
import re
import subprocess
import sys
import threading
import time
import urllib.parse
import urllib.request
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
LAUNCH = "import sys; from p2pssh.ui import run_ui; sys.exit(run_ui(open_browser=False))"


class UI:
    """One running `p2pssh ui` process."""

    def __init__(self, home):
        self.home = Path(home)
        env = dict(os.environ, P2PSSH_HOME=str(home), PYTHONUNBUFFERED="1")
        self.proc = subprocess.Popen(
            [sys.executable, "-u", "-c", LAUNCH], cwd=ROOT, env=env,
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        lines = queue.Queue()
        threading.Thread(target=lambda: [lines.put(l) for l in self.proc.stdout],
                         daemon=True).start()
        deadline = time.time() + 30
        self.base = self.token = None
        while time.time() < deadline and not self.base:
            try:
                m = re.search(r"Open: (http://127\.0\.0\.1:\d+)/\?t=(\S+)", lines.get(timeout=1))
            except queue.Empty:
                continue
            if m:
                self.base, self.token = m.group(1), m.group(2)
        assert self.base, "the UI did not start"
        self._answering = threading.Event()
        threading.Thread(target=self._auto_answer, daemon=True).start()

    def state(self):
        with urllib.request.urlopen(f"{self.base}/events?t={self.token}", timeout=10) as r:
            for line in r:
                if line.startswith(b"data: "):
                    return json.loads(line[6:])

    def post(self, path, body=b"", query=""):
        req = urllib.request.Request(f"{self.base}{path}?t={self.token}{query}",
                                     data=body, method="POST")
        with urllib.request.urlopen(req, timeout=100) as r:
            return json.loads(r.read())

    def _auto_answer(self):
        """Plays the human: says yes to every trust and file prompt."""
        while not self._answering.is_set():
            try:
                for ask in self.state()["asks"]:
                    self.post("/answer", json.dumps({"key": ask["key"], "yes": True}).encode())
            except Exception:
                pass
            time.sleep(0.2)

    def stop(self):
        self._answering.set()
        self.proc.terminate()
        try:
            self.proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            self.proc.kill()


def wait_for(check, seconds=15):
    end = time.time() + seconds
    while time.time() < end:
        value = check()
        if value:
            return value
        time.sleep(0.2)
    return None


@pytest.fixture
def pair(tmp_path):
    a, b = UI(tmp_path / "alice"), UI(tmp_path / "bob")
    try:
        yield a, b
    finally:
        a.stop()
        b.stop()


def test_chat_and_file_transfer_through_the_ui(pair):
    alice, bob = pair
    alice.post("/rename", json.dumps({"name": "alice"}).encode())
    bob.post("/rename", json.dumps({"name": "bob"}).encode())
    addr = f"127.0.0.1:{alice.state()['me']['port']}"

    # Bob connects: both sides get a trust prompt (auto-answered yes)
    peer = bob.post("/connect", json.dumps({"addr": addr, "name": "alice"}).encode())["id"]
    assert peer.startswith("SHA256:")

    # chat
    bob.post("/say", json.dumps({"peer": peer, "text": "hello from bob"}).encode())
    assert wait_for(lambda: any(i["kind"] == "in" and i["text"] == "hello from bob"
                                for i in alice.state()["items"]))

    # file: Alice is asked to accept, Bob sees "Delivered and verified"
    data = os.urandom(150_000)
    bob.post("/file", data, f"&peer={urllib.parse.quote(peer)}&name=blob.bin&addr={addr}")

    def delivered():
        outs = [i for i in bob.state()["items"] if i["kind"] == "file-out"]
        return outs[-1]["status"] if outs and outs[-1]["status"].startswith(
            ("Delivered", "Not delivered")) else None

    status = wait_for(delivered, 30)
    assert status and status.startswith("Delivered and verified"), status
    assert (alice.home / "downloads" / "blob.bin").read_bytes() == data


def test_ui_refuses_requests_without_the_token(pair):
    alice, _ = pair
    with pytest.raises(urllib.error.HTTPError) as err:
        urllib.request.urlopen(f"{alice.base}/events?t=wrong", timeout=5)
    assert err.value.code == 403