# p2pssh

**Secure peer-to-peer chat, file transfer and remote shell. No server, no accounts, no middleman.**

p2pssh lets two computers talk **directly** over an encrypted channel. Each one runs the same program, acts as both client and server, and keeps its own identity key.

## Contents

- [Why it matters](#why-it-matters)
- [Features](#features)
- [How it works](#how-it-works)
- [Installation](#installation)
- [Firewall setup](#firewall-setup)
- [Quick start](#quick-start)
- [Command reference](#command-reference)
- [Security](#security)
- [Troubleshooting](#troubleshooting)
- [Development](#development)
- [Limitations and roadmap](#limitations-and-roadmap)
- [Team](#team)

## Why it matters

Sharing a message or file with someone in the same room usually sends it through a company's server, behind an account and an internet connection. p2pssh removes that dependency.

- **Direct:** data travels between the two computers only.
- **Private:** traffic is encrypted end to end.
- **Independent:** a local network that lets the two devices reach each other is enough.
- **Self-owned identity:** your key is created and kept on your device.
- **Transparent:** you can read the code and see how discovery, handshake and encryption work.

It suits students, small teams and labs. It is also a learning project in networking, cryptography and concurrent programming. It is **not** a replacement for a mature messenger: see [Limitations](#limitations-and-roadmap).

## Features

| Feature | Description |
|---|---|
| Secure chat | Live one-to-one chat |
| File transfer | Up to 100 MiB, verified with SHA-256, never overwrites an existing file |
| Remote shell | Off by default; the host must enable it and trust your key |
| Peer discovery | mDNS plus a direct UDP search of the local subnet |
| Trust on first use | Compare fingerprints once; a changed key of a peer you dial is refused |
| Three interfaces | Web UI (light and dark), interactive console and command line |
| Account control | Change your name and port, or delete your account |

## How it works

```mermaid
flowchart LR
    A[Discover or enter IP:port] --> B[TCP connect]
    B --> C[Handshake<br/>Ed25519 + X25519 + HKDF]
    C --> D[Verify fingerprint]
    D --> E[AES-256-GCM session]
    E --> F[Chat / Files / Shell]
```

| Layer | Technology | Modules |
|---|---|---|
| Interface | HTML, CSS, JavaScript, console, CLI | `ui.py`, `ui_page.py`, `console.py`, `cli.py` |
| Services | Chat, files, shell | `chat.py`, `files.py`, `shell.py`, `services.py` |
| Secure session | AES-256-GCM, sequence numbers | `record.py`, `session.py` |
| Trust and identity | Ed25519, X25519, HKDF-SHA-256 | `identity.py`, `handshake.py` |
| Transport | TCP with `asyncio`, rate limits | `transport.py` |
| Discovery | mDNS (`zeroconf`), UDP | `discovery.py`, `beacon.py` |

The protocol is described in [`docs/protocol.md`](docs/protocol.md).

## Installation

Choose **A** to just use the program, or **B** to run it from source. Install it on every computer that will take part.

### A. From the latest release (no Python needed)

1. Open the [latest release](https://github.com/LikeLuna/p2pssh/releases/latest).
2. Under **Assets**, download the archive for your system (Windows: `p2pssh-Windows.zip`).
3. Extract **all** files into a folder. Keep them together.
4. Run the program:

**Windows:** double-click `p2pssh.exe`. Press **Enter** for the web UI, or type `t` and press Enter for the terminal. If Windows warns about an unsigned program, choose **More info → Run anyway**, but only for a download from this repository.

To run commands, open PowerShell in the extracted folder:

```powershell
.\p2pssh.exe ui
.\p2pssh.exe peers
.\p2pssh.exe chat 192.168.1.5:5555
```

**Linux and macOS:** open a terminal in the extracted folder:

```bash
chmod +x p2pssh
./p2pssh ui
```

### B. From source (git clone)

Requires **Python 3.10+** and **git**.

**1. Clone the repository**

```bash
git clone https://github.com/LikeLuna/p2pssh.git
cd p2pssh
```

**2. Create a virtual environment**

```bash
python -m venv venv
```

**3. Activate it**

| Terminal | Command |
|---|---|
| Windows PowerShell | `.\venv\Scripts\Activate.ps1` |
| Windows Command Prompt | `venv\Scripts\activate.bat` |
| Git Bash | `source venv/Scripts/activate` |
| Linux, macOS, WSL | `source venv/bin/activate` |

**4. Install**

```bash
pip install -e .
```

**5. Run**

```bash
p2pssh ui        # web UI
p2pssh           # interactive console
```

Activate the environment again in each new terminal. To update later:

```bash
git pull
pip install -e .
```

## Firewall setup

Run this on **each computer** that should receive connections or be discovered. It opens only the ports p2pssh uses and leaves the firewall on.

| Port | Protocol | Purpose |
|---|---|---|
| 5555 (default) | TCP | Connections |
| 5353 | UDP | mDNS discovery |
| 5354 | UDP | Direct subnet discovery |

### Windows (PowerShell, Run as administrator)

```powershell
New-NetFirewallRule -DisplayName "p2pssh chat" -Direction Inbound -Action Allow -Protocol TCP -LocalPort 5555 -RemoteAddress LocalSubnet -Profile Any
New-NetFirewallRule -DisplayName "p2pssh discovery" -Direction Inbound -Action Allow -Protocol UDP -LocalPort 5353,5354 -RemoteAddress LocalSubnet -Profile Any
```

A block rule overrides an allow rule. If you once clicked **Cancel** on a Windows prompt, list the block rules:

```powershell
Get-NetFirewallRule -Direction Inbound -Action Block -Enabled True | Where-Object DisplayName -match "python|p2pssh"
```

To disable the ones listed, add `| Disable-NetFirewallRule` to the end of that command.

To remove the allow rules later:

```powershell
Remove-NetFirewallRule -DisplayName "p2pssh*"
```

### Linux (ufw)

```bash
sudo ufw allow 5555/tcp
sudo ufw allow 5353,5354/udp
```

### macOS

Open **System Settings → Network → Firewall → Options** and allow incoming connections for p2pssh (or Python).

### Test the connection

With p2pssh running on the other computer:

```powershell
Test-NetConnection <their-IP> -Port 5555
```

`TcpTestSucceeded : True` means you can connect.

## Quick start

1. Connect both computers to the same network.
2. Run `p2pssh ui` on both.
3. Select the other person, or enter their `IP:port`.
4. Compare the fingerprint on both screens **by voice or in person**, then trust it.
5. Chat or send a file.

In the terminal instead:

```text
# Computer 1
p2pssh > listen

# Computer 2
p2pssh > peers
p2pssh > chat 1
```

Type `/quit` to leave a chat.

### Two users on one computer

Give the second user a separate folder and port. In a new PowerShell window:

```powershell
.\venv\Scripts\Activate.ps1
$env:P2PSSH_HOME = "$HOME\.p2pssh-second"
p2pssh config set name second
p2pssh config set port 5556
p2pssh ui
```

Then connect to the first user at `127.0.0.1:5555`.

## Command reference

Inside the console, leave out the word `p2pssh`.

### General and account

| Command | Description |
|---|---|
| `p2pssh` / `p2pssh console` | Open the console |
| `p2pssh ui` | Open the web UI |
| `p2pssh -h` | Show help |
| `p2pssh whoami` | Name, fingerprint, public key, key folder |
| `p2pssh fingerprint` | Fingerprint only |
| `p2pssh keygen` | Create a key (never overwrites) |
| `p2pssh delete-account` | Delete key, contacts and settings (received files are kept) |

### Connect and share

| Command | Description |
|---|---|
| `p2pssh peers` / `p2pssh find` | Find people (`--wait 10` searches longer) |
| `p2pssh listen --port 5555` | Wait for connections |
| `p2pssh announce` | Be visible only (needs a fixed port) |
| `p2pssh connect <name\|IP:port>` | Test a secure connection |
| `p2pssh chat <name\|IP:port>` | Chat |
| `p2pssh send <name\|IP:port> <file>` | Send a file |
| `p2pssh shell <name\|IP:port>` | Remote shell (Linux, macOS, WSL) |

### Trust and settings

| Command | Description |
|---|---|
| `p2pssh trust list` | List trusted peers |
| `p2pssh trust add <name> <public-key>` | Trust a peer |
| `p2pssh trust remove <name>` | Forget a peer |
| `p2pssh config show` | Show settings |
| `p2pssh config set name asha` | Change your name |
| `p2pssh config set port 6000` | Use a fixed port (`0` = automatic) |
| `p2pssh config set allow_shell true` | Allow trusted peers to run commands on your computer |
| `p2pssh config set allow_self true` | Allow connecting to yourself (testing) |

### Console only

`help`, `status`, `listen [port]`, `stop`, `peers`, `chat <number>`, `use <chat|send|shell>`, `set`, `run`, `back`, `clear`, `exit`

## Security

| Purpose | Mechanism |
|---|---|
| Identity and authentication | Ed25519 signatures |
| Key agreement | X25519 with a new key pair for each connection |
| Key derivation | HKDF-SHA-256, separate keys for each direction |
| Encryption and integrity | AES-256-GCM with sequence numbers |
| Abuse control | Limits on connections per address |

Keep in mind:

- The first contact is only as safe as your fingerprint comparison.
- The **console and command line accept incoming files without asking**. The web UI asks first.
- A changed key is detected for peers you dial. A caller with a new key appears as a new peer.
- The private key is stored without a passphrase in `~/.p2pssh/`. Never share it.
- Discovery messages show your name, port and fingerprint to the local network.
- Enable `allow_shell` only when needed.
- The protocol has **not** had an external security audit. Do not rely on it for sensitive data.

## Troubleshooting

| Problem | What to do |
|---|---|
| `p2pssh` is not recognised | Activate the virtual environment, then `pip install -e .` |
| No peers found | Make sure the other side is running `ui` or `listen`, check the firewall, or use `IP:port` |
| Connection timeout | Check their IP and port, and add the firewall rules on **their** computer |
| Still unreachable | The network or hotspot may isolate devices; try another network |
| Port already in use | `p2pssh config set port 5556` |
| "Key CHANGED, refused" | Verify with your friend first, then `p2pssh trust remove <name>` |
| Shell fails on Windows | Use WSL on both sides |

## Development

```bash
pip install -r requirements.txt
pytest
```

Build a standalone program:

```bash
pip install pyinstaller
pyinstaller p2pssh.spec
```

The result is placed in `dist/p2pssh/`.

## Limitations and roadmap

**Current limitations**

- One-to-one only, with no group chat, history or offline messages
- No NAT traversal: one computer must be able to reach the other's IP address
- The direct search covers only the local `/24` subnet
- No remote shell on native Windows

**Planned**

- NAT traversal or an optional relay
- Group chat
- Passphrase-protected keys
- Resumable file transfers
- Fuzz testing and an independent security review

## Team

Minor project, B.E. Information Technology, MBM University, Jodhpur, supervised by **Dr. N. C. Barwar**.

| Member | Main areas |
|---|---|
| Megha Acharya | Identity, discovery, remote shell, configuration, command line, console, web UI |
| Twinkal Rathore | Handshake (shared), transport, chat, protocol document |
| Khushi Rani | Handshake (shared), secure record layer, sessions, file transfer, tests |

## License

See [`LICENSE`](LICENSE).
