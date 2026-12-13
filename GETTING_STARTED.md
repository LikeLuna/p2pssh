# p2pssh: private chat, file transfer and remote shell. No server. No accounts. No middleman.

## What is this?

**p2pssh lets two computers talk to each other directly and privately.**

Think WhatsApp + Dropbox + SSH, except there is no company in the middle. No sign-up, no cloud, no server that can read or log your data. Your computer talks straight to your friend's computer over an encrypted channel.

| Problem with normal apps | What p2pssh does instead |
|---|---|
| A company server sits between you and your friend | Direct connection, nothing in the middle |
| You need an account and password | Your identity is a cryptographic key made on your own machine |
| You trust the app to be honest | You verify your friend's key fingerprint yourself |
| Messages can be read or altered on the server | Everything is encrypted and tamper-proof from end to end |

## What can you do with it?

| Feature | What you get |
|---|---|
| **Secure chat** | Live, encrypted 1-to-1 chat |
| **File transfer** | Send any file; its SHA-256 hash is checked so it arrives intact, and it never overwrites your files |
| **Remote shell** | Run commands on a friend's machine. **Off by default**; the host must switch it on and trust your key |
| **Auto discovery** | See who is on the same WiFi by name, no IP needed |
| **Web UI** | `p2pssh ui` opens chat and file transfer in your browser, with light and dark themes |
| **Interactive console** | Just type `p2pssh`: a friendly prompt with help, status and shortcuts |
| **Key trust** | Compare fingerprints once; if a trusted key ever changes, the connection is refused |

## How does it work? (the 30-second version)

1. **Identity.** Each machine makes a permanent key pair (Ed25519). The public half is your ID card.
2. **Trust on first use.** The first time you meet someone you both see a *fingerprint*. Compare it by call or message. If it matches, say `yes`. After that they are trusted.
3. **Handshake.** You prove who you are with signatures and agree on one-time secret keys (X25519 + HKDF) that nobody else can work out.
4. **Secure channel.** Every message is encrypted, numbered and tamper-checked. Anything changed, repeated or reordered is rejected.
5. **Use it.** Chat, send files, or open a shell on top of that channel.

**Safety net:** if a trusted friend's key changes (a sign of an impostor), p2pssh refuses and warns you.

---

## Quick start on Windows: run the .exe (no Python needed)

1. Open the latest release: <https://github.com/LikeLuna/p2pssh/releases/latest>
2. Under **Assets**, download the Windows build (not "Source code").
3. If it is a `.zip`, right-click it → **Extract All**. Keep all the extracted files together; `p2pssh.exe` needs them.
4. Double-click `p2pssh.exe`. Press **Enter** for the web UI, or type `t` then Enter for the terminal.

Keep the window open while you use it. If Windows shows "Windows protected your PC", choose **More info → Run anyway**, but only for a file you downloaded from the link above.

To run a command, open PowerShell in the folder that holds the exe:

```powershell
.\p2pssh.exe ui
.\p2pssh.exe peers
.\p2pssh.exe chat 192.168.1.5:5555
```

Wherever this guide says `p2pssh`, exe users type `.\p2pssh.exe`. The firewall steps below apply to the exe too.

---

## Install (one time, 2 minutes)

You need Python 3.10+ and git.

```
git clone https://github.com/LikeLuna/p2pssh.git
cd p2pssh
python -m venv venv
```

Activate the environment:

| Your terminal | Command |
|---|---|
| Windows PowerShell | `.\venv\Scripts\Activate.ps1` |
| Command Prompt | `venv\Scripts\activate.bat` |
| Git Bash | `source venv/Scripts/activate` |
| Linux / macOS / WSL | `source venv/bin/activate` |

Then install the `p2pssh` command:

```
pip install -e .
```

That's it. From now on, with the environment active, just type:

```
p2pssh
```

> The `p2pssh` command only exists while the venv is activated. Developers who want to run the tests also run `pip install -r requirements.txt`.
>
> Remote shell needs Linux, macOS or WSL. Chat and file transfer work everywhere.

---

## Allow p2pssh through the firewall

Do this on **each computer** that should receive calls. It opens only the ports p2pssh uses and leaves the firewall on.

**Windows** (PowerShell, **Run as administrator**):

```powershell
New-NetFirewallRule -DisplayName "p2pssh chat" -Direction Inbound -Action Allow -Protocol TCP -LocalPort 5555 -RemoteAddress LocalSubnet -Profile Any
New-NetFirewallRule -DisplayName "p2pssh discovery" -Direction Inbound -Action Allow -Protocol UDP -LocalPort 5353,5354 -RemoteAddress LocalSubnet -Profile Any
```

A block rule wins over an allow rule. If Windows once asked about Python and you clicked **Cancel**, list the block rules:

```powershell
Get-NetFirewallRule -Direction Inbound -Action Block -Enabled True | Where-Object DisplayName -match "python|p2pssh"
```

To turn off the ones listed, add `| Disable-NetFirewallRule` to the end of that command.

**Linux** (if you use `ufw`):

```bash
sudo ufw allow 5555/tcp
sudo ufw allow 5353,5354/udp
```

**macOS:** System Settings → Network → Firewall → Options, then allow incoming connections for Python.

**Check it** from the other computer (Windows):

```powershell
Test-NetConnection <their-IP> -Port 5555
```

**Remove the rules** when you no longer need them (Windows, as administrator):

```powershell
Remove-NetFirewallRule -DisplayName "p2pssh*"
```

Use your own number instead of `5555` if you changed the port. Some public and college networks, and some hotspots, stop devices from reaching each other. Firewall rules cannot change that, so use another network.

---

## Web UI

```
p2pssh ui
```

Keep the window open and press Ctrl+C to stop. In the browser you can chat, send files, connect by `IP:port` and switch light or dark theme. Click your name to see your safety code, change your name or port, or delete your account.

---

## All commands

Type these in your terminal. Inside the console (`p2pssh >`), leave out the word `p2pssh`.

| Command | Does |
|---|---|
| `p2pssh` or `p2pssh console` | Open the console |
| `p2pssh ui` | Open the web UI |
| `p2pssh -h` | List the one-line commands |
| `p2pssh whoami` | Your name, fingerprint, public key, key folder and port |
| `p2pssh fingerprint` | Your fingerprint only |
| `p2pssh keygen` | Create your key (never overwrites) |
| `p2pssh peers` (or `find`) | People on your network |
| `p2pssh listen [--port 5555]` | Wait for calls |
| `p2pssh announce` | Be visible only (needs a fixed port) |
| `p2pssh connect <name \| IP:port>` | Test a secure connection |
| `p2pssh chat <name \| IP:port>` | Chat |
| `p2pssh send <name \| IP:port> <file>` | Send a file |
| `p2pssh shell <name \| IP:port>` | Remote shell (Linux, macOS, WSL) |
| `p2pssh trust list` | Trusted contacts |
| `p2pssh trust add <name> <public key>` | Trust someone |
| `p2pssh trust remove <name>` | Forget someone |
| `p2pssh config show` | All settings |
| `p2pssh config set name asha` | Change your name |
| `p2pssh config set port 6000` | Always listen on this port (`0` = automatic) |
| `p2pssh config set allow_shell true` | Let trusted people run commands on your machine |
| `p2pssh config set allow_self true` | Allow connecting to your own account (testing) |
| `p2pssh delete-account` | Delete your key, contacts and settings (received files are kept) |

In the console, `listen 6000`, `stop`, `status` and `help` also work.

---

## Your first 60 seconds

Type `p2pssh`. On first run it asks for a name, creates your key, and prints what to try next:

```
  Welcome to p2pssh! Looks like your first time. Quick setup:

  Pick a name others will see [mylaptop]: asha
  new key created

  Try these next:
    listen          be reachable (shows your address)
    peers           see who is on your WiFi
    chat 1          chat with the first person found
    help            everything else

p2pssh >
```

### Console commands

| Command | Does |
|---|---|
| `help` | List everything |
| `status` | Your name, fingerprint, are you listening, trusted count |
| `listen [port]` | Wait for calls **in the background** (default port 5555). Prints the address others can reach you at. You can keep typing |
| `stop` | Stop listening |
| `peers` | Numbered list of people on your WiFi (trusted / new) |
| `chat <name \| # \| IP:port>` | Secure chat, e.g. `chat 1` or `chat ben` |
| `send <name \| # \| IP:port> <file>` | Send a file |
| `shell <name \| # \| IP:port>` | Remote shell (host must allow it) |
| `trust list / add / remove` | Manage trusted people |
| `config show / set name asha` | View or change settings |
| `delete-account` | Delete your key, contacts and settings |
| `use chat` then `set target ben` then `run` | The step-by-step "module" style |
| `exit` | Leave |

Normal one-line commands still work too, e.g. `p2pssh chat 192.168.1.7:5555`.

When something fails, you get a hint, for example:
```
error: peer 'nobody' not found on the LAN (try IP:port)
hint: Not found on this WiFi. Ask them to run 'listen' ...
```

---

## Demo A: two laptops on the same WiFi

**Laptop 1 (Asha):**
```
p2pssh
p2pssh > listen
[+] listening in the background as 'asha'
    others can reach you at  192.168.1.5:5555
```

**Laptop 2 (Ben):**
```
p2pssh
p2pssh > peers
  #   NAME   ADDRESS            STATUS
  1   asha   192.168.1.5:5555   new (not trusted yet)
p2pssh > chat 1
```

Both screens show a fingerprint. Compare it with the other person (call or message), then type `yes`. Now type messages. `/quit` leaves the chat; the other side presses Enter to return to the console.

**Send a file** (Ben to Asha):
```
p2pssh > send 1 myfile.pdf
```
Asha finds it in her `downloads` folder inside her p2pssh home (`~/.p2pssh/downloads`).

**If `peers` shows nobody** (some college or office WiFi blocks discovery), use the address Asha saw when she started `listen`:
```
p2pssh > chat 192.168.1.5:5555
```
A phone hotspot usually allows discovery.

---

## Demo B: only ONE laptop? No problem

Open two terminal windows and give each its own identity with `P2PSSH_HOME`. The program then sees two different people. The address `127.0.0.1` means "this same computer".

**Window 1 (Asha):**

PowerShell:
```
cd p2pssh
.\venv\Scripts\Activate.ps1
$env:P2PSSH_HOME="$HOME\p2p_a"
p2pssh
```
Linux/macOS/WSL: replace the `$env:` line with `export P2PSSH_HOME=~/p2p_a`.

Complete the wizard (name `asha`), then:
```
p2pssh > listen 5555
```

**Window 2 (Ben):**

PowerShell:
```
cd p2pssh
.\venv\Scripts\Activate.ps1
$env:P2PSSH_HOME="$HOME\p2p_b"
p2pssh
```
Linux/macOS/WSL: use `export P2PSSH_HOME=~/p2p_b`.

Complete the wizard (name `ben`), then:
```
p2pssh > chat 127.0.0.1:5555
```

Type `yes` in both windows when asked. Messages typed in one window appear in the other. Window 1's console stays usable the whole time.

Send a file from window 2:
```
p2pssh > send 127.0.0.1:5555 path\to\file.txt
```
It lands in `p2p_a\downloads\`.

---

## Demo C: remote shell (advanced, Linux/macOS/WSL)

The host must opt in. This is deliberate: nobody can run commands on your machine unless you allow it AND you trust their key.

**Host:**
```
p2pssh > config set allow_shell true
p2pssh > listen
```

**Guest:**
```
p2pssh > shell asha
```
(If the host refuses, they must first trust your key: `trust add ben <your public key from whoami>`.)

---

## Where things live

Your data is in `~/.p2pssh/` (or the folder in `P2PSSH_HOME`): private key (permission 0600), public key, trusted peers list, config, and received `downloads/`. **Never share or commit your private key.**

## Run the tests

```
pip install -r requirements.txt
pytest
```

## Troubleshooting

| Symptom | Fix |
|---|---|
| `p2pssh` not recognised | Activate the venv first, then run `pip install -e .` |
| `peers` shows nobody | Check the firewall rules above, then use `IP:port` or another network |
| Connection refused / timeout | Is `listen` or `ui` running on the other side, on that port? Add the firewall rules above on **their** computer |
| "key CHANGED, refused" | Could be an impostor. Verify the new fingerprint with your friend, then `trust remove <name>` |
| Shell does not work on Windows | Use WSL; native Windows has no `pty` |
| Port already in use | `listen 5556`, or `p2pssh config set port 5556` |
| Old `venv` folder errors | Delete it and recreate with `python -m venv venv` |

## Known limits

- 1-to-1 only: no group chat yet.
- No offline messages and no saved chat history: both people must be online.
- Works on one network (or a reachable IP:port); no NAT traversal yet.
- On Linux/macOS, after your first `listen`, tab-completion and arrow-key history in the console turn off.
- Student project: the protocol has not been independently audited. Don't use it to protect real secrets.