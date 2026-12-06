# pswormhole (PowerShell Magic Wormhole: text + file transfer)

A PowerShell 7 client for [Magic Wormhole](https://magic-wormhole.readthedocs.io/) that interoperates with the Python CLI (`wormhole`) for **text messages and single-file transfers**, using the same mailbox relay, PAKE, phase encryption, and Transit relay.

## What's included

- `Invoke-Wormhole.ps1` — main script (send/receive text, send/receive files)
- `wormhole.ps1` — thin wrapper around `Invoke-Wormhole.ps1` (same behavior; handy name)
- `wormhole_crypto_helper.py` — crypto helper for SPAKE2, HKDF, and NaCl SecretBox (Python)
- `wormhole_crypto_helper.exe` — optional PyInstaller build of the helper (Windows; no Python needed on target)

## Requirements

- PowerShell 7+ (`pwsh`)
- One crypto helper:
  - **Windows, no Python:** build `wormhole_crypto_helper.exe` (see below) and put it next to the scripts. `Invoke-Wormhole.ps1` prefers it automatically.
  - **Linux/macOS or dev:** Python 3 with `spake2`, `PyNaCl`, `cryptography` (the repo `.venv` has these). `Invoke-Wormhole.ps1` falls back to `python3` + `wormhole_crypto_helper.py`.
- Outbound access to the mailbox relay (`ws://relay.magic-wormhole.io:4000`) and the Transit relay (`tcp:magic-wormhole-transit.debian.net:4001`).

## Windows 11 x64: build the helper exe (no Python on target)

Build on Windows (PyInstaller output is OS-specific):

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install --upgrade pip
pip install spake2 PyNaCl cryptography pyinstaller
pyinstaller --noconfirm --onefile --name wormhole_crypto_helper wormhole_crypto_helper.py
```

Copy `dist\wormhole_crypto_helper.exe` next to `Invoke-Wormhole.ps1`. Smoke test:

```powershell
echo '{"op":"pake_start","password":"test-code"}' | .\wormhole_crypto_helper.exe
```

If PyInstaller misses modules at runtime, rebuild with `--collect-all cryptography --collect-all nacl`.

## Defaults (match Python)

- App ID: `lothar.com/wormhole/text-or-file-xfer`
- Mailbox relay: `ws://relay.magic-wormhole.io:4000/v1`
- Transit relay: `tcp:magic-wormhole-transit.debian.net:4001`

## Crypto compatibility (important details)

These must match `magic-wormhole` exactly:

- SPAKE2 symmetric mode with `idSymmetric = <AppID>` bytes (e.g. `lothar.com/wormhole/text-or-file-xfer`), **not** a generic string.
- PAKE wire body = hex of UTF-8 JSON `{"pake_v1":"<spake2_msg_hex>"}`.
- Phase key = `HKDF-SHA256(shared_key, salt=None, length=32, info=b"wormhole:phase:" + SHA256(side_ascii).digest() + SHA256(phase_ascii).digest())` — **raw digests**.
- Payloads = NaCl `SecretBox` (XSalsa20-Poly1305); ciphertext hex includes the random nonce prefix.
- Transit key = `HKDF-SHA256(shared_key, info=b"<AppID>/transit-key", 32)`.
- Transit handshakes use `HKDF(transit_key, info=b"transit_sender" | b"transit_receiver" | b"transit_relay_token", 32)`.
- Transit records use `transit_record_sender_key` / `transit_record_receiver_key` and a 24-byte big-endian counter nonce, with a 4-byte big-endian length prefix per record.

The Python helper keeps SPAKE2 state in memory for the duration of one process; `Invoke-Wormhole.ps1` keeps one helper process alive per run and speaks line-delimited JSON to it (`pake_start`, `pake_finish`, `encrypt`, `decrypt`, `derive_key`, `encrypt_nonce`, `decrypt_nonce`).

## Usage

### Send and receive text

```powershell
pwsh ./Invoke-Wormhole.ps1 send "Hello from PowerShell"
# or: pwsh ./wormhole.ps1 send "Hello from PowerShell"
```

This prints a **wormhole code** (e.g. `12-apple-banana`). Give it to the receiver.

```powershell
pwsh ./Invoke-Wormhole.ps1 receive
# or
pwsh ./Invoke-Wormhole.ps1 receive -Code "12-apple-banana"
```

### Send and receive a file

```powershell
pwsh ./Invoke-Wormhole.ps1 send-file ./photo.jpg
# note the printed wormhole code
```

```powershell
pwsh ./Invoke-Wormhole.ps1 receive -Code "12-apple-banana" -AcceptFile
# saves to ./photo.jpg
# choose a path or directory with -OutFile:
pwsh ./Invoke-Wormhole.ps1 receive -Code "12-apple-banana" -AcceptFile -OutFile ./downloads/
```

Without `-AcceptFile`, the receiver shows the filename/size and asks `Accept? [Y/n]`.

The transfer is verified end-to-end: the receiver sends back a Transit record with the SHA-256 of the received data, and both sides report completion only after that check.

### Interop with Python `/usr/bin/wormhole`

**Text:**

```bash
/usr/bin/wormhole send --text "hello from python"   # note the code
```

```powershell
pwsh ./Invoke-Wormhole.ps1 receive -Code "7-guitar-clockwork"
```

```powershell
pwsh ./Invoke-Wormhole.ps1 send "hello from powershell"   # note the code
```

```bash
/usr/bin/wormhole receive
```

**Files:**

```bash
/usr/bin/wormhole send /tmp/pyfile.bin   # note the code
```

```powershell
pwsh ./Invoke-Wormhole.ps1 receive -Code "19-finicky-pluto" -AcceptFile -OutFile ./pyfile.bin
```

```powershell
pwsh ./Invoke-Wormhole.ps1 send-file ./psfile.bin   # note the code
```

```bash
/usr/bin/wormhole receive --accept-file -o ./psfile.bin "3-adroitness-aftermath"
```

## Limitations

- **Text**: fully supported (send/receive), verified both directions against the Python CLI.
- **Single files**: fully supported (send/receive), verified both directions against the Python CLI, including zero-byte files and matching SHA-256 checks. Directory transfer is not implemented — zip the directory first.
- **Transit transport**: uses the configured Transit relay only (`-TransitRelay host:port`). Direct TCP connection hints from the peer are ignored.
- **Code allocation words**: allocation uses a small built-in word list instead of the full PGP word list. Codes still work because the words are just part of the shared password — share the exact printed code. Using a code allocated by Python is equally fine.
- Only one transfer per run (no `--multi` / multiple files).

## How it works (brief)

1. Connects to the Mailbox WebSocket server (`/v1`), sends `bind`.
2. `allocate`/`claim`/`open` mailbox using the wormhole code's nameplate.
3. SPAKE2 PAKE via the helper; derives per-phase keys with HKDF (same scheme as magic-wormhole).
4. Exchanges encrypted `version`, then app phases: transit hints, `{"offer":{"message":...}}` or `{"offer":{"file":{...}}}`, and `{"answer":{...}}`.
5. For files, connects to the Transit TCP relay, performs the relay token + sender/receiver handshakes, then streams length-prefixed `SecretBox` records. The receiver acks with `{"ack":"ok","sha256":"..."}`.

## Files

- `Invoke-Wormhole.ps1` — main CLI
- `wormhole.ps1` — wrapper with `-Mode send|receive|send-file -Text ... -Code ...`
- `wormhole_crypto_helper.py` — crypto helper (line-delimited JSON over stdin/stdout)
- `wormhole_crypto_helper.exe` — optional Windows build (you create it on Windows)
