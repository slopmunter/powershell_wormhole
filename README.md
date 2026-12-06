# pswormhole (PowerShell Magic Wormhole: text + file transfer)

A self-contained PowerShell 7 client for [Magic Wormhole](https://magic-wormhole.readthedocs.io/) that interoperates with the Python CLI (`wormhole`) for **text messages and single-file transfers**, using the same mailbox relay, PAKE, phase encryption, and Transit relay.

All cryptography is implemented in C# embedded in `Invoke-Wormhole.ps1` and compiled in memory with `Add-Type` at startup. **No Python installation, crypto helper executable, or external dependency is required.**

## What's included

- `Invoke-Wormhole.ps1` — main script; contains the complete SPAKE2 / HKDF / NaCl SecretBox implementation (C#) plus the mailbox and Transit clients
- `wormhole.ps1` — thin wrapper around `Invoke-Wormhole.ps1` (same behavior; handy name)

## Requirements

- PowerShell 7+ (`pwsh`) on Windows, Linux, or macOS
- Outbound access to the mailbox relay (`ws://relay.magic-wormhole.io:4000`) and the Transit relay (`tcp:magic-wormhole-transit.debian.net:4001`)
- The session must allow `Add-Type` (the default `FullLanguage` mode; constrained language mode is not supported)

The first invocation in a session compiles the embedded C# (typically well under a second).

## Defaults (match Python)

- App ID: `lothar.com/wormhole/text-or-file-xfer`
- Mailbox relay: `ws://relay.magic-wormhole.io:4000/v1`
- Transit relay: `tcp:magic-wormhole-transit.debian.net:4001`

## Crypto compatibility (important details)

These match `magic-wormhole` exactly and are implemented natively:

- SPAKE2 symmetric mode over Ed25519 with `idSymmetric = <AppID>` bytes (e.g. `lothar.com/wormhole/text-or-file-xfer`), **not** a generic string.
- The SPAKE2 blinding element is derived exactly like Python's `spake2`: `HKDF-SHA256(salt=b"", info=b"SPAKE2 arbitrary element", 48)` over the seed `b"symmetric"`, multiplied by 8 to land in the prime-order subgroup.
- Password scalar = `int(HKDF-SHA256(salt=b"", info=b"SPAKE2 pw", 48).derive(password), "big") % L`.
- PAKE wire body = hex of UTF-8 JSON `{"pake_v1":"<spake2_msg_hex>"}`; the SPAKE message is the 33-byte `b"S" + encoded_point`.
- Session key = `SHA256(SHA256(pw) || SHA256(idSymmetric) || sorted(msg1, msg2) || encoded_K)`.
- Phase key = `HKDF-SHA256(shared_key, salt=None, length=32, info=b"wormhole:phase:" + SHA256(side_ascii).digest() + SHA256(phase_ascii).digest())` — **raw digests**.
- Payloads = NaCl `SecretBox` (XSalsa20-Poly1305); ciphertext hex is `nonce(24) || tag(16) || ciphertext`.
- Transit key = `HKDF-SHA256(shared_key, info=b"<AppID>/transit-key", 32)`.
- Transit handshakes use `HKDF(transit_key, info=b"transit_sender" | b"transit_receiver" | b"transit_relay_token", 32)`.
- Transit records use `transit_record_sender_key` / `transit_record_receiver_key` and a 24-byte big-endian counter nonce, with a 4-byte big-endian length prefix per record.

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
3. Runs SPAKE2 symmetric PAKE with the embedded C# implementation; derives per-phase keys with HKDF (same scheme as magic-wormhole).
4. Exchanges encrypted `version`, then app phases: transit hints, `{"offer":{"message":...}}` or `{"offer":{"file":{...}}}`, and `{"answer":{...}}`.
5. For files, connects to the Transit TCP relay, performs the relay token + sender/receiver handshakes, then streams length-prefixed `SecretBox` records. The receiver acks with `{"ack":"ok","sha256":"..."}`.

## Files

- `Invoke-Wormhole.ps1` — main CLI, including the embedded C# crypto
- `wormhole.ps1` — wrapper with `-Mode send|receive|send-file -Text ... -Code ...`
