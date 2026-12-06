#!/usr/bin/env python3
import sys
import json
import base64
import hashlib
import os

try:
    from spake2 import SPAKE2_Symmetric
except Exception as e:
    print(json.dumps({"ok": False, "error": f"spake2 import failed: {e}"}), flush=True)
    sys.exit(0)

try:
    from nacl.secret import SecretBox
    from nacl.utils import random as nacl_random
except Exception as e:
    print(json.dumps({"ok": False, "error": f"pynacl import failed: {e}"}), flush=True)
    sys.exit(0)

try:
    from cryptography.hazmat.primitives.kdf.hkdf import HKDF
    from cryptography.hazmat.primitives import hashes
except Exception as e:
    print(json.dumps({"ok": False, "error": f"cryptography import failed: {e}"}), flush=True)
    sys.exit(0)


def hkdf_derive(key_material: bytes, info: bytes, length: int = 32) -> bytes:
    hkdf = HKDF(algorithm=hashes.SHA256(), length=length, salt=None, info=info)
    return hkdf.derive(key_material)


def phase_key(shared_key: bytes, side: str, phase: str) -> bytes:
    side_bytes = side.encode("ascii")
    phase_bytes = phase.encode("ascii")
    purpose = (b"wormhole:phase:" + hashlib.sha256(side_bytes).digest() +
               hashlib.sha256(phase_bytes).digest())
    return hkdf_derive(shared_key, purpose, 32)


def main():
    sp = None
    key = None
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            req = json.loads(line)
        except Exception as e:
            print(json.dumps({"ok": False, "error": f"bad request: {e}"}), flush=True)
            continue
        op = req.get("op")
        try:
            if op == "pake_start":
                pw = req["password"]
                pwb = pw.encode("utf-8") if isinstance(pw, str) else bytes(pw)
                appid = req.get("appid") or "lothar.com/wormhole/text-or-file-xfer"
                appidb = appid.encode("utf-8") if isinstance(appid, str) else bytes(appid)
                sp = SPAKE2_Symmetric(pwb, idSymmetric=appidb)
                my_msg = sp.start()
                key = None
                print(json.dumps({"ok": True, "my_msg_hex": my_msg.hex()}), flush=True)
                continue
            if op == "pake_finish":
                if sp is None:
                    print(json.dumps({"ok": False, "error": "no pake started"}), flush=True)
                    continue
                peer_hex = req["peer_msg_hex"]
                peer_msg = bytes.fromhex(peer_hex)
                key = sp.finish(peer_msg)
                verifier = hashlib.sha256(key).hexdigest()
                print(json.dumps({"ok": True, "key_hex": key.hex(), "verifier_hex": verifier}), flush=True)
                continue
            if op == "encrypt":
                if key is None:
                    print(json.dumps({"ok": False, "error": "no key"}), flush=True)
                    continue
                kraw = bytes.fromhex(req["key_hex"]) if "key_hex" in req else key
                # use derived key from stored key
                use_key = key
                side = req["side"]
                phase = str(req["phase"])
                pt = base64.b64decode(req["plaintext_b64"])
                k = phase_key(use_key, side, phase)
                box = SecretBox(k)
                nonce = nacl_random(SecretBox.NONCE_SIZE)
                ct = box.encrypt(pt, nonce)
                print(json.dumps({"ok": True, "body_hex": ct.hex()}), flush=True)
                continue
            if op == "decrypt":
                if key is None:
                    print(json.dumps({"ok": False, "error": "no key"}), flush=True)
                    continue
                use_key = key
                side = req["side"]
                phase = str(req["phase"])
                body = bytes.fromhex(req["body_hex"])
                k = phase_key(use_key, side, phase)
                box = SecretBox(k)
                pt = box.decrypt(body)
                print(json.dumps({"ok": True, "plaintext_b64": base64.b64encode(pt).decode("ascii")}), flush=True)
                continue
            if op == "derive_key":
                kraw = bytes.fromhex(req["key_hex"])
                purpose = req["purpose"].encode("utf-8") if isinstance(req["purpose"], str) else bytes(req["purpose"])
                length = int(req.get("length", 32))
                out = hkdf_derive(kraw, purpose, length)
                print(json.dumps({"ok": True, "key_hex": out.hex()}), flush=True)
                continue
            if op == "encrypt_nonce":
                kraw = bytes.fromhex(req["key_hex"])
                nonce = bytes.fromhex(req["nonce_hex"])
                pt = base64.b64decode(req["plaintext_b64"])
                box = SecretBox(kraw)
                ct = box.encrypt(pt, nonce)
                print(json.dumps({"ok": True, "body_hex": ct.hex()}), flush=True)
                continue
            if op == "decrypt_nonce":
                kraw = bytes.fromhex(req["key_hex"])
                expected = bytes.fromhex(req["nonce_hex"])
                body = bytes.fromhex(req["body_hex"])
                box = SecretBox(kraw)
                pt = box.decrypt(body)
                if body[:SecretBox.NONCE_SIZE] != expected:
                    print(json.dumps({"ok": False, "error": "nonce mismatch"}), flush=True)
                    continue
                print(json.dumps({"ok": True, "plaintext_b64": base64.b64encode(pt).decode("ascii")}), flush=True)
                continue
            if op == "reset":
                sp = None
                key = None
                print(json.dumps({"ok": True}), flush=True)
                continue
            print(json.dumps({"ok": False, "error": f"unknown op: {op}"}), flush=True)
        except Exception as e:
            print(json.dumps({"ok": False, "error": f"{type(e).__name__}: {e}"}), flush=True)


if __name__ == "__main__":
    main()
