#!/usr/bin/env pwsh
<#
PowerShell Magic Wormhole client (text + file transfer) interoperable with Python magic-wormhole (/usr/bin/wormhole).

Usage examples:
  pwsh ./Invoke-Wormhole.ps1 send "your message"
  pwsh ./Invoke-Wormhole.ps1 send-file ./path/to/file.txt
  pwsh ./Invoke-Wormhole.ps1 receive
  pwsh ./Invoke-Wormhole.ps1 receive -Code "12-apple-banana"
  pwsh ./Invoke-Wormhole.ps1 receive -Code "12-apple-banana" -OutFile ./download.bin -AcceptFile
  pwsh ./Invoke-Wormhole.ps1 send-file ./file.txt -DebugLog
  pwsh ./Invoke-Wormhole.ps1 send "secret" -Tor
  pwsh ./Invoke-Wormhole.ps1 send-file ./file.txt -TorSocks 127.0.0.1:9050

Notes:
- Text messages and single-file transfers interoperate with the Python client.
- All crypto (SPAKE2, HKDF, NaCl SecretBox) is embedded C# compiled at startup;
  no Python or external crypto helper is required.
- File data goes through the Transit relay (default tcp:magic-wormhole-transit.debian.net:4001),
  encrypted with keys derived from the wormhole session.
- -Tor routes both the mailbox WebSocket and Transit through a local Tor SOCKS5
  proxy, and avoids sharing direct connection addresses. -Tor auto-detects the
  usual Tor control/SOCKS ports; use -TorSocks host:port to be explicit.
- Directory transfer is not implemented (zip the directory first).
#>
param(
  [Parameter(Position=0, Mandatory=$true)][ValidateSet("send","receive","send-file","sendfile")] [string]$Action,
  [Parameter(Position=1)][string]$MessageOrPath,
  [string]$Code,
  [string]$MailboxUrl = "ws://relay.magic-wormhole.io:4000/v1",
  [string]$AppId = "lothar.com/wormhole/text-or-file-xfer",
  [string]$TransitRelay = "magic-wormhole-transit.debian.net:4001",
  [string]$OutFile,
  [switch]$AcceptFile,
  [switch]$Tor,
  [string]$TorSocks,
  [string]$TorControlPort,
  [switch]$DebugLog
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$script:DbgOn = [bool]$DebugLog
function Dbg([string]$msg) {
  if ($script:DbgOn) { Write-Host "[dbg] $msg" -ForegroundColor DarkGray }
}
function Short([string]$v, [int]$n = 24) {
  if ($null -eq $v) { return "<null>" }
  if ($v.Length -le $n) { return $v }
  return $v.Substring(0, $n) + "...(" + $v.Length + " chars)"
}
function Get-Prop($obj, [string]$name) {
  if ($null -eq $obj) { return $null }
  $p = $obj.PSObject.Properties[$name]
  if ($null -eq $p) { return $null }
  return $p.Value
}

# ---------------------------------------------------------------- crypto (embedded C#)

# Everything cryptographic is implemented here in C#: SPAKE2 over Ed25519,
# HKDF-SHA256, and NaCl SecretBox (XSalsa20-Poly1305). No Python or external
# helper process is required.
if (-not ("PSWormhole.Crypto" -as [type])) {
  Add-Type -TypeDefinition @'
using System;
using System.Numerics;
using System.Security.Cryptography;
using System.Text;

namespace PSWormhole
{
    public static class Crypto
    {
        // ------------------------------------------------------------ basics

        public static byte[] RandomBytes(int n)
        {
            byte[] b = new byte[n];
            RandomNumberGenerator.Fill(b);
            return b;
        }

        public static byte[] Sha256(byte[] data)
        {
            using (SHA256 h = SHA256.Create())
            {
                return h.ComputeHash(data);
            }
        }

        public static bool BytesEqual(byte[] a, byte[] b)
        {
            if (a == null || b == null || a.Length != b.Length) return false;
            int diff = 0;
            for (int i = 0; i < a.Length; i++) diff |= a[i] ^ b[i];
            return diff == 0;
        }

        public static byte[] Hkdf(byte[] ikm, byte[] info, int length)
        {
            if (length < 0 || length > 255 * 32) throw new ArgumentOutOfRangeException("length");
            byte[] prk;
            using (HMACSHA256 extract = new HMACSHA256(new byte[0]))
            {
                prk = extract.ComputeHash(ikm);
            }
            byte[] okm = new byte[length];
            byte[] t = new byte[0];
            int pos = 0;
            byte counter = 1;
            while (pos < length)
            {
                byte[] input = new byte[t.Length + info.Length + 1];
                Buffer.BlockCopy(t, 0, input, 0, t.Length);
                Buffer.BlockCopy(info, 0, input, t.Length, info.Length);
                input[input.Length - 1] = counter;
                using (HMACSHA256 expand = new HMACSHA256(prk))
                {
                    t = expand.ComputeHash(input);
                }
                int take = Math.Min(32, length - pos);
                Buffer.BlockCopy(t, 0, okm, pos, take);
                pos += take;
                counter++;
            }
            return okm;
        }

        public static byte[] PhaseKey(byte[] key, string side, string phase)
        {
            byte[] sideHash = Sha256(Encoding.ASCII.GetBytes(side));
            byte[] phaseHash = Sha256(Encoding.ASCII.GetBytes(phase));
            byte[] prefix = Encoding.ASCII.GetBytes("wormhole:phase:");
            byte[] info = new byte[prefix.Length + 64];
            Buffer.BlockCopy(prefix, 0, info, 0, prefix.Length);
            Buffer.BlockCopy(sideHash, 0, info, prefix.Length, 32);
            Buffer.BlockCopy(phaseHash, 0, info, prefix.Length + 32, 32);
            return Hkdf(key, info, 32);
        }

        // ------------------------------------------------------------ Salsa20 / SecretBox

        private const uint Sigma0 = 0x61707865; // "expa"
        private const uint Sigma1 = 0x3320646e; // "nd 3"
        private const uint Sigma2 = 0x79622d32; // "2-by"
        private const uint Sigma3 = 0x6b206574; // "te k"

        private static uint Rotl(uint v, int c)
        {
            return (v << c) | (v >> (32 - c));
        }

        private static void DoubleRound(uint[] x)
        {
            // column rounds
            x[4] ^= Rotl(x[0] + x[12], 7); x[8] ^= Rotl(x[4] + x[0], 9);
            x[12] ^= Rotl(x[8] + x[4], 13); x[0] ^= Rotl(x[12] + x[8], 18);
            x[9] ^= Rotl(x[5] + x[1], 7); x[13] ^= Rotl(x[9] + x[5], 9);
            x[1] ^= Rotl(x[13] + x[9], 13); x[5] ^= Rotl(x[1] + x[13], 18);
            x[14] ^= Rotl(x[10] + x[6], 7); x[2] ^= Rotl(x[14] + x[10], 9);
            x[6] ^= Rotl(x[2] + x[14], 13); x[10] ^= Rotl(x[6] + x[2], 18);
            x[3] ^= Rotl(x[15] + x[11], 7); x[7] ^= Rotl(x[3] + x[15], 9);
            x[11] ^= Rotl(x[7] + x[3], 13); x[15] ^= Rotl(x[11] + x[7], 18);
            // row rounds
            x[1] ^= Rotl(x[0] + x[3], 7); x[2] ^= Rotl(x[1] + x[0], 9);
            x[3] ^= Rotl(x[2] + x[1], 13); x[0] ^= Rotl(x[3] + x[2], 18);
            x[6] ^= Rotl(x[5] + x[4], 7); x[7] ^= Rotl(x[6] + x[5], 9);
            x[4] ^= Rotl(x[7] + x[6], 13); x[5] ^= Rotl(x[4] + x[7], 18);
            x[11] ^= Rotl(x[10] + x[9], 7); x[8] ^= Rotl(x[11] + x[10], 9);
            x[9] ^= Rotl(x[8] + x[11], 13); x[10] ^= Rotl(x[9] + x[8], 18);
            x[12] ^= Rotl(x[15] + x[14], 7); x[13] ^= Rotl(x[12] + x[15], 9);
            x[14] ^= Rotl(x[13] + x[12], 13); x[15] ^= Rotl(x[14] + x[13], 18);
        }

        private static uint Load32(byte[] b, int off)
        {
            return (uint)(b[off] | (b[off + 1] << 8) | (b[off + 2] << 16) | (b[off + 3] << 24));
        }

        private static void Store32(byte[] b, int off, uint v)
        {
            b[off] = (byte)v;
            b[off + 1] = (byte)(v >> 8);
            b[off + 2] = (byte)(v >> 16);
            b[off + 3] = (byte)(v >> 24);
        }

        private static byte[] HSalsa20(byte[] key, byte[] input16)
        {
            uint[] x = new uint[16];
            x[0] = Sigma0; x[5] = Sigma1; x[10] = Sigma2; x[15] = Sigma3;
            x[1] = Load32(key, 0); x[2] = Load32(key, 4); x[3] = Load32(key, 8); x[4] = Load32(key, 12);
            x[11] = Load32(key, 16); x[12] = Load32(key, 20); x[13] = Load32(key, 24); x[14] = Load32(key, 28);
            x[6] = Load32(input16, 0); x[7] = Load32(input16, 4); x[8] = Load32(input16, 8); x[9] = Load32(input16, 12);
            for (int i = 0; i < 10; i++) DoubleRound(x);
            byte[] outb = new byte[32];
            Store32(outb, 0, x[0]); Store32(outb, 4, x[5]); Store32(outb, 8, x[10]); Store32(outb, 12, x[15]);
            Store32(outb, 16, x[6]); Store32(outb, 20, x[7]); Store32(outb, 24, x[8]); Store32(outb, 28, x[9]);
            return outb;
        }

        private static void SalsaBlock(uint[] state, byte[] block)
        {
            uint[] x = new uint[16];
            Array.Copy(state, x, 16);
            for (int i = 0; i < 10; i++) DoubleRound(x);
            for (int i = 0; i < 16; i++) Store32(block, i * 4, x[i] + state[i]);
        }

        private static byte[] Salsa20Stream(byte[] key, byte[] nonce8, int length)
        {
            uint[] state = new uint[16];
            state[0] = Sigma0; state[5] = Sigma1; state[10] = Sigma2; state[15] = Sigma3;
            state[1] = Load32(key, 0); state[2] = Load32(key, 4); state[3] = Load32(key, 8); state[4] = Load32(key, 12);
            state[11] = Load32(key, 16); state[12] = Load32(key, 20); state[13] = Load32(key, 24); state[14] = Load32(key, 28);
            state[6] = Load32(nonce8, 0); state[7] = Load32(nonce8, 4);
            state[8] = 0; state[9] = 0;

            byte[] outb = new byte[length];
            byte[] block = new byte[64];
            int off = 0;
            ulong counter = 0;
            while (off < length)
            {
                state[8] = (uint)counter;
                state[9] = (uint)(counter >> 32);
                SalsaBlock(state, block);
                int take = Math.Min(64, length - off);
                Buffer.BlockCopy(block, 0, outb, off, take);
                off += take;
                counter++;
            }
            return outb;
        }

        private static byte[] XSalsa20Stream(byte[] key, byte[] nonce, int length)
        {
            byte[] in16 = new byte[16];
            byte[] in8 = new byte[8];
            Buffer.BlockCopy(nonce, 0, in16, 0, 16);
            Buffer.BlockCopy(nonce, 16, in8, 0, 8);
            byte[] subkey = HSalsa20(key, in16);
            return Salsa20Stream(subkey, in8, length);
        }

        private static byte[] Poly1305(byte[] key, byte[] msg)
        {
            byte[] rBytes = new byte[16];
            byte[] sBytes = new byte[16];
            Buffer.BlockCopy(key, 0, rBytes, 0, 16);
            Buffer.BlockCopy(key, 16, sBytes, 0, 16);
            rBytes[3] &= 15; rBytes[7] &= 15; rBytes[11] &= 15; rBytes[15] &= 15;
            rBytes[4] &= 252; rBytes[8] &= 252; rBytes[12] &= 252;

            BigInteger r = new BigInteger(rBytes, isUnsigned: true);
            BigInteger s = new BigInteger(sBytes, isUnsigned: true);
            BigInteger p = (BigInteger.One << 130) - 5;
            BigInteger acc = BigInteger.Zero;

            for (int off = 0; off < msg.Length; off += 16)
            {
                int n = Math.Min(16, msg.Length - off);
                byte[] block = new byte[n + 1];
                Buffer.BlockCopy(msg, off, block, 0, n);
                block[n] = 1;
                BigInteger m = new BigInteger(block, isUnsigned: true);
                acc = ((acc + m) * r) % p;
            }

            BigInteger tag = (acc + s) & ((BigInteger.One << 128) - 1);
            byte[] tagBytes = tag.ToByteArray(isUnsigned: true);
            byte[] outb = new byte[16];
            Buffer.BlockCopy(tagBytes, 0, outb, 0, Math.Min(16, tagBytes.Length));
            return outb;
        }

        public static byte[] SecretBoxSeal(byte[] key, byte[] nonce, byte[] plaintext)
        {
            if (key == null || key.Length != 32) throw new ArgumentException("SecretBox key must be 32 bytes");
            if (nonce == null || nonce.Length != 24) throw new ArgumentException("SecretBox nonce must be 24 bytes");
            byte[] stream = XSalsa20Stream(key, nonce, 32 + plaintext.Length);
            byte[] polyKey = new byte[32];
            Buffer.BlockCopy(stream, 0, polyKey, 0, 32);
            byte[] ct = new byte[plaintext.Length];
            for (int i = 0; i < plaintext.Length; i++) ct[i] = (byte)(plaintext[i] ^ stream[32 + i]);
            byte[] tag = Poly1305(polyKey, ct);
            byte[] outp = new byte[16 + ct.Length];
            Buffer.BlockCopy(tag, 0, outp, 0, 16);
            Buffer.BlockCopy(ct, 0, outp, 16, ct.Length);
            return outp;
        }

        public static byte[] SecretBoxOpen(byte[] key, byte[] nonce, byte[] boxed)
        {
            if (key == null || key.Length != 32) throw new ArgumentException("SecretBox key must be 32 bytes");
            if (nonce == null || nonce.Length != 24) throw new ArgumentException("SecretBox nonce must be 24 bytes");
            if (boxed == null || boxed.Length < 16) throw new ArgumentException("SecretBox ciphertext too short");
            byte[] ct = new byte[boxed.Length - 16];
            byte[] tag = new byte[16];
            Buffer.BlockCopy(boxed, 0, tag, 0, 16);
            Buffer.BlockCopy(boxed, 16, ct, 0, ct.Length);
            byte[] stream = XSalsa20Stream(key, nonce, 32 + ct.Length);
            byte[] polyKey = new byte[32];
            Buffer.BlockCopy(stream, 0, polyKey, 0, 32);
            byte[] expected = Poly1305(polyKey, ct);
            if (!BytesEqual(tag, expected)) throw new CryptographicException("SecretBox authentication failed");
            byte[] pt = new byte[ct.Length];
            for (int i = 0; i < ct.Length; i++) pt[i] = (byte)(ct[i] ^ stream[32 + i]);
            return pt;
        }

        public static byte[] SecretBoxSealNonce(byte[] key, byte[] plaintext)
        {
            byte[] nonce = RandomBytes(24);
            byte[] boxed = SecretBoxSeal(key, nonce, plaintext);
            return Combine(nonce, boxed);
        }

        public static byte[] SecretBoxOpenNonce(byte[] key, byte[] body)
        {
            if (body == null || body.Length < 24 + 16) throw new ArgumentException("SecretBox message too short");
            byte[] nonce = new byte[24];
            byte[] boxed = new byte[body.Length - 24];
            Buffer.BlockCopy(body, 0, nonce, 0, 24);
            Buffer.BlockCopy(body, 24, boxed, 0, boxed.Length);
            return SecretBoxOpen(key, nonce, boxed);
        }

        public static byte[] CounterNonce(ulong counter)
        {
            byte[] n = new byte[24];
            for (int i = 0; i < 8; i++) n[23 - i] = (byte)(counter >> (8 * i));
            return n;
        }

        public static byte[] SecretBoxSealCounter(byte[] key, ulong counter, byte[] plaintext)
        {
            byte[] nonce = CounterNonce(counter);
            return Combine(nonce, SecretBoxSeal(key, nonce, plaintext));
        }

        public static byte[] SecretBoxOpenCounter(byte[] key, ulong counter, byte[] body)
        {
            if (body == null || body.Length < 24 + 16) throw new ArgumentException("SecretBox message too short");
            byte[] nonce = new byte[24];
            Buffer.BlockCopy(body, 0, nonce, 0, 24);
            if (!BytesEqual(nonce, CounterNonce(counter)))
                throw new CryptographicException("transit record nonce mismatch");
            return SecretBoxOpenNonce(key, body);
        }

        public static byte[] Combine(byte[] a, byte[] b)
        {
            byte[] r = new byte[a.Length + b.Length];
            Buffer.BlockCopy(a, 0, r, 0, a.Length);
            Buffer.BlockCopy(b, 0, r, a.Length, b.Length);
            return r;
        }

        // ------------------------------------------------------------ Ed25519 group

        private static readonly BigInteger Q = BigInteger.Pow(2, 255) - 19;
        private static readonly BigInteger L = BigInteger.Pow(2, 252) + BigInteger.Parse("27742317777372353535851937790883648493");
        private static readonly BigInteger DVal = Mod(-121665 * BigInteger.ModPow(121666, Q - 2, Q));
        private static readonly BigInteger SqrtM1 = BigInteger.ModPow(2, (Q - 1) / 4, Q);

        private sealed class Point
        {
            public BigInteger X, Y, Z, T;
            public Point(BigInteger x, BigInteger y, BigInteger z, BigInteger t)
            {
                X = x; Y = y; Z = z; T = t;
            }
        }

        private static BigInteger Mod(BigInteger x)
        {
            BigInteger r = x % Q;
            return r.Sign < 0 ? r + Q : r;
        }

        private static Point IdentityPoint()
        {
            return new Point(0, 1, 1, 0);
        }

        private static bool IsExtendedZero(Point p)
        {
            BigInteger x = Mod(p.X);
            BigInteger y = Mod(p.Y);
            BigInteger z = Mod(p.Z);
            return x.IsZero && y == z && !y.IsZero;
        }

        private static Point PointDouble(Point p)
        {
            BigInteger A = Mod(p.X * p.X);
            BigInteger B = Mod(p.Y * p.Y);
            BigInteger C = Mod(2 * p.Z * p.Z);
            BigInteger D = Mod(-A);
            BigInteger J = Mod(p.X + p.Y);
            BigInteger E = Mod(J * J - A - B);
            BigInteger G = Mod(D + B);
            BigInteger F = Mod(G - C);
            BigInteger H = Mod(D - B);
            return new Point(Mod(E * F), Mod(G * H), Mod(F * G), Mod(E * H));
        }

        private static Point PointAdd(Point p1, Point p2)
        {
            BigInteger A = Mod((p1.Y - p1.X) * (p2.Y - p2.X));
            BigInteger B = Mod((p1.Y + p1.X) * (p2.Y + p2.X));
            BigInteger C = Mod(p1.T * (2 * DVal) * p2.T);
            BigInteger D = Mod(p1.Z * 2 * p2.Z);
            BigInteger E = Mod(B - A);
            BigInteger F = Mod(D - C);
            BigInteger G = Mod(D + C);
            BigInteger H = Mod(B + A);
            return new Point(Mod(E * F), Mod(G * H), Mod(F * G), Mod(E * H));
        }

        private static Point PointNegate(Point p)
        {
            return new Point(Mod(-p.X), p.Y, p.Z, Mod(-p.T));
        }

        private static Point ScalarMult(Point p, BigInteger n)
        {
            if (n.Sign < 0) throw new ArgumentOutOfRangeException("n");
            Point r = IdentityPoint();
            int bits = (int)n.GetBitLength();
            for (int i = bits - 1; i >= 0; i--)
            {
                r = PointDouble(r);
                if (!((n >> i) & BigInteger.One).IsZero) r = PointAdd(r, p);
            }
            return r;
        }

        private static BigInteger XRecover(BigInteger y)
        {
            BigInteger yy = Mod(y * y);
            BigInteger num = Mod(yy - 1);
            BigInteger den = Mod(DVal * yy + 1);
            BigInteger xx = Mod(num * BigInteger.ModPow(den, Q - 2, Q));
            BigInteger x = BigInteger.ModPow(xx, (Q + 3) / 8, Q);
            if (!Mod(x * x - xx).IsZero) x = Mod(x * SqrtM1);
            if (!x.IsEven) x = Q - x;
            return x;
        }

        private static bool IsOnCurve(BigInteger x, BigInteger y)
        {
            BigInteger xx = Mod(x * x);
            BigInteger yy = Mod(y * y);
            return Mod(-xx + yy - 1 - DVal * xx * yy).IsZero;
        }

        private static BigInteger FromLittleEndian(byte[] b)
        {
            byte[] copy = new byte[b.Length + 1];
            Buffer.BlockCopy(b, 0, copy, 0, b.Length);
            return new BigInteger(copy, isUnsigned: true);
        }

        private static BigInteger FromBigEndian(byte[] b)
        {
            byte[] rev = new byte[b.Length];
            for (int i = 0; i < b.Length; i++) rev[i] = b[b.Length - 1 - i];
            return FromLittleEndian(rev);
        }

        private static byte[] EncodePoint(Point p)
        {
            BigInteger zi = BigInteger.ModPow(Mod(p.Z), Q - 2, Q);
            BigInteger x = Mod(p.X * zi);
            BigInteger y = Mod(p.Y * zi);
            byte[] outb = new byte[32];
            byte[] yb = y.ToByteArray(isUnsigned: true);
            Buffer.BlockCopy(yb, 0, outb, 0, Math.Min(32, yb.Length));
            if (!x.IsEven) outb[31] |= 0x80;
            return outb;
        }

        private static Point DecodePoint(byte[] b)
        {
            if (b.Length != 32) throw new ArgumentException("encoded point must be 32 bytes");
            bool sign = (b[31] & 0x80) != 0;
            byte[] yb = new byte[32];
            Buffer.BlockCopy(b, 0, yb, 0, 32);
            yb[31] &= 0x7f;
            BigInteger y = FromLittleEndian(yb);
            if (y >= Q) throw new ArgumentException("encoded point is not on the curve");
            BigInteger x = XRecover(y);
            if (sign != !x.IsEven) x = Q - x;
            if (!IsOnCurve(x, y)) throw new ArgumentException("encoded point is not on the curve");
            Point point = new Point(x, y, 1, Mod(x * y));
            if (!IsExtendedZero(ScalarMult(point, L)))
                throw new ArgumentException("encoded point is not in the prime-order subgroup");
            return point;
        }

        private static Point ArbitraryElement(byte[] seed)
        {
            byte[] h = Hkdf(seed, Encoding.ASCII.GetBytes("SPAKE2 arbitrary element"), 48);
            BigInteger y = FromBigEndian(h) % Q;
            for (int plus = 0; ; plus++)
            {
                BigInteger yp = Mod(y + plus);
                BigInteger x = XRecover(yp);
                if (!IsOnCurve(x, yp)) continue;
                Point p = new Point(x, yp, 1, Mod(x * yp));
                Point p8 = ScalarMult(p, 8);
                if (IsExtendedZero(p8)) continue;
                return p8;
            }
        }

        private static readonly Point BasePoint;
        private static readonly Point SPoint;

        static Crypto()
        {
            BigInteger by = Mod(4 * BigInteger.ModPow(5, Q - 2, Q));
            BigInteger bx = XRecover(by);
            BasePoint = new Point(bx, by, 1, Mod(bx * by));
            SPoint = ArbitraryElement(Encoding.ASCII.GetBytes("symmetric"));
        }

        private static BigInteger PasswordToScalar(byte[] pw)
        {
            byte[] h = Hkdf(pw, Encoding.ASCII.GetBytes("SPAKE2 pw"), 48);
            return FromBigEndian(h) % L;
        }

        private static BigInteger RandomScalar()
        {
            return FromBigEndian(RandomBytes(64)) % L;
        }

        public static string DebugBaseHex()
        {
            return ToHex(EncodePoint(BasePoint));
        }

        public static string DebugSHex()
        {
            return ToHex(EncodePoint(SPoint));
        }

        public static string ToHex(byte[] b)
        {
            StringBuilder sb = new StringBuilder(b.Length * 2);
            for (int i = 0; i < b.Length; i++) sb.Append(b[i].ToString("x2"));
            return sb.ToString();
        }

        // ------------------------------------------------------------ SPAKE2 symmetric

        public sealed class Spake2Symmetric
        {
            private readonly byte[] pw;
            private readonly byte[] id;
            private BigInteger xy;
            private byte[] outboundPoint;
            private bool started;
            private bool finished;

            public Spake2Symmetric(byte[] password, byte[] idSymmetric)
            {
                if (password == null) throw new ArgumentNullException("password");
                if (idSymmetric == null) throw new ArgumentNullException("idSymmetric");
                pw = (byte[])password.Clone();
                id = (byte[])idSymmetric.Clone();
            }

            public byte[] Start()
            {
                if (started) throw new InvalidOperationException("SPAKE2 Start() may only be called once");
                started = true;
                xy = RandomScalar();
                Point X = ScalarMult(BasePoint, xy);
                Point W = ScalarMult(SPoint, PasswordToScalar(pw));
                outboundPoint = EncodePoint(PointAdd(X, W));
                byte[] msg = new byte[33];
                msg[0] = (byte)'S';
                Buffer.BlockCopy(outboundPoint, 0, msg, 1, 32);
                return msg;
            }

            public byte[] Finish(byte[] inboundSideAndMessage)
            {
                if (!started) throw new InvalidOperationException("call Start() before Finish()");
                if (finished) throw new InvalidOperationException("SPAKE2 Finish() may only be called once");
                finished = true;
                if (inboundSideAndMessage == null || inboundSideAndMessage.Length != 33)
                    throw new ArgumentException("SPAKE2 peer message must be 33 bytes");
                if (inboundSideAndMessage[0] != (byte)'S')
                    throw new ArgumentException("SPAKE2 peer message has an unexpected side byte");
                byte[] inboundPoint = new byte[32];
                Buffer.BlockCopy(inboundSideAndMessage, 1, inboundPoint, 0, 32);
                if (Crypto.BytesEqual(inboundPoint, outboundPoint))
                    throw new CryptographicException("SPAKE2 reflection detected");

                Point Y = DecodePoint(inboundPoint);
                Point W = ScalarMult(SPoint, PasswordToScalar(pw));
                Point K = ScalarMult(PointAdd(Y, PointNegate(W)), xy);
                byte[] kBytes = EncodePoint(K);

                byte[] pwHash = Crypto.Sha256(pw);
                byte[] idHash = Crypto.Sha256(id);
                byte[] first, second;
                if (CompareBytes(inboundPoint, outboundPoint) <= 0) { first = inboundPoint; second = outboundPoint; }
                else { first = outboundPoint; second = inboundPoint; }

                byte[] transcript = new byte[32 + 32 + 32 + 32 + 32];
                int off = 0;
                Buffer.BlockCopy(pwHash, 0, transcript, off, 32); off += 32;
                Buffer.BlockCopy(idHash, 0, transcript, off, 32); off += 32;
                Buffer.BlockCopy(first, 0, transcript, off, 32); off += 32;
                Buffer.BlockCopy(second, 0, transcript, off, 32); off += 32;
                Buffer.BlockCopy(kBytes, 0, transcript, off, 32);
                return Crypto.Sha256(transcript);
            }

            private static int CompareBytes(byte[] a, byte[] b)
            {
                for (int i = 0; i < a.Length; i++)
                {
                    if (a[i] != b[i]) return a[i] < b[i] ? -1 : 1;
                }
                return 0;
            }
        }
    }
}
'@
}

# ---------------------------------------------------------------- tor (embedded C#)

# SOCKS5 client and Tor control-port discovery for routed transfers.
if (-not ("PSWormhole.Tor" -as [type])) {
  Add-Type -TypeDefinition @'
using System;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Text;

namespace PSWormhole
{
    public static class Tor
    {
        // Connect to targetHost:targetPort through a SOCKS5 proxy and return
        // the established stream. Hostnames are passed to the proxy as domain
        // names so DNS resolution happens at the proxy (important for Tor).
        public static NetworkStream SocksConnect(string proxyHost, int proxyPort,
                                                 string targetHost, int targetPort,
                                                 int timeoutMs)
        {
            if (string.IsNullOrEmpty(targetHost)) throw new ArgumentException("target host is empty");
            if (targetPort < 1 || targetPort > 65535) throw new ArgumentException("invalid target port");

            Socket socket = new Socket(SocketType.Stream, ProtocolType.Tcp);
            try
            {
                IAsyncResult ar = socket.BeginConnect(proxyHost, proxyPort, null, null);
                if (!ar.AsyncWaitHandle.WaitOne(timeoutMs))
                    throw new TimeoutException("SOCKS proxy connect timed out");
                socket.EndConnect(ar);
                socket.SendTimeout = timeoutMs;
                socket.ReceiveTimeout = timeoutMs;

                NetworkStream stream = new NetworkStream(socket, true);
                stream.ReadTimeout = timeoutMs;
                stream.WriteTimeout = timeoutMs;

                // Greeting: SOCKS5, one method, no authentication.
                WriteAll(stream, new byte[] { 5, 1, 0 });
                byte[] greeting = ReadExact(stream, 2);
                if (greeting[0] != 5) throw new Exception("proxy is not SOCKS5");
                if (greeting[1] != 0) throw new Exception("SOCKS5 proxy requires authentication");

                // Build CONNECT request.
                byte addressType;
                byte[] address;
                IPAddress parsed;
                if (IPAddress.TryParse(targetHost, out parsed) &&
                    parsed.AddressFamily == AddressFamily.InterNetwork)
                {
                    addressType = 1;
                    address = parsed.GetAddressBytes();
                }
                else if (IPAddress.TryParse(targetHost, out parsed) &&
                         parsed.AddressFamily == AddressFamily.InterNetworkV6)
                {
                    addressType = 4;
                    address = parsed.GetAddressBytes();
                }
                else
                {
                    byte[] name = Encoding.ASCII.GetBytes(targetHost);
                    if (name.Length > 255) throw new ArgumentException("target hostname too long");
                    addressType = 3;
                    address = new byte[name.Length + 1];
                    address[0] = (byte)name.Length;
                    Buffer.BlockCopy(name, 0, address, 1, name.Length);
                }

                byte[] request = new byte[4 + address.Length + 2];
                request[0] = 5;
                request[1] = 1; // CONNECT
                request[2] = 0;
                request[3] = addressType;
                Buffer.BlockCopy(address, 0, request, 4, address.Length);
                request[request.Length - 2] = (byte)(targetPort >> 8);
                request[request.Length - 1] = (byte)(targetPort & 0xff);
                WriteAll(stream, request);

                byte[] reply = ReadExact(stream, 4);
                if (reply[0] != 5) throw new Exception("bad SOCKS5 reply version");
                if (reply[1] != 0)
                    throw new Exception("SOCKS5 connect failed (code " + reply[1] + ")");

                int extra;
                if (reply[3] == 1) extra = 4 + 2;
                else if (reply[3] == 4) extra = 16 + 2;
                else if (reply[3] == 3)
                {
                    byte[] length = ReadExact(stream, 1);
                    extra = length[0] + 2;
                }
                else throw new Exception("bad SOCKS5 address type");
                ReadExact(stream, extra);
                return stream;
            }
            catch
            {
                socket.Dispose();
                throw;
            }
        }

        // Quick check whether host:port speaks SOCKS5 without authentication.
        public static bool ProbeSocks(string proxyHost, int proxyPort, int timeoutMs)
        {
            try
            {
                using (Socket socket = new Socket(SocketType.Stream, ProtocolType.Tcp))
                {
                    IAsyncResult ar = socket.BeginConnect(proxyHost, proxyPort, null, null);
                    if (!ar.AsyncWaitHandle.WaitOne(timeoutMs)) return false;
                    socket.EndConnect(ar);
                    socket.SendTimeout = timeoutMs;
                    socket.ReceiveTimeout = timeoutMs;
                    WriteAll(socket, new byte[] { 5, 1, 0 });
                    byte[] reply = new byte[2];
                    int got = 0;
                    while (got < 2)
                    {
                        int n = socket.Receive(reply, got, 2 - got, SocketFlags.None);
                        if (n <= 0) return false;
                        got += n;
                    }
                    return reply[0] == 5 && reply[1] == 0;
                }
            }
            catch
            {
                return false;
            }
        }

        // Ask a Tor control port for its TCP SOCKS listener. Supports
        // tcp:host:port, host:port and unix:/path endpoints, with cookie
        // authentication when the control port requires it.
        public static string ControlGetSocksPort(string endpoint, int timeoutMs)
        {
            using (Stream stream = OpenControlStream(endpoint, timeoutMs))
            {
                stream.ReadTimeout = timeoutMs;
                stream.WriteTimeout = timeoutMs;
                StreamReader reader = new StreamReader(stream, Encoding.ASCII, false, 4096, true);
                StringBuilder request = new StringBuilder();
                request.Append("PROTOCOLINFO 1\r\n");
                WriteControl(stream, request.ToString());
                string proto = ReadControlReply(reader);

                string cookieFile = FindCookieFile(proto);
                bool hasCookie = proto.IndexOf("COOKIE", StringComparison.OrdinalIgnoreCase) >= 0;
                if (hasCookie)
                {
                    if (string.IsNullOrEmpty(cookieFile) || !File.Exists(cookieFile))
                        throw new Exception("Tor control requires a cookie file that cannot be read");
                    byte[] cookie = File.ReadAllBytes(cookieFile);
                    StringBuilder hex = new StringBuilder(cookie.Length * 2);
                    foreach (byte b in cookie) hex.Append(b.ToString("x2"));
                    WriteControl(stream, "AUTHENTICATE " + hex.ToString() + "\r\n");
                    string auth = ReadControlReply(reader);
                    if (!IsOk(auth)) throw new Exception("Tor control authentication failed");
                }
                else
                {
                    // Even with METHODS=NULL the control connection must authenticate.
                    WriteControl(stream, "AUTHENTICATE\r\n");
                    string auth = ReadControlReply(reader);
                    if (!IsOk(auth)) throw new Exception("Tor control authentication failed");
                }

                WriteControl(stream, "GETINFO net/listeners/socks\r\n");
                string info = ReadControlReply(reader);
                if (!IsOk(info)) throw new Exception("Tor control GETINFO failed");

                string[] pieces = info.Split('"');
                for (int i = 1; i < pieces.Length; i += 2)
                {
                    string value = pieces[i].Trim();
                    if (value.StartsWith("unix:", StringComparison.OrdinalIgnoreCase)) continue;
                    if (value.StartsWith("tcp:", StringComparison.OrdinalIgnoreCase))
                        value = value.Substring(4);
                    int idx = value.LastIndexOf(':');
                    if (idx > 0)
                    {
                        int port;
                        if (int.TryParse(value.Substring(idx + 1), out port))
                            return value.Substring(0, idx) + ":" + port;
                    }
                }
                return null;
            }
        }

        private static Stream OpenControlStream(string endpoint, int timeoutMs)
        {
            if (endpoint.StartsWith("unix:", StringComparison.OrdinalIgnoreCase))
            {
                string path = endpoint.Substring(5);
                Socket socket = new Socket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified);
                try
                {
                    IAsyncResult ar = socket.BeginConnect(new UnixDomainSocketEndPoint(path), null, null);
                    if (!ar.AsyncWaitHandle.WaitOne(timeoutMs))
                        throw new TimeoutException("Tor control connect timed out");
                    socket.EndConnect(ar);
                    socket.SendTimeout = timeoutMs;
                    socket.ReceiveTimeout = timeoutMs;
                    return new NetworkStream(socket, true);
                }
                catch
                {
                    socket.Dispose();
                    throw;
                }
            }

            string value = endpoint;
            if (value.StartsWith("tcp:", StringComparison.OrdinalIgnoreCase))
                value = value.Substring(4);
            int idx = value.LastIndexOf(':');
            if (idx < 1) throw new ArgumentException("bad Tor control endpoint '" + endpoint + "'");
            string host = value.Substring(0, idx);
            if (host.StartsWith("[") && host.EndsWith("]"))
                host = host.Substring(1, host.Length - 2);
            int port;
            if (!int.TryParse(value.Substring(idx + 1), out port))
                throw new ArgumentException("bad Tor control port in '" + endpoint + "'");

            Socket tcp = new Socket(SocketType.Stream, ProtocolType.Tcp);
            try
            {
                IAsyncResult ar = tcp.BeginConnect(host, port, null, null);
                if (!ar.AsyncWaitHandle.WaitOne(timeoutMs))
                    throw new TimeoutException("Tor control connect timed out");
                tcp.EndConnect(ar);
                tcp.SendTimeout = timeoutMs;
                tcp.ReceiveTimeout = timeoutMs;
                return new NetworkStream(tcp, true);
            }
            catch
            {
                tcp.Dispose();
                throw;
            }
        }

        private static string FindCookieFile(string proto)
        {
            string marker = "COOKIEFILE=\"";
            int start = proto.IndexOf(marker, StringComparison.OrdinalIgnoreCase);
            if (start < 0) return null;
            start += marker.Length;
            int end = proto.IndexOf('"', start);
            if (end < 0) return null;
            return proto.Substring(start, end - start);
        }

        private static bool IsOk(string reply)
        {
            return reply.TrimStart().StartsWith("250", StringComparison.Ordinal);
        }

        private static string ReadControlReply(StreamReader reader)
        {
            StringBuilder all = new StringBuilder();
            while (true)
            {
                string line = reader.ReadLine();
                if (line == null) throw new IOException("Tor control connection closed");
                all.AppendLine(line);
                if (line.Length >= 4 && line[3] == '-') continue;
                if (line.Length >= 4 && line[3] == '+')
                {
                    while (true)
                    {
                        string data = reader.ReadLine();
                        if (data == null) throw new IOException("Tor control connection closed");
                        if (data == ".") break;
                        all.AppendLine(data);
                    }
                    continue;
                }
                return all.ToString();
            }
        }

        private static void WriteControl(Stream stream, string text)
        {
            WriteAll(stream, Encoding.ASCII.GetBytes(text));
        }

        private static void WriteAll(Stream stream, byte[] data)
        {
            stream.Write(data, 0, data.Length);
            stream.Flush();
        }

        private static void WriteAll(Socket socket, byte[] data)
        {
            int offset = 0;
            while (offset < data.Length)
                offset += socket.Send(data, offset, data.Length - offset, SocketFlags.None);
        }

        private static byte[] ReadExact(NetworkStream stream, int count)
        {
            byte[] buffer = new byte[count];
            int offset = 0;
            while (offset < count)
            {
                int read = stream.Read(buffer, offset, count - offset);
                if (read <= 0) throw new Exception("SOCKS proxy closed the connection");
                offset += read;
            }
            return buffer;
        }
    }
}
'@
}

function Invoke-PakeStart($W, [string]$Code) {
  $pw = [Text.Encoding]::UTF8.GetBytes($Code)
  $id = [Text.Encoding]::UTF8.GetBytes([string]$W.AppId)
  $W.Spake = [PSWormhole.Crypto+Spake2Symmetric]::new($pw, $id)
  return [PSWormhole.Crypto]::ToHex($W.Spake.Start())
}

function Invoke-PakeFinish($W, [string]$peerMsgHex) {
  $key = $W.Spake.Finish([Convert]::FromHexString($peerMsgHex))
  $W.KeyHex = [PSWormhole.Crypto]::ToHex($key)
  $verifier = [PSWormhole.Crypto]::ToHex([PSWormhole.Crypto]::Sha256($key))
  Dbg ("PAKE key=$(Short $W.KeyHex 16) verifier=$(Short $verifier 16)")
}

function Encrypt-PhaseHex($W, [string]$side, [string]$phase, [byte[]]$plaintext) {
  $key = [Convert]::FromHexString([string]$W.KeyHex)
  $phaseKey = [PSWormhole.Crypto]::PhaseKey($key, $side, $phase)
  $body = [PSWormhole.Crypto]::SecretBoxSealNonce($phaseKey, $plaintext)
  return [PSWormhole.Crypto]::ToHex($body)
}

function Decrypt-PhaseBytes($W, [string]$side, [string]$phase, [string]$bodyHex) {
  $key = [Convert]::FromHexString([string]$W.KeyHex)
  $phaseKey = [PSWormhole.Crypto]::PhaseKey($key, $side, $phase)
  $body = [Convert]::FromHexString($bodyHex)
  return ,([PSWormhole.Crypto]::SecretBoxOpenNonce($phaseKey, $body))
}

# ---------------------------------------------------------------- small utils

function RandSide { $b = New-Object byte[] 5; [Security.Cryptography.RandomNumberGenerator]::Fill($b); -join ($b | ForEach-Object { $_.ToString("x2") }) }
function New-TransitSide { $b = New-Object byte[] 8; [Security.Cryptography.RandomNumberGenerator]::Fill($b); -join ($b | ForEach-Object { $_.ToString("x2") }) }
function Convert-BytesToHex([byte[]]$b) { return ([Convert]::ToHexString($b)).ToLowerInvariant() }
function Convert-HexToBytes([string]$h) { return [Convert]::FromHexString($h) }

# PGP word list (256 even + 256 odd words), exactly as used by magic-wormhole.
# Python's PGPWordList.choose_words() starts with an odd-list word, then alternates.
$script:PGPOddWords = @(
  "adroitness", "adviser", "aftermath", "aggregate", "alkali", "almighty", "amulet", "amusement",
  "antenna", "applicant", "apollo", "armistice", "article", "asteroid", "atlantic", "atmosphere",
  "autopsy", "babylon", "backwater", "barbecue", "belowground", "bifocals", "bodyguard", "bookseller",
  "borderline", "bottomless", "bradbury", "bravado", "brazilian", "breakaway", "burlington", "businessman",
  "butterfat", "camelot", "candidate", "cannonball", "capricorn", "caravan", "caretaker", "celebrate",
  "cellulose", "certify", "chambermaid", "cherokee", "chicago", "clergyman", "coherence", "combustion",
  "commando", "company", "component", "concurrent", "confidence", "conformist", "congregate", "consensus",
  "consulting", "corporate", "corrosion", "councilman", "crossover", "crucifix", "cumbersome", "customer",
  "dakota", "decadence", "december", "decimal", "designing", "detector", "detergent", "determine",
  "dictator", "dinosaur", "direction", "disable", "disbelief", "disruptive", "distortion", "document",
  "embezzle", "enchanting", "enrollment", "enterprise", "equation", "equipment", "escapade", "eskimo",
  "everyday", "examine", "existence", "exodus", "fascinate", "filament", "finicky", "forever",
  "fortitude", "frequency", "gadgetry", "galveston", "getaway", "glossary", "gossamer", "graduate",
  "gravity", "guitarist", "hamburger", "hamilton", "handiwork", "hazardous", "headwaters", "hemisphere",
  "hesitate", "hideaway", "holiness", "hurricane", "hydraulic", "impartial", "impetus", "inception",
  "indigo", "inertia", "infancy", "inferno", "informant", "insincere", "insurgent", "integrate",
  "intention", "inventive", "istanbul", "jamaica", "jupiter", "leprosy", "letterhead", "liberty",
  "maritime", "matchmaker", "maverick", "medusa", "megaton", "microscope", "microwave", "midsummer",
  "millionaire", "miracle", "misnomer", "molasses", "molecule", "montana", "monument", "mosquito",
  "narrative", "nebula", "newsletter", "norwegian", "october", "ohio", "onlooker", "opulent",
  "orlando", "outfielder", "pacific", "pandemic", "pandora", "paperweight", "paragon", "paragraph",
  "paramount", "passenger", "pedigree", "pegasus", "penetrate", "perceptive", "performance", "pharmacy",
  "phonetic", "photograph", "pioneer", "pocketful", "politeness", "positive", "potato", "processor",
  "provincial", "proximate", "puberty", "publisher", "pyramid", "quantity", "racketeer", "rebellion",
  "recipe", "recover", "repellent", "replica", "reproduce", "resistor", "responsive", "retraction",
  "retrieval", "retrospect", "revenue", "revival", "revolver", "sandalwood", "sardonic", "saturday",
  "savagery", "scavenger", "sensation", "sociable", "souvenir", "specialist", "speculate", "stethoscope",
  "stupendous", "supportive", "surrender", "suspicious", "sympathy", "tambourine", "telephone", "therapist",
  "tobacco", "tolerance", "tomorrow", "torpedo", "tradition", "travesty", "trombonist", "truncated",
  "typewriter", "ultimate", "undaunted", "underfoot", "unicorn", "unify", "universe", "unravel",
  "upcoming", "vacancy", "vagabond", "vertigo", "virginia", "visitor", "vocalist", "voyager",
  "warranty", "waterloo", "whimsical", "wichita", "wilmington", "wyoming", "yesteryear", "yucatan"
)
$script:PGPEvenWords = @(
  "aardvark", "absurd", "accrue", "acme", "adrift", "adult", "afflict", "ahead",
  "aimless", "algol", "allow", "alone", "ammo", "ancient", "apple", "artist",
  "assume", "athens", "atlas", "aztec", "baboon", "backfield", "backward", "banjo",
  "beaming", "bedlamp", "beehive", "beeswax", "befriend", "belfast", "berserk", "billiard",
  "bison", "blackjack", "blockade", "blowtorch", "bluebird", "bombast", "bookshelf", "brackish",
  "breadline", "breakup", "brickyard", "briefcase", "burbank", "button", "buzzard", "cement",
  "chairlift", "chatter", "checkup", "chisel", "choking", "chopper", "christmas", "clamshell",
  "classic", "classroom", "cleanup", "clockwork", "cobra", "commence", "concert", "cowbell",
  "crackdown", "cranky", "crowfoot", "crucial", "crumpled", "crusade", "cubic", "dashboard",
  "deadbolt", "deckhand", "dogsled", "dragnet", "drainage", "dreadful", "drifter", "dropper",
  "drumbeat", "drunken", "dupont", "dwelling", "eating", "edict", "egghead", "eightball",
  "endorse", "endow", "enlist", "erase", "escape", "exceed", "eyeglass", "eyetooth",
  "facial", "fallout", "flagpole", "flatfoot", "flytrap", "fracture", "framework", "freedom",
  "frighten", "gazelle", "geiger", "glitter", "glucose", "goggles", "goldfish", "gremlin",
  "guidance", "hamlet", "highchair", "hockey", "indoors", "indulge", "inverse", "involve",
  "island", "jawbone", "keyboard", "kickoff", "kiwi", "klaxon", "locale", "lockup",
  "merit", "minnow", "miser", "mohawk", "mural", "music", "necklace", "neptune",
  "newborn", "nightbird", "oakland", "obtuse", "offload", "optic", "orca", "payday",
  "peachy", "pheasant", "physique", "playhouse", "pluto", "preclude", "prefer", "preshrunk",
  "printer", "prowler", "pupil", "puppy", "python", "quadrant", "quiver", "quota",
  "ragtime", "ratchet", "rebirth", "reform", "regain", "reindeer", "rematch", "repay",
  "retouch", "revenge", "reward", "rhythm", "ribcage", "ringbolt", "robust", "rocker",
  "ruffled", "sailboat", "sawdust", "scallion", "scenic", "scorecard", "scotland", "seabird",
  "select", "sentence", "shadow", "shamrock", "showgirl", "skullcap", "skydive", "slingshot",
  "slowdown", "snapline", "snapshot", "snowcap", "snowslide", "solo", "southward", "soybean",
  "spaniel", "spearhead", "spellbind", "spheroid", "spigot", "spindle", "spyglass", "stagehand",
  "stagnate", "stairway", "standard", "stapler", "steamship", "sterling", "stockman", "stopwatch",
  "stormy", "sugar", "surmount", "suspense", "sweatband", "swelter", "tactics", "talon",
  "tapeworm", "tempest", "tiger", "tissue", "tonic", "topmost", "tracker", "transit",
  "trauma", "treadmill", "trojan", "trouble", "tumor", "tunnel", "tycoon", "uncut",
  "unearth", "unwind", "uproot", "upset", "upshot", "vapor", "village", "virus",
  "vulcan", "waffle", "wallet", "watchword", "wayside", "willow", "woodlark", "zulu"
)

function MakeWords($n) {
  $rng = [Security.Cryptography.RandomNumberGenerator]::Create()
  try {
    $ws = @()
    for ($i = 0; $i -lt $n; $i++) {
      $b = New-Object byte[] 1
      $rng.GetBytes($b)
      if ($i % 2 -eq 0) { $ws += $script:PGPOddWords[[int]$b[0]] }
      else { $ws += $script:PGPEvenWords[[int]$b[0]] }
    }
    return ($ws -join "-")
  } finally { $rng.Dispose() }
}

# ---------------------------------------------------------------- tor

function Convert-TorSocksEndpoint([string]$Value, [string]$Label) {
  $v = $Value.Trim()
  if ($v -match '^(?i)tcp:') { $v = $v.Substring(4) }
  $idx = $v.LastIndexOf(":")
  if ($idx -lt 1) { throw "bad $Label '$Value' (expected host:port)" }
  $h = $v.Substring(0, $idx).Trim()
  if ($h.StartsWith("[") -and $h.EndsWith("]")) { $h = $h.Substring(1, $h.Length - 2) }
  if (-not $h) { throw "bad $Label host in '$Value'" }
  $p = 0
  if (-not [int]::TryParse($v.Substring($idx + 1), [ref]$p) -or $p -lt 1 -or $p -gt 65535) {
    throw "bad $Label port in '$Value'"
  }
  return @{ Host = $h; Port = $p; Display = ($h + ":" + $p) }
}

function Resolve-TorSocks([string]$Socks, [string]$ControlPort) {
  if ($Socks) {
    $ep = Convert-TorSocksEndpoint $Socks "Tor SOCKS endpoint"
    Dbg "tor: using configured SOCKS5 proxy $($ep.Display)"
    return $ep
  }

  if ($ControlPort) {
    Dbg "tor: querying control port $ControlPort"
    try {
      $hp = [PSWormhole.Tor]::ControlGetSocksPort($ControlPort, 5000)
    } catch {
      throw "cannot query Tor control port '$ControlPort': $($_.Exception.Message)"
    }
    if (-not $hp) { throw "Tor control port '$ControlPort' did not report a TCP SOCKS listener" }
    $ep = Convert-TorSocksEndpoint $hp "Tor SOCKS endpoint"
    Dbg "tor: control port reports SOCKS5 proxy $($ep.Display)"
    return $ep
  }

  $candidates = @()
  if (-not $IsWindows) { $candidates += "unix:/var/run/tor/control" }
  $candidates += "tcp:127.0.0.1:9051", "tcp:127.0.0.1:9151"
  foreach ($c in $candidates) {
    try {
      $hp = [PSWormhole.Tor]::ControlGetSocksPort($c, 3000)
      if ($hp) {
        $ep = Convert-TorSocksEndpoint $hp "Tor SOCKS endpoint"
        Dbg "tor: $c reports SOCKS5 proxy $($ep.Display)"
        return $ep
      }
    } catch {
      Dbg "tor: control endpoint $c unavailable ($($_.Exception.Message))"
    }
  }

  foreach ($hp in @("127.0.0.1:9050", "127.0.0.1:9150")) {
    $ep = Convert-TorSocksEndpoint $hp "Tor SOCKS endpoint"
    if ([PSWormhole.Tor]::ProbeSocks($ep.Host, $ep.Port, 1000)) {
      Dbg "tor: found SOCKS5 proxy at $($ep.Display)"
      return $ep
    }
  }
  throw "Tor requested but no SOCKS5 proxy was found. Start Tor, or pass -TorSocks host:port (or -TorControlPort tcp:host:port)."
}

# ---------------------------------------------------------------- mailbox

function Send-Ws($W, $obj) {
  $json = $obj | ConvertTo-Json -Depth 10 -Compress
  $bytes = [Text.Encoding]::UTF8.GetBytes($json)
  $null = $W.Ws.SendAsync([ArraySegment[byte]]::new($bytes), [Net.WebSockets.WebSocketMessageType]::Text, $true, $W.Cts.Token).GetAwaiter().GetResult()
}

function Recv-Ws($W) {
  $buf = New-Object byte[] 65536
  $ms = New-Object IO.MemoryStream
  while ($true) {
    $seg = [ArraySegment[byte]]::new($buf)
    $r = $W.Ws.ReceiveAsync($seg, $W.Cts.Token).GetAwaiter().GetResult()
    if ($r.MessageType -eq [Net.WebSockets.WebSocketMessageType]::Close) { throw "websocket closed" }
    $ms.Write($buf, 0, $r.Count)
    if ($r.EndOfMessage) { break }
  }
  $txt = [Text.Encoding]::UTF8.GetString($ms.ToArray())
  try { $o = $txt | ConvertFrom-Json } catch { throw "bad ws message: $txt" }
  if ($script:DbgOn) {
    $props = $o.PSObject.Properties
    $type = if ($props['type']) { [string]$o.type } else { "" }
    $phase = if ($props['phase']) { [string]$o.phase } else { "" }
    $os = if ($props['side']) { [string]$o.side } else { "" }
    $bodyInfo = ""
    if ($props['body']) { $bodyInfo = " body=" + (Short ([string]$o.body) 32) }
    Dbg ("ws <- type={0} phase={1} side={2}{3}" -f $type, $phase, $os, $bodyInfo)
  }
  return $o
}

function Connect-Mailbox($W) {
  Dbg "connecting to $($W.MailboxUrl) (appid=$($W.AppId), crypto=embedded-csharp)"
  $W.Ws = [Net.WebSockets.ClientWebSocket]::new()
  $W.Cts = [Threading.CancellationTokenSource]::new()
  if ($W.TorEnabled) {
    $proxyUri = "socks5://$($W.TorSocksHost):$($W.TorSocksPort)"
    $W.Ws.Options.Proxy = [Net.WebProxy]::new($proxyUri)
    Dbg "mailbox: routing through SOCKS5 proxy $($W.TorSocksHost):$($W.TorSocksPort)"
  }
  $null = $W.Ws.ConnectAsync([Uri]$W.MailboxUrl, $W.Cts.Token).GetAwaiter().GetResult()
  $W.Side = RandSide
  Dbg "my side=$($W.Side)"
  Send-Ws $W @{type="bind"; appid=$W.AppId; side=$W.Side}
  while ($true) {
    $m = Recv-Ws $W
    if ($m.type -eq "welcome") { break }
    if ($m.type -eq "error") { throw "server: $($m.error)" }
  }
}

function Allocate-Code($W) {
  Send-Ws $W @{type="allocate"}
  while ($true) {
    $m = Recv-Ws $W
    if ($m.type -eq "allocated") { Dbg "allocated nameplate=$($m.nameplate)"; return "$($m.nameplate)-$(MakeWords 2)" }
    if ($m.type -eq "error") { throw $m.error }
  }
}

function Open-Code($W, $Code) {
  $np = ($Code -split "-",2)[0]
  Send-Ws $W @{type="claim"; nameplate=$np}
  while ($true) {
    $m = Recv-Ws $W
    if ($m.type -eq "claimed") {
      Dbg "claimed mailbox=$($m.mailbox)"
      Send-Ws $W @{type="open"; mailbox=[string]$m.mailbox}
      return
    }
    if ($m.type -eq "error") { throw $m.error }
  }
}

function Send-Close($W, $mood = "happy") {
  try { Send-Ws $W @{type="close"; mood=$mood} } catch {}
}

# ---------------------------------------------------------------- wormhole crypto

function Encode-PakeBody([string]$myMsgHex) {
  $json = @{ pake_v1 = $myMsgHex } | ConvertTo-Json -Compress
  return Convert-BytesToHex ([Text.Encoding]::UTF8.GetBytes($json))
}
function Decode-PakeBody([string]$bodyHex) {
  $bytes = Convert-HexToBytes $bodyHex
  $json = [Text.Encoding]::UTF8.GetString($bytes)
  $obj = $json | ConvertFrom-Json
  return [string]$obj.pake_v1
}

function Wait-PeerPhase($W, [string]$phase, [int]$timeoutSec = 300) {
  $deadline = (Get-Date).AddSeconds($timeoutSec)
  while ((Get-Date) -lt $deadline) {
    $m = Recv-Ws $W
    if ($m.type -eq "error") { throw $m.error }
    if ($m.type -eq "message" -and [string]$m.side -ne $W.Side -and [string]$m.phase -eq $phase) { return $m }
  }
  throw "timeout waiting for phase '$phase'"
}

function Invoke-PakeSender($W, $Code) {
  $myMsgHex = Invoke-PakeStart $W $Code
  Send-Ws $W @{type="add"; phase="pake"; body=(Encode-PakeBody $myMsgHex)}
  $peer = Wait-PeerPhase $W "pake" 300
  Invoke-PakeFinish $W (Decode-PakeBody ([string]$peer.body))
}

function Invoke-PakeReceiver($W, $Code) {
  $peer = Wait-PeerPhase $W "pake" 300
  $myMsgHex = Invoke-PakeStart $W $Code
  Send-Ws $W @{type="add"; phase="pake"; body=(Encode-PakeBody $myMsgHex)}
  Invoke-PakeFinish $W (Decode-PakeBody ([string]$peer.body))
}

function Send-Version($W) {
  $verJson = '{"app_versions":{}}'
  $bodyHex = Encrypt-PhaseHex $W ([string]$W.Side) "version" ([Text.Encoding]::UTF8.GetBytes($verJson))
  Send-Ws $W @{type="add"; phase="version"; body=$bodyHex}
}

function Send-AppData($W, $obj) {
  $json = $obj | ConvertTo-Json -Depth 10 -Compress
  $phase = [string]$W.TxPhase
  $W.TxPhase = [int]$W.TxPhase + 1
  Dbg ("app -> phase=$phase $json")
  $bodyHex = Encrypt-PhaseHex $W ([string]$W.Side) $phase ([Text.Encoding]::UTF8.GetBytes($json))
  Send-Ws $W @{type="add"; phase=$phase; body=$bodyHex}
}

function Decrypt-AppData($W, $side, $phase, $bodyHex) {
  $bytes = Decrypt-PhaseBytes $W ([string]$side) ([string]$phase) ([string]$bodyHex)
  $json = [Text.Encoding]::UTF8.GetString($bytes)
  return ($json | ConvertFrom-Json)
}

function Wait-AppAnswer($W, [int]$timeoutSec = 300) {
  $deadline = (Get-Date).AddSeconds($timeoutSec)
  while ((Get-Date) -lt $deadline) {
    $m = Recv-Ws $W
    if ($m.type -eq "error") { throw $m.error }
    if ($m.type -ne "message" -or [string]$m.side -eq $W.Side) { continue }
    if ([string]$m.phase -eq "version") { continue }
    if ([string]$m.phase -notmatch '^\d+$') { continue }
    $obj = Decrypt-AppData $W $m.side $m.phase $m.body
    $err = Get-Prop $obj 'error'
    if ($null -ne $err) { throw "remote error: $err" }
    $ans = Get-Prop $obj 'answer'
    if ($null -ne $ans) { return $ans }
    if ($null -ne (Get-Prop $obj 'transit')) { Dbg "peer transit hints received (ignored; using configured relay)" }
  }
  throw "timeout waiting for answer"
}

# ---------------------------------------------------------------- transit

function Derive-Key([string]$keyHex, [string]$purpose, [int]$length = 32) {
  $key = [Convert]::FromHexString($keyHex)
  $info = [Text.Encoding]::UTF8.GetBytes($purpose)
  return [PSWormhole.Crypto]::ToHex([PSWormhole.Crypto]::Hkdf($key, $info, $length))
}

function New-TransitHint($RelayHost, [int]$RelayPort) {
  return @{
    "abilities-v1" = @(
      @{ type = "direct-tcp-v1" },
      @{ type = "relay-v1" }
    )
    "hints-v1" = @(
      @{
        type = "relay-v1"
        hints = @(
          @{ type = "direct-tcp-v1"; priority = 0.0; hostname = $RelayHost; port = $RelayPort }
        )
      }
    )
  }
}

function Send-StreamBytes($stream, [byte[]]$bytes) {
  $stream.Write($bytes, 0, $bytes.Length)
  $stream.Flush()
}

function Read-UntilBytes($stream, [byte[]]$delim) {
  $out = [System.Collections.Generic.List[byte]]::new()
  while ($true) {
    $b = $stream.ReadByte()
    if ($b -lt 0) { throw "transit stream closed during handshake" }
    $out.Add([byte]$b)
    if ($out.Count -ge $delim.Length) {
      $match = $true
      for ($i = 0; $i -lt $delim.Length; $i++) {
        if ($out[$out.Count - $delim.Length + $i] -ne $delim[$i]) { $match = $false; break }
      }
      if ($match) { return ,$out.ToArray() }
    }
  }
}

function Read-ExactlyBytes($stream, [int]$n) {
  $buf = New-Object byte[] $n
  $off = 0
  while ($off -lt $n) {
    $r = $stream.Read($buf, $off, $n - $off)
    if ($r -le 0) { throw "transit stream closed (wanted $n bytes, got $off)" }
    $off += $r
  }
  return ,$buf
}

function Build-TransitHandshake([string]$transitKeyHex, [bool]$isSender) {
  if ($isSender) {
    $id = Derive-Key $transitKeyHex "transit_sender" 32
    return [Text.Encoding]::ASCII.GetBytes("transit sender $id ready`n`n")
  } else {
    $id = Derive-Key $transitKeyHex "transit_receiver" 32
    return [Text.Encoding]::ASCII.GetBytes("transit receiver $id ready`n`n")
  }
}

function Connect-Transit($W, [string]$role) {
  $relay = [string]$W.TransitRelay
  $idx = $relay.LastIndexOf(":")
  if ($idx -lt 1) { throw "bad transit relay '$relay' (expected host:port)" }
  $hostName = $relay.Substring(0, $idx)
  $port = [int]$relay.Substring($idx + 1)
  Dbg "transit: connecting to relay $hostName`:$port as $role (side=$($W.TransitSide))"
  if ($W.TorEnabled) {
    Dbg "transit: routing through SOCKS5 proxy $($W.TorSocksHost):$($W.TorSocksPort)"
    try {
      $stream = [PSWormhole.Tor]::SocksConnect($W.TorSocksHost, $W.TorSocksPort, $hostName, $port, 30000)
    } catch {
      throw "cannot connect to transit relay $hostName`:$port through Tor: $($_.Exception.Message)"
    }
    $W.Tcp = $null
    $W.Stream = $stream
  } else {
    $tcp = [Net.Sockets.TcpClient]::new()
    try {
      $task = $tcp.ConnectAsync($hostName, $port)
      if (-not $task.Wait(20000)) { throw "transit relay connect timeout" }
      if ($tcp.Connected -ne $true) { throw "transit relay not connected" }
    } catch {
      try { $tcp.Dispose() } catch {}
      throw "cannot connect to transit relay $hostName`:$port : $($_.Exception.Message)"
    }
    $stream = $tcp.GetStream()
    $W.Tcp = $tcp
    $W.Stream = $stream
  }
  $stream.ReadTimeout = 120000
  $stream.WriteTimeout = 120000

  $token = Derive-Key $W.TransitKey "transit_relay_token" 32
  $line = "please relay $token for side $($W.TransitSide)`n"
  Send-StreamBytes $stream ([Text.Encoding]::ASCII.GetBytes($line))

  $ok = Read-UntilBytes $stream ([Text.Encoding]::ASCII.GetBytes("`n"))
  $okText = [Text.Encoding]::ASCII.GetString($ok)
  if ($okText.Trim() -ne "ok") { throw "transit relay rejected handshake: $($okText.Trim())" }
  Dbg "transit: relay accepted, exchanging handshakes"

  $isSender = ($role -eq "sender")
  $myHs = Build-TransitHandshake $W.TransitKey $isSender
  $expectHs = Build-TransitHandshake $W.TransitKey (-not $isSender)
  Send-StreamBytes $stream $myHs
  $peerHs = Read-UntilBytes $stream ([Text.Encoding]::ASCII.GetBytes("`n`n"))
  if (-not [System.Linq.Enumerable]::SequenceEqual([byte[]]$peerHs, [byte[]]$expectHs)) {
    throw "transit peer handshake mismatch"
  }

  if ($isSender) {
    Send-StreamBytes $stream ([Text.Encoding]::ASCII.GetBytes("go`n"))
    $W.SendRecordKey = Derive-Key $W.TransitKey "transit_record_sender_key" 32
    $W.RecvRecordKey = Derive-Key $W.TransitKey "transit_record_receiver_key" 32
  } else {
    $go = Read-UntilBytes $stream ([Text.Encoding]::ASCII.GetBytes("`n"))
    if ([Text.Encoding]::ASCII.GetString($go) -ne "go`n") { throw "transit handshake did not complete (no go)" }
    $W.SendRecordKey = Derive-Key $W.TransitKey "transit_record_receiver_key" 32
    $W.RecvRecordKey = Derive-Key $W.TransitKey "transit_record_sender_key" 32
  }
  Dbg "transit: secure channel established"
}

function Send-TRecord($W, [string]$keyHex, [ref]$nonce, [byte[]]$plaintext) {
  $counter = [uint64]$nonce.Value
  $nonce.Value = $counter + [uint64]1
  $key = [Convert]::FromHexString($keyHex)
  $cipher = [PSWormhole.Crypto]::SecretBoxSealCounter($key, $counter, $plaintext)
  $len = $cipher.Length
  $lenBytes = [byte[]]@(
    [byte](($len -shr 24) -band 0xff),
    [byte](($len -shr 16) -band 0xff),
    [byte](($len -shr 8) -band 0xff),
    [byte]($len -band 0xff)
  )
  Send-StreamBytes $W.Stream $lenBytes
  Send-StreamBytes $W.Stream $cipher
}

function Receive-TRecord($W, [string]$keyHex, [ref]$nonce) {
  $lb = Read-ExactlyBytes $W.Stream 4
  $len = ([int]$lb[0] -shl 24) -bor ([int]$lb[1] -shl 16) -bor ([int]$lb[2] -shl 8) -bor [int]$lb[3]
  if ($len -lt 0) { throw "bad transit record length" }
  $cipher = Read-ExactlyBytes $W.Stream $len
  $counter = [uint64]$nonce.Value
  $nonce.Value = $counter + [uint64]1
  $key = [Convert]::FromHexString($keyHex)
  return ,([PSWormhole.Crypto]::SecretBoxOpenCounter($key, $counter, $cipher))
}

function Send-FileOverTransit($W, [string]$path, [long]$filesize) {
  $fs = [IO.File]::OpenRead($path)
  $hash = [Security.Cryptography.IncrementalHash]::CreateHash([Security.Cryptography.HashAlgorithmName]::SHA256)
  $sendNonce = [uint64]0
  $recvNonce = [uint64]0
  $buf = New-Object byte[] 16384
  $sent = [long]0
  $lastPct = -1
  try {
    while (($n = $fs.Read($buf, 0, $buf.Length)) -gt 0) {
      $chunk = New-Object byte[] $n
      [Array]::Copy($buf, $chunk, $n)
      $hash.AppendData($chunk)
      Send-TRecord $W $W.SendRecordKey ([ref]$sendNonce) $chunk
      $sent += $n
      if ($filesize -gt 0) {
        $pct = [int](($sent * 100) / $filesize)
        if ($pct -ne $lastPct -and ($pct % 10) -eq 0) { Write-Host "Sending: $pct%" -NoNewline; $lastPct = $pct }
      }
    }
    $hashHex = Convert-BytesToHex ($hash.GetHashAndReset())
    Write-Host ""
    Dbg "transit: sent $sent bytes, sha256=$hashHex"
  } finally {
    $fs.Dispose()
    $hash.Dispose()
  }
  $ackBytes = Receive-TRecord $W $W.RecvRecordKey ([ref]$recvNonce)
  $ack = [Text.Encoding]::UTF8.GetString($ackBytes) | ConvertFrom-Json
  $ackOk = Get-Prop $ack 'ack'
  if ([string]$ackOk -ne "ok") { throw "transfer failed: remote ack = $ackOk" }
  $ackHash = Get-Prop $ack 'sha256'
  if ($null -ne $ackHash -and [string]$ackHash -ne $hashHex) {
    throw "transfer failed: remote sha256 mismatch ($ackHash != $hashHex)"
  }
  Write-Host "Transfer complete (confirmation received)." -ForegroundColor Green
}

function Receive-FileOverTransit($W, [long]$filesize, [string]$destPath) {
  $tmp = "$destPath.wormhole-tmp"
  $fs = [IO.File]::Create($tmp)
  $hash = [Security.Cryptography.IncrementalHash]::CreateHash([Security.Cryptography.HashAlgorithmName]::SHA256)
  $recvNonce = [uint64]0
  $received = [long]0
  $lastPct = -1
  try {
    while ($received -lt $filesize) {
      $rec = Receive-TRecord $W $W.RecvRecordKey ([ref]$recvNonce)
      if ($rec.Length -eq 0) { continue }
      $remaining = $filesize - $received
      if ($rec.Length -gt $remaining) { $rec = $rec[0..([int]$remaining - 1)] }
      $fs.Write($rec, 0, $rec.Length)
      $hash.AppendData($rec)
      $received += $rec.Length
      $pct = [int](($received * 100) / $filesize)
      if ($pct -ne $lastPct -and ($pct % 10) -eq 0) { Write-Host "Receiving: $pct%" -NoNewline; $lastPct = $pct }
    }
  } finally {
    $fs.Dispose()
  }
  $hashHex = Convert-BytesToHex ($hash.GetHashAndReset())
  $hash.Dispose()
  Write-Host ""
  if ($received -lt $filesize) { throw "connection dropped before full file received ($received/$filesize)" }

  if (Test-Path $destPath) { Remove-Item -Force $destPath }
  Move-Item -LiteralPath $tmp -Destination $destPath -Force
  Write-Host "Received file written to $destPath" -ForegroundColor Green

  $sendNonce = [uint64]0
  $ackJson = '{"ack":"ok","sha256":"' + $hashHex + '"}'
  Send-TRecord $W $W.SendRecordKey ([ref]$sendNonce) ([Text.Encoding]::UTF8.GetBytes($ackJson))
  Dbg "transit: sent ack sha256=$hashHex"
}

# ---------------------------------------------------------------- main

Write-Host "Magic Wormhole (PowerShell) <-> Python interop" -ForegroundColor Cyan

$torEnabled = [bool]($Tor -or $TorSocks -or $TorControlPort)
$torEndpoint = $null
if ($torEnabled) {
  $torEndpoint = Resolve-TorSocks -Socks $TorSocks -ControlPort $TorControlPort
  Write-Host "Using Tor SOCKS5 proxy $($torEndpoint.Display)" -ForegroundColor Cyan
}

$W = @{
  MailboxUrl = $MailboxUrl
  AppId = $AppId
  TransitRelay = $TransitRelay
  TorEnabled = $torEnabled
  TorSocksHost = $null
  TorSocksPort = 0
  Side = $null
  KeyHex = $null
  Spake = $null
  TxPhase = 0
  TransitSide = $null
  TransitKey = $null
  Ws = $null
  Cts = $null
  Tcp = $null
  Stream = $null
}
if ($torEndpoint) {
  $W.TorSocksHost = [string]$torEndpoint.Host
  $W.TorSocksPort = [int]$torEndpoint.Port
}

try {
  Connect-Mailbox $W

  if ($Action -eq "send" -or $Action -eq "send-file" -or $Action -eq "sendfile") {
    $isFile = ($Action -ne "send")
    if ($isFile) {
      if (-not $MessageOrPath) { throw "Provide a file path: pwsh ./Invoke-Wormhole.ps1 send-file <path>" }
      $filePath = (Resolve-Path -LiteralPath $MessageOrPath -ErrorAction Stop).Path
      $fi = Get-Item -LiteralPath $filePath
      if ($fi.PSIsContainer) { throw "Directories are not supported. Zip it first." }
      $filesize = [long]$fi.Length
      $filename = $fi.Name
      if (-not $Code) { $Code = Allocate-Code $W; Write-Host "`nWormhole code: $Code" -ForegroundColor Green; Write-Host "Give this code to the receiver." -ForegroundColor Green }
      else { Write-Host "Using code: $Code" -ForegroundColor Green }
      Open-Code $W $Code
      Write-Host "PAKE..." -ForegroundColor Cyan
      Invoke-PakeSender $W $Code
      Send-Version $W
      Write-Host "PAKE ok." -ForegroundColor Green
      # transit offer goes first (phase 0), then the file offer (phase 1)
      $W.TransitSide = New-TransitSide
      $W.TransitKey = Derive-Key $W.KeyHex "$($W.AppId)/transit-key" 32
      $idx = ([string]$W.TransitRelay).LastIndexOf(":")
      $rh = ([string]$W.TransitRelay).Substring(0, $idx)
      $rp = [int]([string]$W.TransitRelay).Substring($idx + 1)
      Send-AppData $W @{ transit = (New-TransitHint $rh $rp) }
      Send-AppData $W @{ offer = @{ file = @{ filename = $filename; filesize = $filesize } } }
      Write-Host "Sent file offer: $filename ($filesize bytes). Waiting for answer..." -ForegroundColor Yellow
      $answer = Wait-AppAnswer $W
      $fileAck = Get-Prop $answer 'file_ack'
      if ($null -eq $fileAck -or [string]$fileAck -ne "ok") {
        throw "transfer rejected or ambiguous answer: $($answer | ConvertTo-Json -Compress)"
      }
      Write-Host "Receiver accepted. Connecting transit..." -ForegroundColor Cyan
      Connect-Transit $W "sender"
      Send-FileOverTransit $W $filePath $filesize
    } else {
      if (-not $MessageOrPath) { $MessageOrPath = Read-Host "Message to send" }
      if (-not $Code) { $Code = Allocate-Code $W; Write-Host "`nWormhole code: $Code" -ForegroundColor Green; Write-Host "Give this code to the receiver." -ForegroundColor Green }
      else { Write-Host "Using code: $Code" -ForegroundColor Green }
      Open-Code $W $Code
      Write-Host "PAKE..." -ForegroundColor Cyan
      Invoke-PakeSender $W $Code
      Send-Version $W
      Write-Host "PAKE ok." -ForegroundColor Green
      Send-AppData $W @{ offer = @{ message = $MessageOrPath } }
      $answer = Wait-AppAnswer $W
      $msgAck = Get-Prop $answer 'message_ack'
      if ($null -eq $msgAck -or [string]$msgAck -ne "ok") {
        throw "receiver did not acknowledge: $($answer | ConvertTo-Json -Compress)"
      }
      Write-Host "Text message sent." -ForegroundColor Green
    }
    Send-Close $W
  }
  else {
    # receive
    if (-not $Code) { $Code = Read-Host "Enter wormhole code" }
    Open-Code $W $Code
    Write-Host "Waiting for sender..." -ForegroundColor Cyan
    Invoke-PakeReceiver $W $Code
    Send-Version $W
    Write-Host "PAKE ok." -ForegroundColor Green

    $offer = $null
    $deadline = (Get-Date).AddSeconds(300)
    while ($null -eq $offer -and (Get-Date) -lt $deadline) {
      $m = Recv-Ws $W
      if ($m.type -eq "error") { throw $m.error }
      if ($m.type -ne "message" -or [string]$m.side -eq $W.Side) { continue }
      if ([string]$m.phase -eq "version") { continue }
      if ([string]$m.phase -notmatch '^\d+$') { continue }
      $obj = Decrypt-AppData $W $m.side $m.phase $m.body
      $err = Get-Prop $obj 'error'
      if ($null -ne $err) { throw "remote error: $err" }
      if ($null -ne (Get-Prop $obj 'transit')) {
        if (-not $W.TransitSide) {
          Dbg "peer transit message received"
          $W.TransitSide = New-TransitSide
          $W.TransitKey = Derive-Key $W.KeyHex "$($W.AppId)/transit-key" 32
          $idx = ([string]$W.TransitRelay).LastIndexOf(":")
          $rh = ([string]$W.TransitRelay).Substring(0, $idx)
          $rp = [int]([string]$W.TransitRelay).Substring($idx + 1)
          Send-AppData $W @{ transit = (New-TransitHint $rh $rp) }
        }
      }
      $off = Get-Prop $obj 'offer'
      if ($null -ne $off) { $offer = $off }
    }
    if ($null -eq $offer) { throw "timeout waiting for offer" }

    $offerMessage = Get-Prop $offer 'message'
    $offerFile = Get-Prop $offer 'file'
    if ($null -ne $offerMessage) {
      Write-Host "`n--- Text message ---`n$offerMessage`n--------------------" -ForegroundColor Green
      Send-AppData $W @{ answer = @{ message_ack = "ok" } }
    }
    elseif ($null -ne $offerFile) {
      $fname = [string](Get-Prop $offerFile 'filename')
      $fsize = [long](Get-Prop $offerFile 'filesize')
      Write-Host "`n--- File offer ---" -ForegroundColor Yellow
      Write-Host "Filename: $fname"
      Write-Host "Size:     $fsize bytes"
      Write-Host "------------------" -ForegroundColor Yellow
      if ($AcceptFile) {
        $ok = $true
      } else {
        $prompt = Read-Host "Accept? [Y/n]"
        $ok = (-not ($prompt -match '^(n|no)$'))
      }
      if (-not $ok) {
        Send-AppData $W @{ error = "transfer rejected" }
        throw "transfer rejected by receiver"
      }
      if (-not $W.TransitSide) { throw "peer did not send transit hints; cannot transfer file" }
      if (-not $OutFile) {
        $base = [IO.Path]::GetFileName($fname)
        if (-not $base) { $base = "wormhole-download.bin" }
        $destPath = Join-Path (Get-Location).Path $base
      } else {
        $destPath = $OutFile
        if (Test-Path -LiteralPath $destPath -PathType Container) {
          $destPath = Join-Path $destPath ([IO.Path]::GetFileName($fname))
        }
      }
      Send-AppData $W @{ answer = @{ file_ack = "ok" } }
      Write-Host "Receiving via transit..." -ForegroundColor Cyan
      Connect-Transit $W "receiver"
      Receive-FileOverTransit $W $fsize $destPath
    }
    else {
      throw "unknown offer: $($offer | ConvertTo-Json -Depth 5 -Compress)"
    }
    Send-Close $W
  }
}
finally {
  try { if ($W.Stream) { $W.Stream.Dispose() } } catch {}
  try { if ($W.Tcp) { $W.Tcp.Dispose() } } catch {}
  try { if ($W.Ws) { $W.Ws.Dispose() } } catch {}
  try { if ($W.Cts) { $W.Cts.Dispose() } } catch {}
}
Write-Host "Done." -ForegroundColor Cyan
