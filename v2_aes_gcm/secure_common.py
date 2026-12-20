"""
Modul bersama untuk versi aman (AES-128-GCM).

Format satu frame di jaringan:
  [4 byte panjang] [header 21 byte] [nonce 12 byte] [ciphertext + tag 16 byte]

Header (juga dipakai sebagai AAD, jadi tidak bisa diubah tanpa ketahuan):
  versi (1 byte) | client_id (4 byte) | nomor urut (8 byte) | timestamp ms (8 byte)
"""
import os
import struct

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

VERSI = 1
HEADER_FMT = ">BIQQ"                      # versi, client_id, seq, timestamp(ms)
HEADER_LEN = struct.calcsize(HEADER_FMT)  # 21
NONCE_LEN = 12
TAG_LEN = 16
MAX_FRAME = 2048


def muat_kunci(keyfile=None):
    """Ambil kunci 16 byte dari environment variable OTP_AES_KEY (hex)
    atau dari berkas kunci terpisah. Kunci tidak ditulis di kode."""
    hex_key = os.environ.get("OTP_AES_KEY")
    if not hex_key and keyfile:
        with open(keyfile, "r", encoding="utf-8") as f:
            hex_key = f.read().strip()
    if not hex_key:
        raise SystemExit("Kunci tidak ditemukan. Set OTP_AES_KEY atau gunakan --keyfile.")
    kunci = bytes.fromhex(hex_key)
    if len(kunci) != 16:
        raise SystemExit("Kunci harus 16 byte (32 karakter hex) untuk AES-128.")
    return kunci


def buat_frame(kunci, client_id, seq, ts_ms, plaintext):
    header = struct.pack(HEADER_FMT, VERSI, client_id, seq, ts_ms)
    nonce = os.urandom(NONCE_LEN)                    # nonce baru untuk setiap pesan
    ct_tag = AESGCM(kunci).encrypt(nonce, plaintext, header)   # header = AAD
    body = header + nonce + ct_tag
    return struct.pack(">I", len(body)) + body


def baca_frame(sock):
    """Baca satu frame utuh dari socket. Mengembalikan body (tanpa 4 byte panjang)."""
    panjang_b = _terima_n(sock, 4)
    (panjang,) = struct.unpack(">I", panjang_b)
    if panjang < HEADER_LEN + NONCE_LEN + TAG_LEN or panjang > MAX_FRAME:
        raise ValueError("panjang frame tidak wajar")
    return _terima_n(sock, panjang)


def _terima_n(sock, n):
    buf = b""
    while len(buf) < n:
        p = sock.recv(n - len(buf))
        if not p:
            raise ConnectionError("koneksi terputus")
        buf += p
    return buf


def urai_body(body):
    header = body[:HEADER_LEN]
    nonce = body[HEADER_LEN:HEADER_LEN + NONCE_LEN]
    ct_tag = body[HEADER_LEN + NONCE_LEN:]
    versi, client_id, seq, ts_ms = struct.unpack(HEADER_FMT, header)
    return header, nonce, ct_tag, versi, client_id, seq, ts_ms
