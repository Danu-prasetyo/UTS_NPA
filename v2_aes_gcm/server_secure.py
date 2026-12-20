#!/usr/bin/env python3
"""
Server OTP versi perbaikan: AES-128-GCM + perlindungan replay.

Urutan pemeriksaan untuk setiap frame:
  1. format frame dan versi
  2. dekripsi + verifikasi tag GCM (header ikut sebagai AAD)  -> gagal = REJECT_TAG
  3. timestamp masih dalam jendela waktu                       -> gagal = REJECT_EXPIRED
  4. nomor urut harus lebih besar dari yang terakhir diterima  -> gagal = REJECT_REPLAY
  5. nonce belum pernah dipakai                                -> gagal = REJECT_NONCE
Pesan baru ditampilkan setelah semua pemeriksaan lolos.

Jalankan : OTP_AES_KEY=<hex> python3 server_secure.py --port 5051
     atau: python3 server_secure.py --port 5051 --keyfile secret.key
"""
import argparse
import json
import logging
import socket
import threading
import time
from datetime import datetime

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

import secure_common as sc

lock = threading.Lock()
seq_terakhir = {}        # client_id -> nomor urut terbesar yang sudah diterima
nonce_terlihat = set()   # nonce yang sudah pernah dipakai


def proses_frame(kunci, body, jendela_detik):
    """Mengembalikan (status, client_id, seq, plaintext_dict atau None)."""
    try:
        header, nonce, ct_tag, versi, cid, seq, ts_ms = sc.urai_body(body)
    except Exception:
        return "REJECT_FORMAT", None, None, None
    if versi != sc.VERSI:
        return "REJECT_FORMAT", cid, seq, None

    # langkah 2: verifikasi tag. Jika header/ciphertext berubah satu bit saja, gagal.
    try:
        plaintext = AESGCM(kunci).decrypt(nonce, ct_tag, header)
    except InvalidTag:
        return "REJECT_TAG", cid, seq, None

    # langkah 3: pesan kedaluwarsa (atau jam client terlalu melenceng)
    selisih = abs(time.time() * 1000 - ts_ms) / 1000.0
    if selisih > jendela_detik:
        return "REJECT_EXPIRED", cid, seq, None

    with lock:
        # langkah 4: nomor urut harus naik terus
        if seq <= seq_terakhir.get(cid, 0):
            return "REJECT_REPLAY", cid, seq, None
        # langkah 5: nonce tidak boleh berulang
        if nonce in nonce_terlihat:
            return "REJECT_NONCE", cid, seq, None
        seq_terakhir[cid] = seq
        nonce_terlihat.add(nonce)

    try:
        isi = json.loads(plaintext.decode("utf-8"))
    except Exception:
        return "REJECT_FORMAT", cid, seq, None
    return "ACCEPTED", cid, seq, isi


def layani(conn, addr, kunci, jendela, log):
    ip, port = addr
    try:
        conn.settimeout(5)
        try:
            body = sc.baca_frame(conn)
        except Exception as e:
            log.warning("REJECT_FORMAT | %s:%s | %s", ip, port, e)
            print(f"[{datetime.now():%H:%M:%S}] DITOLAK  {ip}:{port}  alasan=REJECT_FORMAT", flush=True)
            conn.sendall(b"REJECT_FORMAT\n")
            return
        status, cid, seq, isi = proses_frame(kunci, body, jendela)
        waktu = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        if status == "ACCEPTED":
            otp_mask = str(isi.get("otp", ""))[:2] + "****"
            log.info("ACCEPTED | %s:%s | client_id=%s seq=%s | otp=%s", ip, port, cid, seq, otp_mask)
            print(f"[{waktu}] DITERIMA  {ip}:{port}  client_id={cid} seq={seq}\n"
                  f"           user={isi.get('user')}  OTP={isi.get('otp')}  "
                  f"pesan={isi.get('pesan')!r}", flush=True)
        else:
            log.warning("%s | %s:%s | client_id=%s seq=%s", status, ip, port, cid, seq)
            print(f"[{waktu}] DITOLAK   {ip}:{port}  client_id={cid} seq={seq}  alasan={status}",
                  flush=True)
        conn.sendall((status + "\n").encode())
    finally:
        conn.close()


def main():
    ap = argparse.ArgumentParser(description="Server OTP AES-128-GCM")
    ap.add_argument("--host", default="0.0.0.0")
    ap.add_argument("--port", type=int, default=5051)
    ap.add_argument("--keyfile", default=None)
    ap.add_argument("--window", type=int, default=30, help="jendela waktu valid (detik)")
    ap.add_argument("--log", default="server_secure.log")
    args = ap.parse_args()

    kunci = sc.muat_kunci(args.keyfile)
    logging.basicConfig(filename=args.log, level=logging.INFO,
                        format="%(asctime)s | %(levelname)s | %(message)s")
    log = logging.getLogger("otp-secure")

    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((args.host, args.port))
    srv.listen(5)
    log.info("server start %s:%s window=%ss", args.host, args.port, args.window)
    print(f"Server AES-128-GCM mendengarkan di {args.host}:{args.port} "
          f"(jendela waktu {args.window} detik)", flush=True)
    try:
        while True:
            conn, addr = srv.accept()
            threading.Thread(target=layani, args=(conn, addr, kunci, args.window, log),
                             daemon=True).start()
    except KeyboardInterrupt:
        print("\nServer dihentikan.")
    finally:
        srv.close()


if __name__ == "__main__":
    main()
