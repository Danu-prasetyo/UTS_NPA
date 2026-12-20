#!/usr/bin/env python3
"""
Client OTP versi perbaikan: pesan dienkripsi AES-128-GCM sebelum dikirim.

Contoh : OTP_AES_KEY=<hex> python3 client_secure.py --host 192.168.10.10 --port 5051 --id 1
    atau: python3 client_secure.py --host 192.168.10.10 --keyfile secret.key --id 1
"""
import argparse
import json
import os
import random
import socket
import time

import secure_common as sc


def ambil_seq(path_state, client_id):
    """Nomor urut disimpan di berkas kecil supaya tetap naik walau client dijalankan ulang."""
    data = {}
    if os.path.exists(path_state):
        with open(path_state, "r", encoding="utf-8") as f:
            data = json.load(f)
    seq = data.get(str(client_id), 0) + 1
    data[str(client_id)] = seq
    with open(path_state, "w", encoding="utf-8") as f:
        json.dump(data, f)
    return seq


def main():
    ap = argparse.ArgumentParser(description="Client OTP AES-128-GCM")
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=5051)
    ap.add_argument("--id", type=int, default=1, help="client_id (angka)")
    ap.add_argument("--user", default="mhs001")
    ap.add_argument("--otp", default=None)
    ap.add_argument("--keyfile", default=None)
    ap.add_argument("--state", default="client_seq.json")
    ap.add_argument("--skew", type=int, default=0,
                    help="(khusus pengujian) geser timestamp dalam detik, mis. -120")
    args = ap.parse_args()

    kunci = sc.muat_kunci(args.keyfile)
    otp = args.otp or f"{random.randint(0, 999999):06d}"       # OTP dummy
    seq = ambil_seq(args.state, args.id)
    ts_ms = int(time.time() * 1000) + args.skew * 1000
    plaintext = json.dumps({"user": args.user, "otp": otp,
                            "pesan": "Kode verifikasi layanan akademik (dummy)"}).encode()

    frame = sc.buat_frame(kunci, args.id, seq, ts_ms, plaintext)
    with socket.create_connection((args.host, args.port), timeout=5) as s:
        s.sendall(frame)
        balasan = s.recv(64).decode().strip()
    print(f"Terkirim client_id={args.id} seq={seq} ({len(frame)} byte terenkripsi)")
    print(f"Balasan server: {balasan}")


if __name__ == "__main__":
    main()
