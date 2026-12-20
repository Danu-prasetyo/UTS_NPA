#!/usr/bin/env python3
"""
Client OTP versi awal (TANPA enkripsi).
Mengirim OTP dummy + timestamp ke server melalui TCP.

Contoh : python3 client_plain.py --host 192.168.10.10 --port 5050 --user mhs001
"""
import argparse
import json
import random
import socket
from datetime import datetime


def main():
    ap = argparse.ArgumentParser(description="Client OTP tanpa enkripsi")
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=5050)
    ap.add_argument("--user", default="mhs001")
    ap.add_argument("--otp", default=None, help="OTP dummy 6 digit (acak jika kosong)")
    args = ap.parse_args()

    otp = args.otp or f"{random.randint(0, 999999):06d}"   # data dummy, bukan OTP asli
    pesan = {
        "user": args.user,
        "otp": otp,
        "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
    }
    data = (json.dumps(pesan) + "\n").encode("utf-8")

    with socket.create_connection((args.host, args.port), timeout=5) as s:
        s.sendall(data)
        balasan = s.recv(256).decode().strip()
    print(f"Terkirim: {pesan}")
    print(f"Balasan server: {balasan}")


if __name__ == "__main__":
    main()
