#!/usr/bin/env python3
"""Membuat kunci AES-128 acak (16 byte) dan menyimpannya ke berkas terpisah.
Kunci TIDAK dicetak ke layar supaya aman saat direkam.

Contoh : python3 gen_key.py secret.key
"""
import os
import stat
import sys

path = sys.argv[1] if len(sys.argv) > 1 else "secret.key"
if os.path.exists(path):
    raise SystemExit(f"{path} sudah ada, tidak ditimpa.")
with open(path, "w", encoding="utf-8") as f:
    f.write(os.urandom(16).hex() + "\n")
os.chmod(path, stat.S_IRUSR | stat.S_IWUSR)
print(f"Kunci baru disimpan di {path} (izin 600). Jangan di-commit / dibagikan lewat chat.")
