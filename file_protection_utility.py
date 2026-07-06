#!/usr/bin/env python3
"""File Protection Utility.

Protects a file with a password and restores it later with integrity checks.
This is an educational utility that uses only Python's standard library.
"""

from __future__ import annotations

import argparse
import getpass
import hashlib
import hmac
import json
import os
import secrets
import struct
import sys
from pathlib import Path


MAGIC = b"FPU1"
SALT_SIZE = 16
NONCE_SIZE = 16
KEY_SIZE = 32
PBKDF2_ROUNDS = 250_000
HEADER_SIZE = len(MAGIC) + SALT_SIZE + NONCE_SIZE
TAG_SIZE = 32
CHUNK_SIZE = 64 * 1024


class ProtectionError(Exception):
    """Raised when a protected file cannot be restored."""


def derive_keys(password: str, salt: bytes) -> tuple[bytes, bytes]:
    key_material = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        salt,
        PBKDF2_ROUNDS,
        dklen=KEY_SIZE * 2,
    )
    return key_material[:KEY_SIZE], key_material[KEY_SIZE:]


def keystream_chunk(key: bytes, nonce: bytes, counter: int, size: int) -> bytes:
    output = bytearray()
    block_counter = counter
    while len(output) < size:
        output.extend(
            hmac.new(
                key,
                nonce + struct.pack(">Q", block_counter),
                hashlib.sha256,
            ).digest()
        )
        block_counter += 1
    return bytes(output[:size])


def xor_bytes(data: bytes, stream: bytes) -> bytes:
    return bytes(byte ^ stream_byte for byte, stream_byte in zip(data, stream))


def protect_file(source: Path, destination: Path, password: str) -> None:
    if not source.is_file():
        raise FileNotFoundError(f"Input file not found: {source}")

    salt = secrets.token_bytes(SALT_SIZE)
    nonce = secrets.token_bytes(NONCE_SIZE)
    encryption_key, auth_key = derive_keys(password, salt)
    header = MAGIC + salt + nonce
    mac = hmac.new(auth_key, header, hashlib.sha256)

    destination.parent.mkdir(parents=True, exist_ok=True)
    with source.open("rb") as src, destination.open("wb") as dst:
        dst.write(header)
        counter = 0
        while True:
            chunk = src.read(CHUNK_SIZE)
            if not chunk:
                break
            stream = keystream_chunk(encryption_key, nonce, counter, len(chunk))
            encrypted = xor_bytes(chunk, stream)
            mac.update(encrypted)
            dst.write(encrypted)
            counter += (len(chunk) + 31) // 32
        dst.write(mac.digest())


def restore_file(source: Path, destination: Path, password: str) -> None:
    if not source.is_file():
        raise FileNotFoundError(f"Protected file not found: {source}")
    if source.stat().st_size < HEADER_SIZE + TAG_SIZE:
        raise ProtectionError("Protected file is too small or damaged.")

    raw = source.read_bytes()
    header = raw[:HEADER_SIZE]
    encrypted_content = raw[HEADER_SIZE:-TAG_SIZE]
    stored_tag = raw[-TAG_SIZE:]

    if not header.startswith(MAGIC):
        raise ProtectionError("Unsupported or invalid protected file format.")

    salt = header[len(MAGIC) : len(MAGIC) + SALT_SIZE]
    nonce = header[len(MAGIC) + SALT_SIZE : HEADER_SIZE]
    encryption_key, auth_key = derive_keys(password, salt)
    expected_tag = hmac.new(auth_key, header + encrypted_content, hashlib.sha256).digest()

    if not hmac.compare_digest(stored_tag, expected_tag):
        raise ProtectionError("Wrong password or protected file was modified.")

    destination.parent.mkdir(parents=True, exist_ok=True)
    with destination.open("wb") as dst:
        counter = 0
        offset = 0
        while offset < len(encrypted_content):
            chunk = encrypted_content[offset : offset + CHUNK_SIZE]
            stream = keystream_chunk(encryption_key, nonce, counter, len(chunk))
            dst.write(xor_bytes(chunk, stream))
            counter += (len(chunk) + 31) // 32
            offset += len(chunk)


def inspect_file(source: Path) -> dict[str, object]:
    if not source.is_file():
        raise FileNotFoundError(f"Protected file not found: {source}")

    size = source.stat().st_size
    with source.open("rb") as file:
        header = file.read(HEADER_SIZE)
    return {
        "path": str(source),
        "size_bytes": size,
        "format": "FPU1" if header.startswith(MAGIC) else "unknown",
        "can_restore": size >= HEADER_SIZE + TAG_SIZE and header.startswith(MAGIC),
    }


def read_password(prompt: str, provided: str | None) -> str:
    password = provided if provided is not None else getpass.getpass(prompt)
    if not password:
        raise ValueError("Password cannot be empty.")
    return password


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="file-protection-utility",
        description="Protect and restore files with password-based access control.",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    protect = subparsers.add_parser("protect", help="Convert a file into protected format.")
    protect.add_argument("input", type=Path, help="File to protect.")
    protect.add_argument("output", type=Path, help="Protected output file.")
    protect.add_argument("--password", help="Password. If omitted, you will be prompted.")

    restore = subparsers.add_parser("restore", help="Restore a protected file.")
    restore.add_argument("input", type=Path, help="Protected input file.")
    restore.add_argument("output", type=Path, help="Restored output file.")
    restore.add_argument("--password", help="Password. If omitted, you will be prompted.")

    inspect = subparsers.add_parser("inspect", help="Show protected file metadata.")
    inspect.add_argument("input", type=Path, help="Protected input file.")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        if args.command == "protect":
            password = read_password("Create password: ", args.password)
            protect_file(args.input, args.output, password)
            print(f"Protected file written to: {args.output}")
        elif args.command == "restore":
            password = read_password("Enter password: ", args.password)
            restore_file(args.input, args.output, password)
            print(f"Restored file written to: {args.output}")
        elif args.command == "inspect":
            print(json.dumps(inspect_file(args.input), indent=2))
        return 0
    except (FileNotFoundError, ProtectionError, ValueError, OSError) as error:
        print(f"Error: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
