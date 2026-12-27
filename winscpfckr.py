#!/usr/bin/env python3
"""Decode WinSCP stored session passwords.

WinSCP does not encrypt saved passwords, it obfuscates them with a
reversible XOR/complement scheme keyed on the session's username and
hostname. This tool reverses that scheme given the hex-encoded
Password value from a .ini export or the registry.
"""

from __future__ import annotations

import argparse
import sys
from dataclasses import dataclass

MAGIC = 0xA3
FLAG_EXTENDED = 0xFF


class DecodeError(Exception):
    """Raised when the ciphertext cannot be decoded with the given key."""


@dataclass(frozen=True)
class Session:
    username: str
    hostname: str

    @property
    def key(self) -> str:
        return self.username + self.hostname


class ByteCursor:
    """Walks the raw ciphertext one decoded byte at a time."""

    def __init__(self, data: bytes) -> None:
        self._data = data
        self._pos = 0

    def next_byte(self) -> int:
        if self._pos >= len(self._data):
            raise DecodeError("ciphertext ended unexpectedly")
        raw = self._data[self._pos]
        self._pos += 1
        return (255 - (raw ^ MAGIC)) % 256

    def skip(self, count: int) -> None:
        if self._pos + count > len(self._data):
            raise DecodeError("ciphertext ended unexpectedly")
        self._pos += count


def decode_password(ciphertext_hex: str, session: Session) -> str:
    cursor = ByteCursor(bytes.fromhex(ciphertext_hex))

    flag = cursor.next_byte()
    if flag == FLAG_EXTENDED:
        cursor.next_byte()
        length = cursor.next_byte()
    else:
        length = flag

    offset = cursor.next_byte()
    cursor.skip(offset)

    payload = bytes(cursor.next_byte() for _ in range(length))
    decoded = payload.decode(errors="replace")

    if not decoded.startswith(session.key):
        raise DecodeError(
            f"decoded value does not start with expected key '{session.key}' "
            "(wrong username/hostname for this entry)"
        )
    return decoded[len(session.key):]


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="winscpfckr.py",
        description="Decode a WinSCP stored session password.",
    )
    parser.add_argument(
        "password",
        metavar="HEX_PASSWORD",
        help="Hex-encoded Password value from WinSCP.ini or the registry",
    )
    parser.add_argument(
        "-u", "--username",
        required=True,
        help="Session username (as stored in the [Sessions\\...] key)",
    )
    parser.add_argument(
        "-H", "--hostname",
        required=True,
        help="Session hostname (as stored in the [Sessions\\...] key)",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    session = Session(username=args.username, hostname=args.hostname)

    try:
        print(decode_password(args.password, session))
    except (DecodeError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
