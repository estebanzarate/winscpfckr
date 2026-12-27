# winscpfckr

Decode WinSCP stored session passwords.

WinSCP does not encrypt the passwords saved in its session configuration.
It obfuscates them with a reversible XOR/complement scheme keyed on the
session's username and hostname. Given the hex-encoded `Password` value
from a `WinSCP.ini` export or the Windows registry, this tool reverses
that scheme and recovers the plaintext password.

## Usage

```
python3 winscpfckr.py HEX_PASSWORD -u USERNAME -H HOSTNAME
```

### Example

Given a WinSCP session configuration such as:

```ini
[Sessions\sarah@dc.darktrust.htb]
HostName=dc.darktrust.htb
UserName=sarah
Password=A35C7F5C2F3D2E3D34383F72383D2E37282E292F287234283E3914061B25313F10370D32126B7DE3D1E8D8816AF182FABE53
```

```bash
python3 winscpfckr.py A35C7F5C2F3D2E3D34383F72383D2E37282E292F287234283E3914061B25313F10370D32126B7DE3D1E8D8816AF182FABE53 -u sarah -H dc.darktrust.htb
```

## How it works

Each ciphertext byte is decoded as `255 - (byte XOR 0xA3)`. The decoded
stream begins with a flag byte (indicating whether an extended length
follows), a length byte, and an offset byte that is skipped before the
password payload. The decoded payload is prefixed with `username +
hostname`, which is stripped to yield the final password. If the
prefix doesn't match, the given username/hostname don't correspond to
this entry.

## Requirements

Python 3.9 or later. No external dependencies.
