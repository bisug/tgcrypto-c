# TgCrypto-C

AES-256 IGE, CTR, and CBC for Telegram (MTProto, CDN files, Passport) as a
Python C extension. Drop-in replacement for `tgcrypto`: distribution name
`tgcrypto-c`, import name `tgcrypto`, same six functions and output.

Breaking change from the original: CTR/CBC IVs and the CTR state must be
writable buffers (`bytearray`/`memoryview`). Immutable `bytes` raise
`BufferError` instead of being written into.

Requires Python 3.9+. Prebuilt wheels: Linux (x86_64, ARM64), macOS
(Intel, Apple Silicon), Windows (AMD64, 32-bit). Free-threaded CPython
(3.14t+) builds from source.

## Install

```bash
python -m pip install tgcrypto-c
# or: uv pip install tgcrypto-c
# from source: python -m pip install git+https://github.com/bisug/tgcrypto-c
```

On x86 with AES-NI, hardware AES is used (detected at runtime); otherwise a
portable software fallback runs. Both paths produce identical output.
Build without AES-NI with `CFLAGS="-DTGCRYPTO_NO_AESNI -O2"` (keep `-O2`).

## API

```text
import tgcrypto

tgcrypto.ige256_encrypt(data: bytes-like, key: bytes-like, iv: bytes-like) -> bytes
tgcrypto.ige256_decrypt(data, key, iv) -> bytes
tgcrypto.ctr256_encrypt(data, key, iv: writable, state: writable) -> bytes
tgcrypto.ctr256_decrypt(data, key, iv, state) -> bytes  # same XOR operation
tgcrypto.cbc256_encrypt(data, key, iv: writable) -> bytes
tgcrypto.cbc256_decrypt(data, key, iv) -> bytes

tgcrypto.CTRContext(key, iv, state=0)   # .update(data) -> bytes, any length
tgcrypto.IGEContext(key, iv, decrypt=False)  # .update(data), 16-byte aligned
tgcrypto.CBCContext(key, iv, decrypt=False)  # .update(data), 16-byte aligned
```

Buffer semantics:

- `ige256_*` copies the 32-byte IV locally. Read-only buffers are fine.
- `ctr256_*` updates the 16-byte counter and 1-byte state in place.
- `cbc256_*` updates the 16-byte IV in place to the last ciphertext block.
- IGE and CBC data must be a non-empty multiple of 16 bytes. Context
  `update()` rejects empty input.
- One-shot calls snapshot key/IV/state before releasing the GIL. Do not
  mutate the input buffer during a call, and do not share one caller-owned
  `iv`/`state` across threads.

```python
import os
import tgcrypto

key = os.urandom(32)

# IGE / CBC: pad data to a multiple of 16 first.
data = os.urandom(1024)
data += bytes(-len(data) % 16)
iv32 = os.urandom(32)
encrypted = tgcrypto.ige256_encrypt(data, key, iv32)
assert tgcrypto.ige256_decrypt(encrypted, key, iv32) == data

# CTR streaming with one-shot calls: iv/state carry over between chunks.
iv = bytearray(os.urandom(16))
state = bytearray(1)
chunk = tgcrypto.ctr256_encrypt(b"hello", key, iv, state)

# Contexts expand the key once and keep chaining state between updates.
ctx = tgcrypto.CTRContext(key, os.urandom(16))
out = ctx.update(b"hello")
```

## Threads and performance

Calls of 8 KiB or more release the GIL and run concurrently across threads.
Concurrent `update()` calls on one context are serialized by an internal
lock; which thread gets which chunk position is not deterministic, so lock
externally when assignment must be deterministic.

```bash
python benchmarks/bench_modes.py
python benchmarks/bench_threads.py
```

## Security notes

No third-party audit. The AES-NI path uses constant-time hardware
instructions. The portable fallback is table-based and is not hardened
against cache-timing side channels. `ige256_decrypt` does not verify the
MTProto `msg_key`; callers must.

## Testing

```bash
python -m pip install . pytest pycryptodome cryptography
python -m pytest
```

`pycryptodome`/`cryptography` provide independent reference vectors; tests
that need them skip when absent.

## License

LGPLv3+, see [COPYING.lesser](COPYING.lesser). Based on Pyrogram's
`tgcrypto`, copyright Dan and contributors.
