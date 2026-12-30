# Differential/property tests against independent cryptography primitives.
# Expected values are computed by the `cryptography` package, never by tgcrypto.
import os
import random
import unittest

import tgcrypto

try:
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    HAS_CRYPTOGRAPHY = True
except ImportError:
    HAS_CRYPTOGRAPHY = False


def _ctr_ref(key, iv, state, data):
    enc = Cipher(algorithms.AES(key), modes.CTR(iv)).encryptor()
    # Advance by `state` bytes inside the current counter block.
    prefix = b"\x00" * state
    return enc.update(prefix + data)[state:]


def _ige_encrypt_ref(key, iv, data):
    ecb = Cipher(algorithms.AES(key), modes.ECB()).encryptor()
    iv1, iv2 = iv[:16], iv[16:]
    out = bytearray()
    for i in range(0, len(data), 16):
        block = data[i:i + 16]
        x = bytes(a ^ b for a, b in zip(block, iv1))
        c = ecb.update(x)
        c = bytes(a ^ b for a, b in zip(c, iv2))
        out += c
        iv1, iv2 = c, block
    return bytes(out)


def _ige_decrypt_ref(key, iv, data):
    ecb = Cipher(algorithms.AES(key), modes.ECB()).decryptor()
    iv1, iv2 = iv[16:], iv[:16]
    out = bytearray()
    for i in range(0, len(data), 16):
        block = data[i:i + 16]
        x = bytes(a ^ b for a, b in zip(block, iv1))
        p = ecb.update(x)
        p = bytes(a ^ b for a, b in zip(p, iv2))
        out += p
        iv1, iv2 = p, block
    return bytes(out)


@unittest.skipUnless(HAS_CRYPTOGRAPHY, "cryptography package required")
class TestDifferentialCtr(unittest.TestCase):
    def test_random_lengths_and_states(self):
        rng = random.Random(0xC71)
        for _ in range(60):
            key = rng.randbytes(32)
            iv = rng.randbytes(16)
            state = rng.randrange(16)
            n = rng.choice([1, 2, 15, 16, 17, 31, 32, 33, 63, 64, 65, 100, 255, 256, 257, 1024, 8191, 8192, 8193, 65535])
            data = rng.randbytes(n)
            ref = _ctr_ref(key, iv, state, data)
            got = tgcrypto.ctr256_encrypt(data, key, bytearray(iv), bytearray([state]))
            self.assertEqual(got, ref, (n, state))
            # decrypt same as encrypt
            got2 = tgcrypto.ctr256_decrypt(ref, key, bytearray(iv), bytearray([state]))
            self.assertEqual(got2, data)

    def test_counter_carry_and_wrap(self):
        rng = random.Random(0xC72)
        key = rng.randbytes(32)
        data = rng.randbytes(64)
        for iv in [
            bytes([0]) * 15 + bytes([0xFF]),
            bytes([0]) * 14 + bytes([0xFF, 0xFF]),
            bytes([0xFF]) * 16,
            bytes([0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 0xFF]),
        ]:
            ref = _ctr_ref(key, iv, 0, data)
            got = tgcrypto.ctr256_encrypt(data, key, bytearray(iv), bytearray(1))
            self.assertEqual(got, ref)
            # IV mutated to iv + number of full blocks processed.
            iv2 = bytearray(iv)
            tgcrypto.ctr256_encrypt(data, key, iv2, bytearray(1))
            nblocks = len(data) // 16  # state ends at 0
            expected = ((int.from_bytes(iv, "big") + nblocks) & ((1 << 128) - 1)).to_bytes(16, "big")
            self.assertEqual(bytes(iv2), expected)

    def test_chunked_matches_reference(self):
        rng = random.Random(0xC73)
        key = rng.randbytes(32)
        iv = rng.randbytes(16)
        data = rng.randbytes(4096 + 37)
        ref = _ctr_ref(key, iv, 3, data)
        enc_iv, enc_state = bytearray(iv), bytearray([3])
        got = b"".join(
            tgcrypto.ctr256_encrypt(data[i:i + 137], key, enc_iv, enc_state)
            for i in range(0, len(data), 137)
        )
        self.assertEqual(got, ref)
        self.assertEqual(enc_state, bytearray([ (3 + len(data)) % 16 ]))


@unittest.skipUnless(HAS_CRYPTOGRAPHY, "cryptography package required")
class TestDifferentialCbc(unittest.TestCase):
    def test_random_blocks(self):
        rng = random.Random(0xCBc)
        for blocks in [1, 2, 3, 4, 5, 7, 8, 15, 16, 17, 64, 512, 513]:
            key = rng.randbytes(32)
            iv = rng.randbytes(16)
            data = rng.randbytes(blocks * 16)
            enc = Cipher(algorithms.AES(key), modes.CBC(iv)).encryptor()
            ref = enc.update(data) + enc.finalize()
            got = tgcrypto.cbc256_encrypt(data, key, bytearray(iv))
            self.assertEqual(got, ref)
            dec = Cipher(algorithms.AES(key), modes.CBC(iv)).decryptor()
            ref_pt = dec.update(ref) + dec.finalize()
            got_pt = tgcrypto.cbc256_decrypt(ref, key, bytearray(iv))
            self.assertEqual(got_pt, ref_pt)
            self.assertEqual(got_pt, data)


@unittest.skipUnless(HAS_CRYPTOGRAPHY, "cryptography package required")
class TestDifferentialIge(unittest.TestCase):
    def test_random_blocks_encrypt_decrypt(self):
        rng = random.Random(0x16E)
        for blocks in [1, 2, 3, 4, 5, 7, 8, 15, 16, 17, 64, 512]:
            key = rng.randbytes(32)
            iv = rng.randbytes(32)
            data = rng.randbytes(blocks * 16)
            ref_ct = _ige_encrypt_ref(key, iv, data)
            got_ct = tgcrypto.ige256_encrypt(data, key, iv)
            self.assertEqual(got_ct, ref_ct)
            ref_pt = _ige_decrypt_ref(key, iv, ref_ct)
            got_pt = tgcrypto.ige256_decrypt(ref_ct, key, iv)
            self.assertEqual(got_pt, ref_pt)
            self.assertEqual(got_pt, data)


@unittest.skipUnless(HAS_CRYPTOGRAPHY, "cryptography package required")
class TestLargeBoundary(unittest.TestCase):
    # Exercises >64MiB paths (F3). Keeps one size to limit RAM/time.
    SIZE = 64 * 1024 * 1024 + 32

    def test_ctr_large_boundary_bytes(self):
        rng = random.Random(0xB16)
        key = rng.randbytes(32)
        iv = rng.randbytes(16)
        data = os.urandom(self.SIZE)
        ref = _ctr_ref(key, iv, 3, data)
        got = tgcrypto.ctr256_encrypt(data, key, bytearray(iv), bytearray([3]))
        self.assertEqual(got, ref)

    def test_ctr_large_boundary_mutable(self):
        rng = random.Random(0xB16)
        key = rng.randbytes(32)
        iv = rng.randbytes(16)
        data = bytearray(os.urandom(self.SIZE))  # mutable >64MiB: GIL-held path
        ref = _ctr_ref(key, iv, 3, bytes(data))
        got = tgcrypto.ctr256_encrypt(data, key, bytearray(iv), bytearray([3]))
        self.assertEqual(got, ref)

    def test_cbc_large_boundary_mutable(self):
        rng = random.Random(0xB17)
        key = rng.randbytes(32)
        iv = rng.randbytes(16)
        data = bytearray(os.urandom(self.SIZE))
        enc = Cipher(algorithms.AES(key), modes.CBC(iv)).encryptor()
        ref = enc.update(bytes(data)) + enc.finalize()
        got = tgcrypto.cbc256_encrypt(data, key, bytearray(iv))
        self.assertEqual(got, ref)

    def test_ige_large_boundary_mutable(self):
        rng = random.Random(0xB18)
        key = rng.randbytes(32)
        iv = rng.randbytes(32)
        data = bytearray(os.urandom(self.SIZE))
        ref = _ige_encrypt_ref(key, iv, bytes(data))
        got = tgcrypto.ige256_encrypt(data, key, iv)
        self.assertEqual(got, ref)


if __name__ == "__main__":
    unittest.main()
