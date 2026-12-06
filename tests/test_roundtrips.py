# Deterministic randomized roundtrips for all modes (seeded RNG).
import random
import unittest

import tgcrypto

RNG = random.Random(20261206)


def randbytes(n):
    return RNG.randbytes(n)


class TestIgeRoundtrip(unittest.TestCase):
    def test_block_counts_both_directions(self):
        for blocks in (1, 2, 3, 4, 5, 16, 63, 64, 65):
            with self.subTest(blocks=blocks):
                data, key, iv = randbytes(blocks * 16), randbytes(32), randbytes(32)
                ct = tgcrypto.ige256_encrypt(data, key, iv)
                self.assertEqual(tgcrypto.ige256_decrypt(ct, key, iv), data)
                pt = tgcrypto.ige256_decrypt(data, key, iv)
                self.assertEqual(tgcrypto.ige256_encrypt(pt, key, iv), data)

    def test_zero_blocks_diffuse(self):
        key, iv = randbytes(32), randbytes(32)
        ct = tgcrypto.ige256_encrypt(bytes(64), key, iv)
        self.assertNotEqual(ct[:16], ct[16:32])
        self.assertEqual(tgcrypto.ige256_decrypt(ct, key, iv), bytes(64))


class TestCbcRoundtrip(unittest.TestCase):
    def test_block_counts(self):
        for blocks in (1, 2, 3, 4, 5, 16, 63, 64, 65):
            with self.subTest(blocks=blocks):
                data = randbytes(blocks * 16)
                key, iv = randbytes(32), randbytes(16)
                ct = tgcrypto.cbc256_encrypt(data, key, bytearray(iv))
                self.assertEqual(
                    tgcrypto.cbc256_decrypt(ct, key, bytearray(iv)), data
                )

    def test_iv_chains_to_last_block_and_chunks(self):
        key, iv = randbytes(32), randbytes(16)
        data = randbytes(64)
        enc_iv = bytearray(iv)
        ct = tgcrypto.cbc256_encrypt(data, key, enc_iv)
        self.assertEqual(bytes(enc_iv), ct[-16:])

        dec_iv = bytearray(iv)
        pt = b"".join(
            tgcrypto.cbc256_decrypt(ct[i:i + 16], key, dec_iv)
            for i in range(0, len(ct), 16)
        )
        self.assertEqual(pt, data)


class TestCtrRoundtrip(unittest.TestCase):
    LENGTHS = (1, 2, 15, 16, 17, 31, 32, 33, 63, 64, 65, 100, 127, 128, 129, 1000)

    def test_edge_lengths_all_states(self):
        key = randbytes(32)
        for n in self.LENGTHS:
            for state in (0, 1, 7, 15):
                with self.subTest(length=n, state=state):
                    data = randbytes(n)
                    iv = randbytes(16)
                    ct = tgcrypto.ctr256_encrypt(
                        data, key, bytearray(iv), bytearray([state])
                    )
                    self.assertEqual(
                        tgcrypto.ctr256_decrypt(
                            ct, key, bytearray(iv), bytearray([state])
                        ),
                        data,
                    )

    def test_matches_cryptography_reference_when_streamed(self):
        try:
            from cryptography.hazmat.primitives.ciphers import (
                Cipher,
                algorithms,
                modes,
            )
        except ImportError:
            self.skipTest("cryptography package required")

        key, iv = randbytes(32), randbytes(16)
        data = randbytes(1000)
        encryptor = Cipher(algorithms.AES(key), modes.CTR(iv)).encryptor()
        expected = encryptor.update(data) + encryptor.finalize()

        enc_iv, enc_state = bytearray(iv), bytearray(1)
        got = b"".join(
            tgcrypto.ctr256_encrypt(data[i:i + 100], key, enc_iv, enc_state)
            for i in range(0, len(data), 100)
        )
        self.assertEqual(got, expected)


if __name__ == "__main__":
    unittest.main()
