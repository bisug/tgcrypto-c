# Chunk-split property: splitting input at every point must not change the
# result. CTR reuses one-shot calls with rotating iv/state (which exposes the
# final iv/state); IGE chains through a context; CBC rotates the iv.
import random
import unittest

import tgcrypto

RNG = random.Random(20261207)
KEY = RNG.randbytes(32)


class TestCtrSplits(unittest.TestCase):
    LENGTHS = (1, 2, 15, 16, 17, 31, 32, 33, 63, 64, 65, 100, 127, 128, 129,
               255, 256, 300)

    def test_every_split_all_states(self):
        iv0 = RNG.randbytes(16)
        for length in (0,) + self.LENGTHS:
            data = RNG.randbytes(length)
            for state in range(16):
                with self.subTest(length=length, state=state):
                    if length == 0:
                        with self.assertRaises(ValueError):
                            tgcrypto.ctr256_encrypt(
                                data, KEY, bytearray(iv0), bytearray([state])
                            )
                        continue

                    ref_iv, ref_state = bytearray(iv0), bytearray([state])
                    expected = tgcrypto.ctr256_encrypt(
                        data, KEY, ref_iv, ref_state
                    )

                    for split in range(1, length):
                        iv, st = bytearray(iv0), bytearray([state])
                        got = (
                            tgcrypto.ctr256_encrypt(
                                data[:split], KEY, iv, st
                            )
                            + tgcrypto.ctr256_encrypt(
                                data[split:], KEY, iv, st
                            )
                        )
                        self.assertEqual(got, expected)
                        self.assertEqual(iv, ref_iv)
                        self.assertEqual(st, ref_state)


class TestBlockSplits(unittest.TestCase):
    BLOCK_COUNTS = (1, 2, 3, 4, 5, 8, 16, 20)

    def test_ige_every_block_split(self):
        iv = RNG.randbytes(32)
        for blocks in (0,) + self.BLOCK_COUNTS:
            data = RNG.randbytes(blocks * 16)
            with self.subTest(blocks=blocks):
                if blocks == 0:
                    with self.assertRaises(ValueError):
                        tgcrypto.ige256_encrypt(data, KEY, iv)
                    continue

                expected = tgcrypto.ige256_encrypt(data, KEY, iv)
                for split in range(16, blocks * 16, 16):
                    enc = tgcrypto.IGEContext(KEY, iv)
                    got = enc.update(data[:split]) + enc.update(data[split:])
                    self.assertEqual(got, expected)

                    dec = tgcrypto.IGEContext(KEY, iv, decrypt=True)
                    pt = dec.update(expected[:split]) + dec.update(
                        expected[split:]
                    )
                    self.assertEqual(pt, data)

    def test_cbc_every_block_split(self):
        iv0 = RNG.randbytes(16)
        for blocks in (0,) + self.BLOCK_COUNTS:
            data = RNG.randbytes(blocks * 16)
            with self.subTest(blocks=blocks):
                if blocks == 0:
                    with self.assertRaises(ValueError):
                        tgcrypto.cbc256_encrypt(data, KEY, bytearray(iv0))
                    continue

                ref_iv = bytearray(iv0)
                expected = tgcrypto.cbc256_encrypt(data, KEY, ref_iv)

                for split in range(16, blocks * 16, 16):
                    iv = bytearray(iv0)
                    got = (
                        tgcrypto.cbc256_encrypt(data[:split], KEY, iv)
                        + tgcrypto.cbc256_encrypt(data[split:], KEY, iv)
                    )
                    self.assertEqual(got, expected)
                    self.assertEqual(iv, ref_iv)

                    dec_iv = bytearray(iv0)
                    pt = (
                        tgcrypto.cbc256_decrypt(expected[:split], KEY, dec_iv)
                        + tgcrypto.cbc256_decrypt(expected[split:], KEY, dec_iv)
                    )
                    self.assertEqual(pt, data)
                    self.assertEqual(dec_iv, ref_iv)


if __name__ == "__main__":
    unittest.main()
