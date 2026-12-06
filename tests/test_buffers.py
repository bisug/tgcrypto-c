# Bytes-like handling: offsets, strides, formats, aliasing, large buffers.
import array
import os
import unittest

import tgcrypto

KEY = bytes(range(32))


class TestBufferShapes(unittest.TestCase):
    def test_unaligned_offsets_match_bytes(self):
        for offset in range(8):
            with self.subTest(offset=offset):
                raw = bytearray(os.urandom(64 + offset))
                view = memoryview(raw)[offset:offset + 32]
                data = bytes(view)
                iv16, iv32 = os.urandom(16), os.urandom(32)
                self.assertEqual(
                    tgcrypto.ige256_encrypt(view, KEY, iv32),
                    tgcrypto.ige256_encrypt(data, KEY, iv32),
                )
                self.assertEqual(
                    tgcrypto.cbc256_encrypt(view, KEY, bytearray(iv16)),
                    tgcrypto.cbc256_encrypt(data, KEY, bytearray(iv16)),
                )
                self.assertEqual(
                    tgcrypto.ctr256_encrypt(view, KEY, bytearray(iv16), bytearray(1)),
                    tgcrypto.ctr256_encrypt(data, KEY, bytearray(iv16), bytearray(1)),
                )

    def test_array_and_cast_views(self):
        zeros64 = bytes(64)
        expected = tgcrypto.ctr256_encrypt(zeros64, KEY, bytearray(16), bytearray(1))
        self.assertEqual(
            tgcrypto.ctr256_encrypt(
                array.array("I", [0] * 16), KEY, bytearray(16), bytearray(1)
            ),
            expected,
        )
        self.assertEqual(
            tgcrypto.ctr256_encrypt(
                memoryview(zeros64).cast("B", (4, 16)),
                KEY, bytearray(16), bytearray(1),
            ),
            expected,
        )
        self.assertEqual(
            tgcrypto.ctr256_encrypt(
                zeros64[:16], memoryview(KEY).cast("H"), bytearray(16), bytearray(1)
            ),
            tgcrypto.ctr256_encrypt(zeros64[:16], KEY, bytearray(16), bytearray(1)),
        )

    def test_strided_view_rejected(self):
        data = memoryview(os.urandom(64))[::2]
        with self.assertRaises(BufferError):
            tgcrypto.ctr256_encrypt(data, KEY, bytearray(16), bytearray(1))

    def test_sliced_writable_iv_view(self):
        iv = os.urandom(16)
        big = bytearray(b"ZZ" + iv + b"Q")
        out = tgcrypto.ctr256_encrypt(
            bytes(16), KEY, memoryview(big)[2:18], bytearray(1)
        )
        expected_iv = bytearray(iv)
        expected = tgcrypto.ctr256_encrypt(bytes(16), KEY, expected_iv, bytearray(1))
        self.assertEqual(out, expected)
        self.assertEqual(bytes(big), b"ZZ" + bytes(expected_iv) + b"Q")


class TestAliasing(unittest.TestCase):
    def test_ctr_iv_overlapping_data_matches_independent(self):
        orig = bytes(range(64))
        big = bytearray(orig)
        aliased = tgcrypto.ctr256_encrypt(
            memoryview(big)[:32], KEY, memoryview(big)[16:32], bytearray(1)
        )
        indep_iv = bytearray(orig[16:32])
        expected = tgcrypto.ctr256_encrypt(orig[:32], KEY, indep_iv, bytearray(1))
        self.assertEqual(aliased, expected)
        self.assertEqual(bytes(big[16:32]), bytes(indep_iv))

    def test_key_overlapping_data_matches_independent(self):
        orig = bytes(range(64))
        big = bytearray(orig)
        aliased = tgcrypto.ctr256_encrypt(
            memoryview(big)[:32], memoryview(big)[32:], bytearray(16), bytearray(1)
        )
        expected = tgcrypto.ctr256_encrypt(
            orig[:32], orig[32:], bytearray(16), bytearray(1)
        )
        self.assertEqual(aliased, expected)


class TestLargeBufferGilPath(unittest.TestCase):
    # >= 8 KiB exercises the GIL-release branch in C.
    SIZE = 8 * 1024 + 16

    def test_large_one_shot_roundtrips(self):
        data = os.urandom(self.SIZE)
        key = os.urandom(32)
        iv32, iv16 = os.urandom(32), os.urandom(16)
        self.assertEqual(
            tgcrypto.ige256_decrypt(
                tgcrypto.ige256_encrypt(data, key, iv32), key, iv32
            ),
            data,
        )
        ct = tgcrypto.cbc256_encrypt(data, key, bytearray(iv16))
        self.assertEqual(tgcrypto.cbc256_decrypt(ct, key, bytearray(iv16)), data)

    def test_large_ctr_writes_back_iv_and_state(self):
        key = os.urandom(32)
        iv = os.urandom(16)
        data = os.urandom(self.SIZE)
        for state in (0, 7):
            with self.subTest(state=state):
                enc_iv, enc_state = bytearray(iv), bytearray([state])
                ct = tgcrypto.ctr256_encrypt(data, key, enc_iv, enc_state)

                ref_iv, ref_state = bytearray(iv), bytearray([state])
                ref = b"".join(
                    tgcrypto.ctr256_encrypt(
                        data[i:i + 100], key, ref_iv, ref_state
                    )
                    for i in range(0, len(data), 100)
                )
                self.assertEqual(ct, ref)
                self.assertEqual(enc_iv, ref_iv)
                self.assertEqual(enc_state, ref_state)


if __name__ == "__main__":
    unittest.main()
