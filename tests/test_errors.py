# Argument validation, error types/messages, and buffer-lock hygiene.
import unittest

import tgcrypto

KEY = bytes(32)
IV16 = bytes(16)
IV32 = bytes(32)
BLOCK = bytes(16)


class TestArgumentCountAndType(unittest.TestCase):
    def test_wrong_arg_counts(self):
        calls = [
            lambda: tgcrypto.ige256_encrypt(BLOCK, KEY),
            lambda: tgcrypto.ige256_decrypt(BLOCK, KEY, IV32, IV32),
            lambda: tgcrypto.ctr256_encrypt(BLOCK, KEY),
            lambda: tgcrypto.ctr256_decrypt(BLOCK, KEY, IV16, bytearray(1), 1),
            lambda: tgcrypto.cbc256_encrypt(BLOCK),
            lambda: tgcrypto.cbc256_decrypt(BLOCK, KEY, IV16, IV16),
            lambda: tgcrypto.CTRContext(KEY, IV16).update(),
            lambda: tgcrypto.CTRContext(KEY, IV16).update(BLOCK, BLOCK),
        ]
        for call in calls:
            with self.subTest(call=call):
                with self.assertRaisesRegex(
                    TypeError, r"takes exactly \d arguments \(\d given\)|takes exactly 1"
                ):
                    call()

    def test_non_buffer_arguments(self):
        calls = [
            lambda: tgcrypto.ige256_encrypt(1, 2, 3),
            lambda: tgcrypto.ctr256_encrypt("x" * 16, KEY, bytearray(16), bytearray(1)),
            lambda: tgcrypto.cbc256_encrypt(None, KEY, bytearray(16)),
            lambda: tgcrypto.CTRContext(123, IV16),
        ]
        for call in calls:
            with self.subTest(call=call):
                with self.assertRaises(TypeError):
                    call()

    def test_kwargs_rejected_positional_only(self):
        with self.assertRaises(TypeError):
            tgcrypto.ige256_encrypt(data=BLOCK, key=KEY, iv=IV32)
        ctx = tgcrypto.CTRContext(KEY, IV16)
        with self.assertRaises(TypeError):
            ctx.update(data=BLOCK)

    def test_context_init_kwargs_accepted(self):
        ctx = tgcrypto.CTRContext(key=KEY, iv=IV16, state=3)
        self.assertEqual(
            ctx.update(BLOCK),
            tgcrypto.CTRContext(KEY, IV16, 3).update(BLOCK),
        )


class TestOneShotValidation(unittest.TestCase):
    def test_empty_data_rejected_everywhere(self):
        calls = [
            lambda: tgcrypto.ige256_encrypt(b"", KEY, IV32),
            lambda: tgcrypto.ige256_decrypt(b"", KEY, IV32),
            lambda: tgcrypto.ctr256_encrypt(b"", KEY, bytearray(16), bytearray(1)),
            lambda: tgcrypto.ctr256_decrypt(b"", KEY, bytearray(16), bytearray(1)),
            lambda: tgcrypto.cbc256_encrypt(b"", KEY, bytearray(16)),
            lambda: tgcrypto.cbc256_decrypt(b"", KEY, bytearray(16)),
        ]
        for call in calls:
            with self.subTest(call=call):
                with self.assertRaisesRegex(ValueError, "must not be empty"):
                    call()

    def test_unaligned_block_modes(self):
        for call in (
            lambda: tgcrypto.ige256_encrypt(bytes(15), KEY, IV32),
            lambda: tgcrypto.cbc256_encrypt(bytes(17), KEY, bytearray(16)),
            lambda: tgcrypto.ige256_decrypt(bytes(1), KEY, IV32),
        ):
            with self.assertRaisesRegex(ValueError, "multiple of 16"):
                call()

    def test_key_and_iv_sizes(self):
        cases = [
            (lambda: tgcrypto.ige256_encrypt(BLOCK, bytes(31), IV32),
             "Key size must be exactly 32 bytes"),
            (lambda: tgcrypto.ige256_encrypt(BLOCK, KEY, bytes(31)),
             "IV size must be exactly 32 bytes"),
            (lambda: tgcrypto.ctr256_encrypt(BLOCK, bytes(33), bytearray(16), bytearray(1)),
             "Key size must be exactly 32 bytes"),
            (lambda: tgcrypto.ctr256_encrypt(BLOCK, KEY, bytearray(15), bytearray(1)),
             "IV size must be exactly 16 bytes"),
            (lambda: tgcrypto.cbc256_encrypt(BLOCK, KEY, bytearray(17)),
             "IV size must be exactly 16 bytes"),
        ]
        for call, message in cases:
            with self.subTest(message=message):
                with self.assertRaisesRegex(ValueError, message):
                    call()

    def test_ctr_state_size_and_value(self):
        for state, message in (
            (bytearray(0), "State size must be exactly 1 byte"),
            (bytearray(2), "State size must be exactly 1 byte"),
            (bytearray([16]), r"State value must be in the range \[0, 15\]"),
            (bytes([255]), r"State value must be in the range \[0, 15\]"),
        ):
            with self.assertRaisesRegex(ValueError, message):
                tgcrypto.ctr256_encrypt(BLOCK, KEY, bytearray(16), state)

    def test_failed_call_does_not_mutate_iv(self):
        iv = bytearray(16)
        with self.assertRaises(ValueError):
            tgcrypto.ctr256_encrypt(BLOCK, KEY, iv, bytearray([99]))
        self.assertEqual(iv, bytearray(16))


class TestWritableBuffers(unittest.TestCase):
    def test_ige_accepts_readonly_iv(self):
        data = bytes(range(32))
        ct = tgcrypto.ige256_encrypt(data, KEY, IV32)
        self.assertEqual(tgcrypto.ige256_decrypt(ct, KEY, IV32), data)

    def test_ctr_and_cbc_reject_readonly_iv_or_state(self):
        calls = [
            lambda: tgcrypto.ctr256_encrypt(BLOCK, KEY, bytes(16), bytearray(1)),
            lambda: tgcrypto.ctr256_encrypt(BLOCK, KEY, bytearray(16), bytes(1)),
            lambda: tgcrypto.ctr256_decrypt(BLOCK, KEY, bytes(16), bytearray(1)),
            lambda: tgcrypto.cbc256_encrypt(BLOCK, KEY, bytes(16)),
            lambda: tgcrypto.cbc256_decrypt(BLOCK, KEY, bytes(16)),
            lambda: tgcrypto.cbc256_encrypt(BLOCK, KEY, memoryview(bytes(16))),
        ]
        for call in calls:
            with self.subTest(call=call):
                with self.assertRaises(BufferError):
                    call()

    def test_released_memoryview_rejected(self):
        view = memoryview(bytearray(32))
        view.release()
        with self.assertRaises(ValueError):
            tgcrypto.ige256_encrypt(view, KEY, IV32)


class TestErrorPathsDoNotLeakBuffers(unittest.TestCase):
    def test_repeated_failures_leave_buffers_resizable(self):
        key_buf = bytearray(32)
        calls = [
            lambda: tgcrypto.ige256_encrypt(b"", key_buf, IV32),
            lambda: tgcrypto.ige256_encrypt(BLOCK, bytes(31), IV32),
            lambda: tgcrypto.ctr256_encrypt(b"", key_buf, bytearray(16), bytearray(1)),
            lambda: tgcrypto.ctr256_encrypt(BLOCK, key_buf, bytes(16), bytearray(1)),
            lambda: tgcrypto.ctr256_encrypt(BLOCK, key_buf, bytearray(16), bytearray([16])),
            lambda: tgcrypto.cbc256_encrypt(bytes(15), key_buf, bytearray(16)),
            lambda: tgcrypto.CTRContext(key_buf, bytes(15)),
            lambda: tgcrypto.IGEContext(key_buf, bytes(31)),
            lambda: tgcrypto.CBCContext(key_buf, bytes(15)),
        ]
        for _ in range(200):
            for call in calls:
                with self.assertRaises((ValueError, BufferError)):
                    call()
        key_buf.extend(b"x")  # would raise BufferError if a view leaked
        self.assertEqual(len(key_buf), 33)


if __name__ == "__main__":
    unittest.main()
