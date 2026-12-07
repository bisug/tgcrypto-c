# Streaming contexts: equivalence with one-shot calls, lifecycle, errors.
import os
import pickle
import unittest

import tgcrypto

KEY = bytes(range(32))


class TestCtrContext(unittest.TestCase):
    def test_chunked_matches_one_shot_and_final_state(self):
        iv = os.urandom(16)
        for state in (0, 1, 7, 15):
            for chunk_size in (1, 7, 16, 17, 100):
                with self.subTest(state=state, chunk=chunk_size):
                    data = os.urandom(1000)
                    ref_iv, ref_state = bytearray(iv), bytearray([state])
                    expected = b"".join(
                        tgcrypto.ctr256_encrypt(
                            data[i:i + chunk_size], KEY, ref_iv, ref_state
                        )
                        for i in range(0, len(data), chunk_size)
                    )
                    ctx = tgcrypto.CTRContext(KEY, iv, state)
                    actual = b"".join(
                        ctx.update(data[i:i + chunk_size])
                        for i in range(0, len(data), chunk_size)
                    )
                    self.assertEqual(actual, expected)

    def test_roundtrip_from_nonzero_state(self):
        iv = os.urandom(16)
        data = os.urandom(257)
        ct = tgcrypto.CTRContext(KEY, iv, 7).update(data)
        self.assertEqual(tgcrypto.CTRContext(KEY, iv, 7).update(ct), data)

    def test_large_update_from_nonzero_state(self):
        iv = os.urandom(16)
        data = os.urandom(8 * 1024 + 16)
        ct = tgcrypto.CTRContext(KEY, iv, 7).update(data)
        self.assertEqual(tgcrypto.CTRContext(KEY, iv, 7).update(ct), data)


class TestBlockContexts(unittest.TestCase):
    def test_ige_chunked_encrypt_and_decrypt(self):
        key, iv = os.urandom(32), os.urandom(32)
        data = os.urandom(16 * 20)
        expected = tgcrypto.ige256_encrypt(data, key, iv)
        enc = tgcrypto.IGEContext(key, iv)
        ct = b"".join(enc.update(data[i:i + 32]) for i in range(0, len(data), 32))
        self.assertEqual(ct, expected)

        dec = tgcrypto.IGEContext(key, iv, decrypt=True)
        pt = b"".join(dec.update(ct[i:i + 16]) for i in range(0, len(ct), 16))
        self.assertEqual(pt, data)

    def test_cbc_chunked_encrypt_and_decrypt(self):
        key, iv = os.urandom(32), os.urandom(16)
        data = os.urandom(16 * 20)
        expected_iv = bytearray(iv)
        expected = b"".join(
            tgcrypto.cbc256_encrypt(data[i:i + 32], key, expected_iv)
            for i in range(0, len(data), 32)
        )
        enc = tgcrypto.CBCContext(key, iv)
        ct = b"".join(enc.update(data[i:i + 32]) for i in range(0, len(data), 32))
        self.assertEqual(ct, expected)

        dec = tgcrypto.CBCContext(key, iv, True)
        pt = b"".join(dec.update(ct[i:i + 16]) for i in range(0, len(ct), 16))
        self.assertEqual(pt, data)

    def test_large_updates(self):
        size = 8 * 1024 + 16
        data = os.urandom(size)
        ct = tgcrypto.IGEContext(KEY, bytes(32)).update(data)
        self.assertEqual(
            tgcrypto.IGEContext(KEY, bytes(32), True).update(ct), data
        )
        ct = tgcrypto.CBCContext(KEY, bytes(16)).update(data)
        self.assertEqual(
            tgcrypto.CBCContext(KEY, bytes(16), True).update(ct), data
        )


class TestContextErrors(unittest.TestCase):
    def test_init_size_messages_are_specific(self):
        cases = [
            (lambda: tgcrypto.CTRContext(bytes(31), bytes(16)),
             "Key size must be exactly 32 bytes"),
            (lambda: tgcrypto.CTRContext(KEY, bytes(15)),
             "IV size must be exactly 16 bytes"),
            (lambda: tgcrypto.CTRContext(KEY, bytes(16), 16),
             r"State value must be in the range \[0, 15\]"),
            (lambda: tgcrypto.CTRContext(KEY, bytes(16), -1),
             r"State value must be in the range \[0, 15\]"),
            (lambda: tgcrypto.IGEContext(bytes(31), bytes(32)),
             "Key size must be exactly 32 bytes"),
            (lambda: tgcrypto.IGEContext(KEY, bytes(31)),
             "IV size must be exactly 32 bytes"),
            (lambda: tgcrypto.CBCContext(bytes(31), bytes(16)),
             "Key size must be exactly 32 bytes"),
            (lambda: tgcrypto.CBCContext(KEY, bytes(15)),
             "IV size must be exactly 16 bytes"),
        ]
        for call, message in cases:
            with self.subTest(message=message):
                with self.assertRaisesRegex(ValueError, message):
                    call()

    def test_update_rejects_empty_and_unaligned_without_mutating(self):
        for make, args in (
            (tgcrypto.CTRContext, (KEY, bytes(16))),
            (tgcrypto.IGEContext, (KEY, bytes(32))),
            (tgcrypto.CBCContext, (KEY, bytes(16))),
        ):
            with self.subTest(cls=make.__name__):
                ctx = make(*args)
                with self.assertRaises(ValueError):
                    ctx.update(b"")
                if make is not tgcrypto.CTRContext:
                    with self.assertRaises(ValueError):
                        ctx.update(bytes(15))
                data = os.urandom(32)
                self.assertEqual(ctx.update(data), make(*args).update(data))


class TestContextLifecycle(unittest.TestCase):
    def test_uninitialized_update_rejected(self):
        for cls in (tgcrypto.CTRContext, tgcrypto.IGEContext, tgcrypto.CBCContext):
            with self.subTest(cls=cls.__name__):
                obj = cls.__new__(cls)
                with self.assertRaisesRegex(RuntimeError, "not initialized"):
                    obj.update(bytes(32))

    def test_failed_init_update_rejected(self):
        obj = tgcrypto.CTRContext.__new__(tgcrypto.CTRContext)
        with self.assertRaises(ValueError):
            obj.__init__(bytes(31), bytes(16))
        with self.assertRaisesRegex(RuntimeError, "not initialized"):
            obj.update(bytes(16))

    def test_object_new_bypass_rejected(self):
        with self.assertRaises(TypeError):
            object.__new__(tgcrypto.CTRContext)

    def test_valid_reinit_resets_stream(self):
        ctx = tgcrypto.CTRContext(KEY, bytes(16))
        first = ctx.update(bytes(32))
        ctx.__init__(KEY, bytes(16))
        self.assertEqual(ctx.update(bytes(32)), first)

    def test_failed_reinit_keeps_previous_stream(self):
        # Validation runs before any state mutation, so a failed re-init
        # leaves the previous valid stream intact.
        data = os.urandom(32)
        ctx = tgcrypto.CTRContext(KEY, bytes(16))
        ctx.update(data)
        with self.assertRaises(ValueError):
            ctx.__init__(bytes(31), bytes(16))
        fresh = tgcrypto.CTRContext(KEY, bytes(16))
        fresh.update(data)
        self.assertEqual(ctx.update(data), fresh.update(data))

    def test_init_copies_key_and_iv(self):
        key_buf = bytearray(KEY)
        iv_buf = bytearray(16)
        ctx = tgcrypto.CTRContext(key_buf, iv_buf)
        key_buf[:] = bytes(32)
        iv_buf[:] = bytes(16)
        self.assertEqual(
            ctx.update(bytes(16)),
            tgcrypto.CTRContext(KEY, bytes(16)).update(bytes(16)),
        )


class TestContextReprAndPickle(unittest.TestCase):
    ARGS = (
        (tgcrypto.CTRContext, (KEY, bytes(16))),
        (tgcrypto.IGEContext, (KEY, bytes(32))),
        (tgcrypto.CBCContext, (KEY, bytes(16))),
    )

    def test_repr_shows_initialized_only(self):
        for cls, args in self.ARGS:
            with self.subTest(cls=cls.__name__):
                self.assertEqual(
                    repr(cls(*args)), f"{cls.__name__}(initialized=True)"
                )
                self.assertEqual(
                    repr(cls.__new__(cls)), f"{cls.__name__}(initialized=False)"
                )

    def test_contexts_cannot_be_pickled(self):
        for cls, args in self.ARGS:
            with self.subTest(cls=cls.__name__):
                with self.assertRaises(TypeError):
                    pickle.dumps(cls(*args))

    def test_contexts_cannot_be_subclassed(self):
        for cls, _args in self.ARGS:
            with self.subTest(cls=cls.__name__):
                with self.assertRaises(TypeError):
                    type("Sub" + cls.__name__, (cls,), {})


if __name__ == "__main__":
    unittest.main()
