# Regression tests for audit fixes: context lifecycle/thread-safety,
# aliased buffers, unaligned views, and context-init error messages.
import os
import threading
import unittest

import tgcrypto


class TestUninitializedContexts(unittest.TestCase):
    def test_new_bypass_update_rejected(self):
        cases = [
            (tgcrypto.CTRContext, (bytes(32), bytes(16))),
            (tgcrypto.IGEContext, (bytes(32), bytes(32))),
            (tgcrypto.CBCContext, (bytes(32), bytes(16))),
        ]
        for cls, _ in cases:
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
        # CPython refuses object.__new__() for types with custom tp_new/tp_init.
        with self.assertRaises(TypeError):
            object.__new__(tgcrypto.CTRContext)


class TestConcurrentSameContext(unittest.TestCase):
    def test_cbc_context_concurrent_updates_are_serialized(self):
        key = bytes(range(32))
        iv = bytes(16)
        first, second = os.urandom(4 * 1024 * 1024), os.urandom(4 * 1024 * 1024)

        def sequential(a, b):
            ctx = tgcrypto.CBCContext(key, iv)
            return ctx.update(a), ctx.update(b)

        a1, b2 = sequential(first, second)
        b1, a2 = sequential(second, first)
        valid = {(a1, b2), (a2, b1)}

        ctx = tgcrypto.CBCContext(key, iv)
        barrier = threading.Barrier(2)
        results = {}
        errors = []

        def worker(name, data):
            try:
                barrier.wait()
                results[name] = ctx.update(data)
            except Exception as exc:  # pragma: no cover - failure path
                errors.append(exc)

        threads = [
            threading.Thread(target=worker, args=("a", first)),
            threading.Thread(target=worker, args=("b", second)),
        ]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()

        self.assertEqual(errors, [])
        self.assertIn((results["a"], results["b"]), valid)


class TestAliasedAndUnalignedBuffers(unittest.TestCase):
    def test_ctr_iv_overlapping_data_matches_independent(self):
        key = bytes(range(32))
        orig = bytes(range(64))
        big = bytearray(orig)
        aliased = tgcrypto.ctr256_encrypt(
            memoryview(big)[:32], key, memoryview(big)[16:32], bytearray(1)
        )
        indep_iv = bytearray(orig[16:32])
        expected = tgcrypto.ctr256_encrypt(
            orig[:32], key, indep_iv, bytearray(1)
        )
        self.assertEqual(aliased, expected)
        self.assertEqual(bytes(big[16:32]), bytes(indep_iv))

    def test_unaligned_views_match_bytes(self):
        key = os.urandom(32)
        for offset in (1, 2, 3, 7):
            with self.subTest(offset=offset):
                raw = bytearray(os.urandom(64 + offset))
                view = memoryview(raw)[offset:offset + 32]
                data = bytes(view)
                iv32 = os.urandom(32)
                self.assertEqual(
                    tgcrypto.ige256_encrypt(view, key, iv32),
                    tgcrypto.ige256_encrypt(data, key, iv32),
                )
                iv16 = os.urandom(16)
                self.assertEqual(
                    tgcrypto.cbc256_encrypt(view, key, bytearray(iv16)),
                    tgcrypto.cbc256_encrypt(data, key, bytearray(iv16)),
                )
                self.assertEqual(
                    tgcrypto.ctr256_encrypt(view, key, bytearray(iv16), bytearray(1)),
                    tgcrypto.ctr256_encrypt(data, key, bytearray(iv16), bytearray(1)),
                )


class TestContextInitErrors(unittest.TestCase):
    def test_ige_context_separate_key_iv_messages(self):
        with self.assertRaisesRegex(ValueError, "^Key size must be exactly 32 bytes$"):
            tgcrypto.IGEContext(bytes(31), bytes(32))
        with self.assertRaisesRegex(ValueError, "^IV size must be exactly 32 bytes$"):
            tgcrypto.IGEContext(bytes(32), bytes(31))

    def test_cbc_context_separate_key_iv_messages(self):
        with self.assertRaisesRegex(ValueError, "^Key size must be exactly 32 bytes$"):
            tgcrypto.CBCContext(bytes(31), bytes(16))
        with self.assertRaisesRegex(ValueError, "^IV size must be exactly 16 bytes$"):
            tgcrypto.CBCContext(bytes(32), bytes(15))


class TestPositionalOnlyCalls(unittest.TestCase):
    def test_one_shot_kwargs_rejected(self):
        with self.assertRaises(TypeError):
            tgcrypto.ige256_encrypt(data=bytes(16), key=bytes(32), iv=bytes(32))

    def test_update_kwargs_rejected(self):
        ctx = tgcrypto.CTRContext(bytes(32), bytes(16))
        with self.assertRaises(TypeError):
            ctx.update(data=bytes(16))


if __name__ == "__main__":
    unittest.main()
