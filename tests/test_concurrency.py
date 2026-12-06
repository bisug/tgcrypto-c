# Thread safety: shared contexts serialize; separate state stays separate.
import os
import threading
import unittest

import tgcrypto

KEY = bytes(range(32))


def run_threads(targets):
    threads = [threading.Thread(target=t) for t in targets]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()


class TestSameContextSerialized(unittest.TestCase):
    def test_cbc_updates_form_valid_interleaving(self):
        iv = bytes(16)
        first, second = os.urandom(1024 * 1024), os.urandom(1024 * 1024)

        def sequential(a, b):
            ctx = tgcrypto.CBCContext(KEY, iv)
            return ctx.update(a), ctx.update(b)

        a1, b2 = sequential(first, second)
        b1, a2 = sequential(second, first)
        valid = {(a1, b2), (a2, b1)}

        ctx = tgcrypto.CBCContext(KEY, iv)
        barrier = threading.Barrier(2)
        results, errors = {}, []

        def worker(name, data):
            try:
                barrier.wait()
                results[name] = ctx.update(data)
            except Exception as exc:  # failure path
                errors.append(exc)

        run_threads([
            lambda: worker("a", first),
            lambda: worker("b", second),
        ])
        self.assertEqual(errors, [])
        self.assertIn((results["a"], results["b"]), valid)


class TestSeparateStateConcurrent(unittest.TestCase):
    def test_separate_contexts_match_sequential(self):
        iv = os.urandom(16)
        data = os.urandom(256 * 1024)
        expected = tgcrypto.CTRContext(KEY, iv).update(data)
        outputs = [None] * 8

        def worker(i):
            outputs[i] = tgcrypto.CTRContext(KEY, iv).update(data)

        run_threads([lambda i=i: worker(i) for i in range(8)])
        self.assertTrue(all(out == expected for out in outputs))

    def test_one_shot_separate_buffers_match_sequential(self):
        data = os.urandom(256 * 1024)
        iv = os.urandom(32)
        expected = tgcrypto.ige256_encrypt(data, KEY, iv)
        outputs = [None] * 8

        def worker(i):
            outputs[i] = tgcrypto.ige256_encrypt(data, KEY, iv)

        run_threads([lambda i=i: worker(i) for i in range(8)])
        self.assertTrue(all(out == expected for out in outputs))


if __name__ == "__main__":
    unittest.main()
