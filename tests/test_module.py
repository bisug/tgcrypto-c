# Module surface: version, public names, shipped type stub.
import os
import unittest

import tgcrypto


class TestModuleSurface(unittest.TestCase):
    def test_version_matches_distribution_metadata(self):
        from importlib.metadata import version

        self.assertEqual(tgcrypto.__version__, version("tgcrypto-c"))

    def test_ctr_decrypt_is_own_function(self):
        self.assertEqual(tgcrypto.ctr256_decrypt.__name__, "ctr256_decrypt")
        self.assertEqual(tgcrypto.ctr256_encrypt.__name__, "ctr256_encrypt")

    def test_public_names_exist(self):
        for name in (
            "ige256_encrypt", "ige256_decrypt",
            "ctr256_encrypt", "ctr256_decrypt",
            "cbc256_encrypt", "cbc256_decrypt",
            "CTRContext", "IGEContext", "CBCContext",
        ):
            self.assertTrue(callable(getattr(tgcrypto, name)), name)

    def test_hardware_aes_available_returns_bool(self):
        # Type only: the value depends on the host CPU and build flags.
        self.assertEqual(type(tgcrypto.hardware_aes_available()), bool)

    def test_type_stub_shipped_in_source_tree(self):
        stub = os.path.join(os.path.dirname(__file__), "..", "tgcrypto.pyi")
        if not os.path.exists(stub):
            self.skipTest("stub not present in this tree")
        with open(stub, encoding="utf-8") as f:
            text = f.read()
        self.assertIn("def ige256_encrypt", text)
        self.assertIn("class CTRContext", text)
        self.assertIn(", /)", text)  # positional-only markers


if __name__ == "__main__":
    unittest.main()
