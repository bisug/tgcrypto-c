# Known-answer tests: NIST vectors, the bundled CBC .rsp files, and an
# independent ECB construction for IGE. No generated test cases.
import os
import re
import unittest

import tgcrypto

NIST_KEY = bytes.fromhex(
    "603DEB1015CA71BE2B73AEF0857D7781"
    "1F352C073B6108D72D9810A30914DFF4"
)
NIST_PLAINTEXT = bytes.fromhex(
    "6BC1BEE22E409F96E93D7E117393172A"
    "AE2D8A571E03AC9C9EB76FAC45AF8E51"
    "30C81C46A35CE411E5FBC1191A0A52EF"
    "F69F2445DF4F9B17AD2B417BE66C3710"
)


class TestNistCtr(unittest.TestCase):
    IV = bytes.fromhex("F0F1F2F3F4F5F6F7F8F9FAFBFCFDFEFF")
    CIPHERTEXT = bytes.fromhex(
        "601EC313775789A5B7A7F504BBF3D228"
        "F443E3CA4D62B59ACA84E990CACAF5C5"
        "2B0930DAA23DE94CE87017BA2D84988D"
        "DFC9C58DB67AADA613C2DD08457941A6"
    )

    def test_encrypt(self):
        self.assertEqual(
            tgcrypto.ctr256_encrypt(
                NIST_PLAINTEXT, NIST_KEY, bytearray(self.IV), bytearray(1)
            ),
            self.CIPHERTEXT,
        )

    def test_decrypt(self):
        self.assertEqual(
            tgcrypto.ctr256_decrypt(
                self.CIPHERTEXT, NIST_KEY, bytearray(self.IV), bytearray(1)
            ),
            NIST_PLAINTEXT,
        )


class TestCryptographyCtr(unittest.TestCase):
    # Vectors from pyca/cryptography's AES-256-CTR test data.
    VECTORS = (
        (
            "776BEFF2851DB06F4C8A0542C8696F6C6A81AF1EEC96B4D37FC1D689E6C1C104",
            "00000060DB5672C97AA8F0B200000001",
            "53696E676C6520626C6F636B206D7367",
            "145AD01DBF824EC7560863DC71E3E0C0",
        ),
        (
            "F6D66D6BD52D59BB0796365879EFF886C66DD51A5B6A99744B50590C87A23884",
            "00FAAC24C1585EF15A43D87500000001",
            "000102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F",
            "F05E231B3894612C49EE000B804EB2A9B8306B508F839D6A5530831D9344AF1C",
        ),
        (
            "FF7A617CE69148E4F1726E2F43581DE2AA62D9F805532EDFF1EED687FB54153D",
            "001CC5B751A51D70A1C1114800000001",
            "000102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F20212223",
            "EB6C52821D0BBBF7CE7594462ACA4FAAB407DF866569FD07F48CC0B583D6071F1EC0E6B8",
        ),
    )

    def test_vectors(self):
        for key_hex, iv_hex, plain_hex, cipher_hex in self.VECTORS:
            with self.subTest(iv=iv_hex):
                key = bytes.fromhex(key_hex)
                iv = bytes.fromhex(iv_hex)
                plain = bytes.fromhex(plain_hex)
                cipher = bytes.fromhex(cipher_hex)
                self.assertEqual(
                    tgcrypto.ctr256_encrypt(plain, key, bytearray(iv), bytearray(1)),
                    cipher,
                )
                self.assertEqual(
                    tgcrypto.ctr256_decrypt(cipher, key, bytearray(iv), bytearray(1)),
                    plain,
                )


class TestNistCbc(unittest.TestCase):
    IV = bytes.fromhex("000102030405060708090A0B0C0D0E0F")
    CIPHERTEXT = bytes.fromhex(
        "F58C4C04D6E5F1BA779EABFB5F7BFBD6"
        "9CFC4E967EDB808D679F777BC6702C7D"
        "39F23369A9D9BACFA530E26304231461"
        "B2EB05E2C39BE9FCDA6C19078C6A9D1B"
    )

    def test_encrypt(self):
        self.assertEqual(
            tgcrypto.cbc256_encrypt(NIST_PLAINTEXT, NIST_KEY, bytearray(self.IV)),
            self.CIPHERTEXT,
        )

    def test_decrypt(self):
        self.assertEqual(
            tgcrypto.cbc256_decrypt(self.CIPHERTEXT, NIST_KEY, bytearray(self.IV)),
            NIST_PLAINTEXT,
        )

    def test_encrypt_leaves_iv_at_last_ciphertext_block(self):
        iv = bytearray(self.IV)
        tgcrypto.cbc256_encrypt(NIST_PLAINTEXT, NIST_KEY, iv)
        self.assertEqual(bytes(iv), self.CIPHERTEXT[-16:])


class TestCbcRspFiles(unittest.TestCase):
    PATTERN = (
        r"COUNT = (\d+)\nKEY = (\w+)\nIV = (\w+)\n"
        r"(PLAINTEXT|CIPHERTEXT) = (\w+)\n(PLAINTEXT|CIPHERTEXT) = (\w+)"
    )
    VECTORS_DIR = os.path.join(os.path.dirname(__file__), "vectors")

    def test_all_rsp_cases(self):
        cases = 0
        for name in sorted(os.listdir(self.VECTORS_DIR)):
            with open(os.path.join(self.VECTORS_DIR, name), encoding="utf-8") as f:
                text = f.read()
            for count, key_hex, iv_hex, first_kind, first, _k, second in (
                m.groups() for m in re.finditer(self.PATTERN, text)
            ):
                cases += 1
                key = bytes.fromhex(key_hex)
                iv = bytes.fromhex(iv_hex)
                if first_kind == "PLAINTEXT":
                    plain, cipher = bytes.fromhex(first), bytes.fromhex(second)
                    func, plain_arg = tgcrypto.cbc256_encrypt, plain
                else:
                    plain, cipher = bytes.fromhex(second), bytes.fromhex(first)
                    func, plain_arg = tgcrypto.cbc256_decrypt, cipher
                with self.subTest(file=name, count=count):
                    self.assertEqual(func(plain_arg, key, bytearray(iv)),
                                     plain if func is tgcrypto.cbc256_decrypt else cipher)
        self.assertGreater(cases, 0)


class TestIgeEcbConstruction(unittest.TestCase):
    def test_matches_ecb_wrapped_ige(self):
        try:
            from Cryptodome.Cipher import AES
        except ImportError:
            try:
                from Crypto.Cipher import AES
            except ImportError:
                self.skipTest("pycryptodome/pycryptodomex required")

        key = bytes.fromhex(
            "000102030405060708090A0B0C0D0E0F"
            "101112131415161718191A1B1C1D1E1F"
        )
        iv = bytes.fromhex(
            "000102030405060708090A0B0C0D0E0F"
            "101112131415161718191A1B1C1D1E1F"
        )
        plain = bytes.fromhex(
            "00112233445566778899AABBCCDDEEFF"
            "102233445566778899AABBCCDDEEFF00"
        )
        ecb = AES.new(key, AES.MODE_ECB)
        block0 = bytes(a ^ b for a, b in zip(plain[:16], iv[:16]))
        cipher0 = bytes(a ^ b for a, b in zip(ecb.encrypt(block0), iv[16:]))
        block1 = bytes(a ^ b for a, b in zip(plain[16:], cipher0))
        cipher1 = bytes(a ^ b for a, b in zip(ecb.encrypt(block1), plain[:16]))
        expected = cipher0 + cipher1

        self.assertEqual(tgcrypto.ige256_encrypt(plain, key, iv), expected)
        self.assertEqual(tgcrypto.ige256_decrypt(expected, key, iv), plain)


if __name__ == "__main__":
    unittest.main()
