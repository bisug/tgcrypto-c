/*
 * Pyrogram - Telegram MTProto API Client Library for Python
 * Copyright (C) 2017-present Dan <https://github.com/delivrance>
 *
 * This file is part of Pyrogram.
 *
 * Pyrogram is free software: you can redistribute it and/or modify
 * it under the terms of the GNU Lesser General Public License as published
 * by the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * Pyrogram is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU Lesser General Public License for more details.
 *
 * You should have received a copy of the GNU Lesser General Public License
 * along with Pyrogram.  If not, see <http://www.gnu.org/licenses/>.
 */

#if defined(__linux__) && !defined(_GNU_SOURCE)
#define _GNU_SOURCE 1
#endif

#include "aes256.h"

#ifndef TGCRYPTO_NEON_H
#define TGCRYPTO_NEON_H

/*
 * Optional NEON AES acceleration for AArch64, mirroring aesni.h.
 *
 * - On non-AArch64 targets nothing from this header is compiled in.
 * - CPU support for the optional Crypto Extension is detected at runtime;
 *   without it the software code paths are used.
 * - Defining TGCRYPTO_NO_NEON (e.g. CFLAGS="-DTGCRYPTO_NO_NEON") always
 *   compiles out the hardware path entirely.
 */

#if defined(__aarch64__) && !defined(TGCRYPTO_NO_NEON) && \
    (defined(__GNUC__) || defined(__clang__) || defined(_MSC_VER))
#define TGCRYPTO_NEON 1
#endif

#if TGCRYPTO_NEON

#if defined(_MSC_VER)
#include <arm64_neon.h>
#define TGCRYPTO_NEON_TARGET
#elif defined(__clang__)
#include <arm_neon.h>
#define TGCRYPTO_NEON_TARGET __attribute__((target("aes,neon"), unused))
#else
#include <arm_neon.h>
#define TGCRYPTO_NEON_TARGET __attribute__((target("+crypto"), unused))
#endif

#if defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN 1
#endif
#ifndef NOMINMAX
#define NOMINMAX 1
#endif
#include <windows.h>
#elif defined(__APPLE__)
#include <sys/sysctl.h>
#include <sys/types.h>
#elif defined(__linux__)
#include <sys/auxv.h>
#ifndef HWCAP_AES
#define HWCAP_AES (1 << 3)
#endif
#endif

/* No mutable cache: this runs at context creation and must stay race-free
 * on free-threaded builds. Detection is a single OS query. */
static int tgcrypto_aesneon_available(void) {
#if defined(_WIN32)
    return IsProcessorFeaturePresent(PF_ARM_AES_INSTRUCTIONS_AVAILABLE) ? 1 : 0;
#elif defined(__APPLE__)
    int value = 0;
    size_t length = sizeof(value);

    return (sysctlbyname("hw.optional.armv8_aes", &value, &length, NULL, 0) == 0 &&
            value) ? 1 : 0;
#elif defined(__linux__)
    return (getauxval(AT_HWCAP) & HWCAP_AES) ? 1 : 0;
#else
    return 0;
#endif
}

/* AESE(s, k) = ShiftRows(SubBytes(s XOR k)); AESMC is a separate MixColumns
 * pass, unlike AESENC which bundles all of both. Rounds 0-12 are AESE+AESMC
 * pairs; the final round is AESE with roundKeys[13] and then XOR roundKeys[14]
 * (there is no AESENCLAST analogue). */
static TGCRYPTO_NEON_TARGET uint8x16_t tgcrypto_aesneon_encrypt_block(uint8x16_t block, const uint8x16_t roundKeys[15]) {
    int i;

    for (i = 0; i < 13; ++i)
        block = vaesmcq_u8(vaeseq_u8(block, roundKeys[i]));

    block = vaeseq_u8(block, roundKeys[13]);

    return veorq_u8(block, roundKeys[14]);
}

/* Encrypt four independent blocks with rounds interleaved so AESE latency
 * overlaps across blocks. Used by CTR where consecutive counters are
 * independent. */
static TGCRYPTO_NEON_TARGET void tgcrypto_aesneon_encrypt_4blocks(
    uint8x16_t c0, uint8x16_t c1, uint8x16_t c2, uint8x16_t c3,
    const uint8x16_t roundKeys[15],
    uint8x16_t *ks0, uint8x16_t *ks1, uint8x16_t *ks2, uint8x16_t *ks3) {
    int r;
    uint8x16_t b0 = c0;
    uint8x16_t b1 = c1;
    uint8x16_t b2 = c2;
    uint8x16_t b3 = c3;

    for (r = 0; r < 13; ++r) {
        uint8x16_t rk = roundKeys[r];

        b0 = vaesmcq_u8(vaeseq_u8(b0, rk));
        b1 = vaesmcq_u8(vaeseq_u8(b1, rk));
        b2 = vaesmcq_u8(vaeseq_u8(b2, rk));
        b3 = vaesmcq_u8(vaeseq_u8(b3, rk));
    }

    *ks0 = veorq_u8(vaeseq_u8(b0, roundKeys[13]), roundKeys[14]);
    *ks1 = veorq_u8(vaeseq_u8(b1, roundKeys[13]), roundKeys[14]);
    *ks2 = veorq_u8(vaeseq_u8(b2, roundKeys[13]), roundKeys[14]);
    *ks3 = veorq_u8(vaeseq_u8(b3, roundKeys[13]), roundKeys[14]);
}

/* Eight independent blocks at once, to fill the AES pipeline on CPUs that
 * can issue more than four AESE instructions per cycle. */
static TGCRYPTO_NEON_TARGET void tgcrypto_aesneon_encrypt_8blocks(
    uint8x16_t c0, uint8x16_t c1, uint8x16_t c2, uint8x16_t c3,
    uint8x16_t c4, uint8x16_t c5, uint8x16_t c6, uint8x16_t c7,
    const uint8x16_t roundKeys[15],
    uint8x16_t *ks0, uint8x16_t *ks1, uint8x16_t *ks2, uint8x16_t *ks3,
    uint8x16_t *ks4, uint8x16_t *ks5, uint8x16_t *ks6, uint8x16_t *ks7) {
    int r;
    uint8x16_t b0 = c0;
    uint8x16_t b1 = c1;
    uint8x16_t b2 = c2;
    uint8x16_t b3 = c3;
    uint8x16_t b4 = c4;
    uint8x16_t b5 = c5;
    uint8x16_t b6 = c6;
    uint8x16_t b7 = c7;

    for (r = 0; r < 13; ++r) {
        uint8x16_t rk = roundKeys[r];

        b0 = vaesmcq_u8(vaeseq_u8(b0, rk));
        b1 = vaesmcq_u8(vaeseq_u8(b1, rk));
        b2 = vaesmcq_u8(vaeseq_u8(b2, rk));
        b3 = vaesmcq_u8(vaeseq_u8(b3, rk));
        b4 = vaesmcq_u8(vaeseq_u8(b4, rk));
        b5 = vaesmcq_u8(vaeseq_u8(b5, rk));
        b6 = vaesmcq_u8(vaeseq_u8(b6, rk));
        b7 = vaesmcq_u8(vaeseq_u8(b7, rk));
    }

    *ks0 = veorq_u8(vaeseq_u8(b0, roundKeys[13]), roundKeys[14]);
    *ks1 = veorq_u8(vaeseq_u8(b1, roundKeys[13]), roundKeys[14]);
    *ks2 = veorq_u8(vaeseq_u8(b2, roundKeys[13]), roundKeys[14]);
    *ks3 = veorq_u8(vaeseq_u8(b3, roundKeys[13]), roundKeys[14]);
    *ks4 = veorq_u8(vaeseq_u8(b4, roundKeys[13]), roundKeys[14]);
    *ks5 = veorq_u8(vaeseq_u8(b5, roundKeys[13]), roundKeys[14]);
    *ks6 = veorq_u8(vaeseq_u8(b6, roundKeys[13]), roundKeys[14]);
    *ks7 = veorq_u8(vaeseq_u8(b7, roundKeys[13]), roundKeys[14]);
}

/*
 * Copy serialized round keys into a local, naturally aligned array.
 *
 * Round keys live in the containing context as bytes rather than
 * ``uint8x16_t``, because that context is embedded in a Python object and
 * Python's allocator only guarantees 8-byte alignment on 32-bit targets.
 * Unaligned loads plus a local array keep the round keys correctly aligned
 * for the AES instructions regardless of how the caller allocated the
 * context. (See aesni.h for the same rationale on x86.)
 */
static void tgcrypto_aesneon_load_keys(const uint8_t roundKeyBytes[240],
                                       uint8x16_t roundKeys[15]) {
    int i;

    for (i = 0; i < 15; ++i)
        roundKeys[i] = vld1q_u8(&roundKeyBytes[16 * i]);
}

/* Mirror of encrypt_block with AESD/AESIMC. roundKeys[] here are the
 * decrypt schedule from tgcrypto_aesneon_expand_key (dec[0] = K14,
 * dec[14] = K0, middle keys InvMix-transformed). */
static TGCRYPTO_NEON_TARGET uint8x16_t tgcrypto_aesneon_decrypt_block(uint8x16_t block, const uint8x16_t roundKeys[15]) {
    int i;

    for (i = 0; i < 13; ++i)
        block = vaesimcq_u8(vaesdq_u8(block, roundKeys[i]));

    block = vaesdq_u8(block, roundKeys[13]);

    return veorq_u8(block, roundKeys[14]);
}

/*
 * NEON key expansion.
 *
 * NEON has no keygen-assist instruction, so the schedule itself is computed
 * once per context by the scalar software schedule (aes256.c) and converted
 * into the byte order AESE/AESD consume - the same serialized layout the
 * AES-NI path stores. For decryption the middle round keys are transformed
 * with AESIMC and reversed, exactly as in aesni.h:
 * dec[0] = K14, dec[i] = InvMix(K(14-i)), dec[14] = K0.
 */
static TGCRYPTO_NEON_TARGET void tgcrypto_aesneon_expand_key(const uint8_t key[32],
                                                             uint8_t roundKeyBytes[240],
                                                             uint8_t decrypt) {
    uint32_t w[60];
    uint8x16_t rk[15];
    int i, j;

    aes256_set_encryption_key(key, w);

    for (i = 0; i < 15; ++i) {
        uint8_t bytes[16];

        for (j = 0; j < 16; ++j)
            bytes[j] = (uint8_t) (w[4 * i + j / 4] >> (24 - 8 * (j % 4)));

        rk[i] = vld1q_u8(bytes);
    }

    tgcrypto_wipe(w, sizeof(w));

    if (decrypt) {
        uint8x16_t t;

        for (i = 1; i < 14; ++i)
            rk[i] = vaesimcq_u8(rk[i]);

        for (i = 0; i < 7; ++i) {
            t = rk[i];
            rk[i] = rk[14 - i];
            rk[14 - i] = t;
        }
    }

    for (i = 0; i < 15; ++i)
        vst1q_u8(&roundKeyBytes[16 * i], rk[i]);

    tgcrypto_wipe(rk, sizeof(rk));
}

/* Backend-neutral block type and helpers for the mode files. */
typedef uint8x16_t tgcrypto_hw_vec;

static inline tgcrypto_hw_vec tgcrypto_hw_load(const uint8_t *p) {
    return vld1q_u8(p);
}

static inline void tgcrypto_hw_store(uint8_t *p, tgcrypto_hw_vec v) {
    vst1q_u8(p, v);
}

static inline tgcrypto_hw_vec tgcrypto_hw_xor(tgcrypto_hw_vec a, tgcrypto_hw_vec b) {
    return veorq_u8(a, b);
}

#endif  // TGCRYPTO_NEON

#endif  // TGCRYPTO_NEON_H
