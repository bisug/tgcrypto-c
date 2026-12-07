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

#include "aes_context.h"

void ige256_ctx(const uint8_t in[], uint8_t out[], size_t length,
                const tgcrypto_aes_context *context, uint8_t iv[32],
        uint8_t encrypt) {
    uint8_t iv1[AES_BLOCK_SIZE], iv2[AES_BLOCK_SIZE];
    uint8_t chunk[AES_BLOCK_SIZE], buffer[AES_BLOCK_SIZE];
    size_t i;
    uint32_t j;

    memcpy(encrypt ? iv1 : iv2, (uint8_t *) iv, AES_BLOCK_SIZE);
    memcpy(encrypt ? iv2 : iv1, (uint8_t *) iv + AES_BLOCK_SIZE, AES_BLOCK_SIZE);

#if TGCRYPTO_HARDWARE_AES
    if (context->use_hw) {
        tgcrypto_hw_vec roundKeys[15];
        tgcrypto_hw_vec x, iv1m, iv2m, t;

        /* Round keys are kept as bytes in the context (see aes_context.h) and
         * copied into this naturally aligned local array before use. */
        tgcrypto_hw_load_keys((const uint8_t *) context->expandedKey, roundKeys);

        iv1m = tgcrypto_hw_load(iv1);
        iv2m = tgcrypto_hw_load(iv2);

        if (encrypt) {
            for (i = 0; i < length; i += AES_BLOCK_SIZE) {
                x = tgcrypto_hw_load(&in[i]);
                t = tgcrypto_hw_xor(x, iv1m);
                t = tgcrypto_hw_encrypt_block(t, roundKeys);
                t = tgcrypto_hw_xor(t, iv2m);
                tgcrypto_hw_store(&out[i], t);
                iv1m = t;
                iv2m = x;
            }
        } else {
            for (i = 0; i < length; i += AES_BLOCK_SIZE) {
                x = tgcrypto_hw_load(&in[i]);
                t = tgcrypto_hw_xor(x, iv1m);
                t = tgcrypto_hw_decrypt_block(t, roundKeys);
                t = tgcrypto_hw_xor(t, iv2m);
                tgcrypto_hw_store(&out[i], t);
                iv1m = t;
                iv2m = x;
            }
        }

        if (encrypt) {
            tgcrypto_hw_store(iv, iv1m);
            tgcrypto_hw_store((iv + AES_BLOCK_SIZE), iv2m);
        } else {
            tgcrypto_hw_store(iv, iv2m);
            tgcrypto_hw_store((iv + AES_BLOCK_SIZE), iv1m);
        }

        tgcrypto_wipe(iv1, sizeof(iv1));
        tgcrypto_wipe(iv2, sizeof(iv2));
        tgcrypto_wipe(roundKeys, sizeof(roundKeys));

        return;
    }
#endif

    for (i = 0; i < length; i += AES_BLOCK_SIZE) {
        memcpy(chunk, &in[i], AES_BLOCK_SIZE);

        for (j = 0; j < AES_BLOCK_SIZE; ++j)
            buffer[j] = in[i + j] ^ iv1[j];

        (encrypt ? aes256_encrypt : aes256_decrypt)((uint8_t * ) & buffer, &out[i], context->expandedKey);

        for (j = 0; j < AES_BLOCK_SIZE; ++j)
            out[i + j] ^= iv2[j];

        memcpy(iv1, &out[i], AES_BLOCK_SIZE);
        memcpy(iv2, chunk, AES_BLOCK_SIZE);
    }

    if (encrypt) {
        memcpy(iv, iv1, AES_BLOCK_SIZE);
        memcpy(iv + AES_BLOCK_SIZE, iv2, AES_BLOCK_SIZE);
    } else {
        memcpy(iv, iv2, AES_BLOCK_SIZE);
        memcpy(iv + AES_BLOCK_SIZE, iv1, AES_BLOCK_SIZE);
    }

    tgcrypto_wipe(iv1, sizeof(iv1));
    tgcrypto_wipe(iv2, sizeof(iv2));
    tgcrypto_wipe(chunk, sizeof(chunk));
    tgcrypto_wipe(buffer, sizeof(buffer));
}
