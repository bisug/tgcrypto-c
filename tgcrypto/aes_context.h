#ifndef AES_CONTEXT_H
#define AES_CONTEXT_H

#include "aes256.h"
#include "aesni.h"
#include "aesneon.h"

#ifndef TGCRYPTO_AESNI
#define TGCRYPTO_AESNI 0
#endif

#ifndef TGCRYPTO_NEON
#define TGCRYPTO_NEON 0
#endif

#define TGCRYPTO_HARDWARE_AES (TGCRYPTO_AESNI || TGCRYPTO_NEON)

#if TGCRYPTO_AESNI
#define tgcrypto_hw_available tgcrypto_aesni_available
#define tgcrypto_hw_expand_key tgcrypto_aesni_expand_key
#define tgcrypto_hw_load_keys tgcrypto_aesni_load_keys
#define tgcrypto_hw_encrypt_block tgcrypto_aesni_encrypt_block
#define tgcrypto_hw_decrypt_block tgcrypto_aesni_decrypt_block
#define tgcrypto_hw_encrypt_4blocks tgcrypto_aesni_encrypt_4blocks
#define tgcrypto_hw_encrypt_8blocks tgcrypto_aesni_encrypt_8blocks
#elif TGCRYPTO_NEON
#define tgcrypto_hw_available tgcrypto_aesneon_available
#define tgcrypto_hw_expand_key tgcrypto_aesneon_expand_key
#define tgcrypto_hw_load_keys tgcrypto_aesneon_load_keys
#define tgcrypto_hw_encrypt_block tgcrypto_aesneon_encrypt_block
#define tgcrypto_hw_decrypt_block tgcrypto_aesneon_decrypt_block
#define tgcrypto_hw_encrypt_4blocks tgcrypto_aesneon_encrypt_4blocks
#define tgcrypto_hw_encrypt_8blocks tgcrypto_aesneon_encrypt_8blocks
#endif

/*
 * The 240-byte key buffer is plain integers, not a SIMD vector type.
 *
 * This struct is embedded in a Python object, and CPython's object allocator
 * only guarantees 8-byte alignment on 32-bit targets. A vector member
 * would let the compiler assume 16-byte alignment and emit aligned 16-byte
 * moves, which fault on a misaligned context. Software uses the buffer as 60
 * uint32 words; the hardware backends (AES-NI, NEON) use the same bytes for
 * 15 round keys and load them with unaligned moves into an aligned local
 * array. The serialized round-key layout is identical for both backends.
 */
typedef struct tgcrypto_aes_context {
    uint32_t expandedKey[EXPANDED_KEY_SIZE];
#if TGCRYPTO_HARDWARE_AES
    int use_hw;
#endif
} tgcrypto_aes_context;

static inline void tgcrypto_aes_context_init(tgcrypto_aes_context *context,
                                              const uint8_t key[32],
                                              uint8_t decrypt) {
#if TGCRYPTO_HARDWARE_AES
    context->use_hw = tgcrypto_hw_available();

    if (context->use_hw) {
        tgcrypto_hw_expand_key(key, (uint8_t *) context->expandedKey, decrypt);
        return;
    }
#endif

    (decrypt ? aes256_set_decryption_key : aes256_set_encryption_key)(
        key, context->expandedKey);
}

static inline void tgcrypto_aes_context_wipe(tgcrypto_aes_context *context) {
    tgcrypto_wipe(context->expandedKey, sizeof(context->expandedKey));
}

#endif  // AES_CONTEXT_H
