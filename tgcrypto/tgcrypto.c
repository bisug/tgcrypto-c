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

#define PY_SSIZE_T_CLEAN

#include <Python.h>

#include <limits.h>
#include <stdint.h>

#include "aes_context.h"
#include "ige256.h"
#include "ctr256.h"
#include "cbc256.h"

#define TGCRYPTO_VERSION "1.3.5"

#define DESCRIPTION "Fast and Portable Cryptography Extension Library for Pyrogram\n" \
    "TgCrypto is part of Pyrogram, a Telegram MTProto library for Python\n" \
    "You can learn more about Pyrogram here: https://pyrogram.org\n"

/* Releasing the GIL costs tens of nanoseconds. For small buffers the AES work
 * is shorter than that, so only release for large payloads where other Python
 * threads benefit from running concurrently. */
#define TGCRYPTO_GIL_THRESHOLD 8192

/* Mutable (non-bytes) inputs are never read during GIL-free AES work.
 * <=64 MiB: one full snapshot copied under GIL, then GIL-free crypto.
 * >64 MiB: crypto runs with GIL held (consistent, serialized).
 * bytes objects are immutable and read in place (GIL-free when large). */
#define TGCRYPTO_SNAPSHOT_MAX (64u * 1024u * 1024u)

static void release3(Py_buffer *a, Py_buffer *b, Py_buffer *c) {
    PyBuffer_Release(a);
    PyBuffer_Release(b);
    PyBuffer_Release(c);
}

static void release4(Py_buffer *a, Py_buffer *b, Py_buffer *c, Py_buffer *d) {
    PyBuffer_Release(a);
    PyBuffer_Release(b);
    PyBuffer_Release(c);
    PyBuffer_Release(d);
}

/* Fetch a bytes-like argument as a contiguous buffer, matching the old
 * PyArg_ParseTuple "y*" behaviour (including the TypeError on non-buffers). */
static int get_buffer(PyObject *obj, Py_buffer *view) {
    if (PyObject_GetBuffer(obj, view, PyBUF_SIMPLE) < 0) {
        /* PyObject_GetBuffer already sets a TypeError; keep it. */
        return -1;
    }
    return 0;
}

static PyObject *arg_count_error(Py_ssize_t expected, Py_ssize_t given) {
    PyErr_Format(PyExc_TypeError,
                 "function takes exactly %zd arguments (%zd given)",
                 expected, given);
    return NULL;
}

static PyObject *update_arg_count_error(Py_ssize_t given) {
    PyErr_Format(PyExc_TypeError,
                 "update() takes exactly 1 argument (%zd given)", given);
    return NULL;
}

/* Shared argument handling for the three context update() methods. On success
 * it fills data/out/n; on failure it releases data and sets a Python error. */
static int context_update_args(PyObject *arg, unsigned block_align,
                               Py_buffer *data, PyObject **out, size_t *n) {
    if (get_buffer(arg, data) < 0)
        return -1;

    if (data->len == 0 || (block_align > 1 && data->len % block_align != 0)) {
        PyBuffer_Release(data);
        PyErr_SetString(PyExc_ValueError, block_align > 1
            ? "Data size must be a non-empty multiple of 16 bytes"
            : "Data must not be empty");
        return -1;
    }

    *n = (size_t) data->len;
    *out = PyBytes_FromStringAndSize(NULL, *n);

    if (*out == NULL) {
        PyBuffer_Release(data);
        return -1;
    }

    return 0;
}


static PyObject *ige(PyObject *const *args, Py_ssize_t nargs, uint8_t encrypt) {
    Py_buffer data, key, iv;
    PyObject *out;
    Py_ssize_t n;

    if (nargs != 3)
        return arg_count_error(3, nargs);

    if (get_buffer(args[0], &data) < 0)
        return NULL;
    if (get_buffer(args[1], &key) < 0) {
        PyBuffer_Release(&data);
        return NULL;
    }
    if (get_buffer(args[2], &iv) < 0) {
        PyBuffer_Release(&data);
        PyBuffer_Release(&key);
        return NULL;
    }

    if (data.len == 0) {
        release3(&data, &key, &iv);
        PyErr_SetString(PyExc_ValueError, "Data must not be empty");
        return NULL;
    }

    if (data.len % 16 != 0) {
        release3(&data, &key, &iv);
        PyErr_SetString(PyExc_ValueError, "Data size must match a multiple of 16 bytes");
        return NULL;
    }

    if (key.len != 32) {
        release3(&data, &key, &iv);
        PyErr_SetString(PyExc_ValueError, "Key size must be exactly 32 bytes");
        return NULL;
    }

    if (iv.len != 32) {
        release3(&data, &key, &iv);
        PyErr_SetString(PyExc_ValueError, "IV size must be exactly 32 bytes");
        return NULL;
    }

    /* IGE copies the IV into local state, so read-only buffers are fine. */
    n = data.len;
    out = PyBytes_FromStringAndSize(NULL, n);

    if (out == NULL) {
        release3(&data, &key, &iv);
        return NULL;
    }

    /* Expand the key and copy the IV before releasing the GIL, so a
     * concurrent mutation of the caller's buffers cannot affect them. */
    {
        tgcrypto_aes_context context;
        uint8_t iv_copy[32];

        tgcrypto_aes_context_init(&context, key.buf, (uint8_t) (encrypt ? 0 : 1));
        memcpy(iv_copy, iv.buf, sizeof(iv_copy));

        {
            uint8_t *outbuf = (uint8_t *) PyBytes_AS_STRING(out);
            const int immutable = PyBytes_Check(data.obj);

            if (n < TGCRYPTO_GIL_THRESHOLD || immutable) {
                const uint8_t *input = (const uint8_t *) data.buf;
                if (n >= TGCRYPTO_GIL_THRESHOLD) {
                    Py_BEGIN_ALLOW_THREADS
                        ige256_ctx(input, outbuf, n, &context, iv_copy, encrypt);
                    Py_END_ALLOW_THREADS
                } else {
                    ige256_ctx(input, outbuf, n, &context, iv_copy, encrypt);
                }
            } else if (n <= TGCRYPTO_SNAPSHOT_MAX) {
                uint8_t *snapshot = PyMem_Malloc(n);

                if (snapshot == NULL) {
                    tgcrypto_wipe(iv_copy, sizeof(iv_copy));
                    tgcrypto_aes_context_wipe(&context);
                    Py_DECREF(out);
                    release3(&data, &key, &iv);
                    return PyErr_NoMemory();
                }

                memcpy(snapshot, (const uint8_t *) data.buf, n);
                Py_BEGIN_ALLOW_THREADS
                    ige256_ctx(snapshot, outbuf, n, &context, iv_copy, encrypt);
                Py_END_ALLOW_THREADS
                tgcrypto_wipe(snapshot, n);
                PyMem_Free(snapshot);
            } else {
                /* >64 MiB mutable: hold GIL to avoid torn reads. */
                ige256_ctx((const uint8_t *) data.buf, outbuf, n, &context, iv_copy, encrypt);
            }
        }

        tgcrypto_wipe(iv_copy, sizeof(iv_copy));
        tgcrypto_aes_context_wipe(&context);
    }

    release3(&data, &key, &iv);

    return out;
}

static PyObject *ige256_encrypt(PyObject *self, PyObject *const *args, Py_ssize_t nargs) {
    return ige(args, nargs, 1);
}

static PyObject *ige256_decrypt(PyObject *self, PyObject *const *args, Py_ssize_t nargs) {
    return ige(args, nargs, 0);
}

static PyObject *ctr(PyObject *const *args, Py_ssize_t nargs) {
    Py_buffer data, key, iv, state;
    PyObject *out;
    Py_ssize_t n;
    uint8_t state_value;

    if (nargs != 4)
        return arg_count_error(4, nargs);

    if (get_buffer(args[0], &data) < 0)
        return NULL;
    if (get_buffer(args[1], &key) < 0) {
        PyBuffer_Release(&data);
        return NULL;
    }
    if (get_buffer(args[2], &iv) < 0) {
        PyBuffer_Release(&data);
        PyBuffer_Release(&key);
        return NULL;
    }
    if (get_buffer(args[3], &state) < 0) {
        PyBuffer_Release(&data);
        PyBuffer_Release(&key);
        PyBuffer_Release(&iv);
        return NULL;
    }

    if (data.len == 0) {
        release4(&data, &key, &iv, &state);
        PyErr_SetString(PyExc_ValueError, "Data must not be empty");
        return NULL;
    }

    if (key.len != 32) {
        release4(&data, &key, &iv, &state);
        PyErr_SetString(PyExc_ValueError, "Key size must be exactly 32 bytes");
        return NULL;
    }

    if (iv.len != 16) {
        release4(&data, &key, &iv, &state);
        PyErr_SetString(PyExc_ValueError, "IV size must be exactly 16 bytes");
        return NULL;
    }

    if (state.len != 1) {
        release4(&data, &key, &iv, &state);
        PyErr_SetString(PyExc_ValueError, "State size must be exactly 1 byte");
        return NULL;
    }

    state_value = *(uint8_t *) state.buf;

    if (state_value > 15) {
        release4(&data, &key, &iv, &state);
        PyErr_SetString(PyExc_ValueError, "State value must be in the range [0, 15]");
        return NULL;
    }

    /* CTR mutates the counter IV and the keystream offset in place so the
     * caller can resume streaming. Writing into immutable bytes would be
     * undefined behaviour, so require writable buffers. */
    if (iv.readonly || state.readonly) {
        release4(&data, &key, &iv, &state);
        PyErr_SetString(PyExc_BufferError,
                        "IV and state must be writable buffers (e.g. bytearray), "
                        "they are updated in place for streaming");
        return NULL;
    }

    n = data.len;
    out = PyBytes_FromStringAndSize(NULL, n);

    if (out == NULL) {
        release4(&data, &key, &iv, &state);
        return NULL;
    }

    /* Snapshot key/IV/state under the GIL: concurrent writes and IV/data
     * aliasing must not affect the GIL-free call. Write results back after. */
    {
        tgcrypto_aes_context context;
        uint8_t iv_copy[16];

        tgcrypto_aes_context_init(&context, key.buf, 0);
        memcpy(iv_copy, iv.buf, sizeof(iv_copy));

        {
            uint8_t *outbuf = (uint8_t *) PyBytes_AS_STRING(out);
            const int immutable = PyBytes_Check(data.obj);

            if (n < TGCRYPTO_GIL_THRESHOLD || immutable) {
                const uint8_t *input = (const uint8_t *) data.buf;
                if (n >= TGCRYPTO_GIL_THRESHOLD) {
                    Py_BEGIN_ALLOW_THREADS
                        ctr256_ctx(input, outbuf, n, &context, iv_copy, &state_value);
                    Py_END_ALLOW_THREADS
                } else {
                    ctr256_ctx(input, outbuf, n, &context, iv_copy, &state_value);
                }
            } else if (n <= TGCRYPTO_SNAPSHOT_MAX) {
                uint8_t *snapshot = PyMem_Malloc(n);

                if (snapshot == NULL) {
                    tgcrypto_wipe(iv_copy, sizeof(iv_copy));
                    tgcrypto_aes_context_wipe(&context);
                    Py_DECREF(out);
                    release4(&data, &key, &iv, &state);
                    return PyErr_NoMemory();
                }

                memcpy(snapshot, (const uint8_t *) data.buf, n);
                Py_BEGIN_ALLOW_THREADS
                    ctr256_ctx(snapshot, outbuf, n, &context, iv_copy, &state_value);
                Py_END_ALLOW_THREADS
                tgcrypto_wipe(snapshot, n);
                PyMem_Free(snapshot);
            } else {
                /* >64 MiB mutable: hold GIL to avoid torn reads. */
                ctr256_ctx((const uint8_t *) data.buf, outbuf, n, &context, iv_copy, &state_value);
            }
        }

        memcpy(iv.buf, iv_copy, sizeof(iv_copy));
        tgcrypto_wipe(iv_copy, sizeof(iv_copy));
        tgcrypto_aes_context_wipe(&context);
    }

    *(uint8_t *) state.buf = state_value;

    release4(&data, &key, &iv, &state);

    return out;
}

static PyObject *ctr256_encrypt(PyObject *self, PyObject *const *args, Py_ssize_t nargs) {
    return ctr(args, nargs);
}

static PyObject *ctr256_decrypt(PyObject *self, PyObject *const *args, Py_ssize_t nargs) {
    /* CTR encryption and decryption are the same XOR operation. */
    return ctr(args, nargs);
}

static PyObject *cbc(PyObject *const *args, Py_ssize_t nargs, uint8_t encrypt) {
    Py_buffer data, key, iv;
    PyObject *out;
    Py_ssize_t n;

    if (nargs != 3)
        return arg_count_error(3, nargs);

    if (get_buffer(args[0], &data) < 0)
        return NULL;
    if (get_buffer(args[1], &key) < 0) {
        PyBuffer_Release(&data);
        return NULL;
    }
    if (get_buffer(args[2], &iv) < 0) {
        PyBuffer_Release(&data);
        PyBuffer_Release(&key);
        return NULL;
    }

    if (data.len == 0) {
        release3(&data, &key, &iv);
        PyErr_SetString(PyExc_ValueError, "Data must not be empty");
        return NULL;
    }

    if (data.len % 16 != 0) {
        release3(&data, &key, &iv);
        PyErr_SetString(PyExc_ValueError, "Data size must match a multiple of 16 bytes");
        return NULL;
    }

    if (key.len != 32) {
        release3(&data, &key, &iv);
        PyErr_SetString(PyExc_ValueError, "Key size must be exactly 32 bytes");
        return NULL;
    }

    if (iv.len != 16) {
        release3(&data, &key, &iv);
        PyErr_SetString(PyExc_ValueError, "IV size must be exactly 16 bytes");
        return NULL;
    }

    /* CBC chains the IV through the message (it ends holding the last block),
     * so the IV must be a writable buffer. */
    if (iv.readonly) {
        release3(&data, &key, &iv);
        PyErr_SetString(PyExc_BufferError,
                        "IV must be a writable buffer (e.g. bytearray), "
                        "it is updated in place");
        return NULL;
    }

    n = data.len;
    out = PyBytes_FromStringAndSize(NULL, n);

    if (out == NULL) {
        release3(&data, &key, &iv);
        return NULL;
    }

    /* Snapshot key/IV under the GIL (see ctr256_encrypt); write final IV back. */
    {
        tgcrypto_aes_context context;
        uint8_t iv_copy[16];

        tgcrypto_aes_context_init(&context, key.buf, (uint8_t) (encrypt ? 0 : 1));
        memcpy(iv_copy, iv.buf, sizeof(iv_copy));

        {
            uint8_t *outbuf = (uint8_t *) PyBytes_AS_STRING(out);
            const int immutable = PyBytes_Check(data.obj);

            if (n < TGCRYPTO_GIL_THRESHOLD || immutable) {
                const uint8_t *input = (const uint8_t *) data.buf;
                if (n >= TGCRYPTO_GIL_THRESHOLD) {
                    Py_BEGIN_ALLOW_THREADS
                        cbc256_ctx(input, outbuf, n, &context, iv_copy, encrypt);
                    Py_END_ALLOW_THREADS
                } else {
                    cbc256_ctx(input, outbuf, n, &context, iv_copy, encrypt);
                }
            } else if (n <= TGCRYPTO_SNAPSHOT_MAX) {
                uint8_t *snapshot = PyMem_Malloc(n);

                if (snapshot == NULL) {
                    tgcrypto_wipe(iv_copy, sizeof(iv_copy));
                    tgcrypto_aes_context_wipe(&context);
                    Py_DECREF(out);
                    release3(&data, &key, &iv);
                    return PyErr_NoMemory();
                }

                memcpy(snapshot, (const uint8_t *) data.buf, n);
                Py_BEGIN_ALLOW_THREADS
                    cbc256_ctx(snapshot, outbuf, n, &context, iv_copy, encrypt);
                Py_END_ALLOW_THREADS
                tgcrypto_wipe(snapshot, n);
                PyMem_Free(snapshot);
            } else {
                /* >64 MiB mutable: hold GIL to avoid torn reads. */
                cbc256_ctx((const uint8_t *) data.buf, outbuf, n, &context, iv_copy, encrypt);
            }
        }

        memcpy(iv.buf, iv_copy, sizeof(iv_copy));
        tgcrypto_wipe(iv_copy, sizeof(iv_copy));
        tgcrypto_aes_context_wipe(&context);
    }

    release3(&data, &key, &iv);

    return out;
}

static PyObject *cbc256_encrypt(PyObject *self, PyObject *const *args, Py_ssize_t nargs) {
    return cbc(args, nargs, 1);
}

static PyObject *cbc256_decrypt(PyObject *self, PyObject *const *args, Py_ssize_t nargs) {
    return cbc(args, nargs, 0);
}

static PyObject *hardware_aes_available(PyObject *self, PyObject *unused) {
    (void) self;
    (void) unused;

#if TGCRYPTO_HARDWARE_AES
    return PyBool_FromLong(tgcrypto_hw_available());
#else
    return PyBool_FromLong(0);
#endif
}

static int ensure_context_lock(PyThread_type_lock *lock) {
    if (*lock == NULL) {
        *lock = PyThread_allocate_lock();
        if (*lock == NULL) {
            PyErr_NoMemory();
            return -1;
        }
    }
    return 0;
}

/* Serializes update()/__init__() on one context (lock created in tp_new).
 * Blocking wait runs with GIL released: holder reacquires GIL to finish. */
static void context_lock_acquire(PyThread_type_lock lock) {
    if (PyThread_acquire_lock(lock, 0))
        return;

    Py_BEGIN_ALLOW_THREADS
        PyThread_acquire_lock(lock, 1);
    Py_END_ALLOW_THREADS
}

typedef struct {
    PyObject_HEAD
    tgcrypto_aes_context aes;
    uint8_t iv[16];
    uint8_t state;
    uint8_t initialized;
    PyThread_type_lock lock;
} CTRContextObject;

static PyObject *ctr_context_new(PyTypeObject *type, PyObject *args, PyObject *kwargs) {
    CTRContextObject *self = (CTRContextObject *) type->tp_alloc(type, 0);

    (void) args;
    (void) kwargs;

    if (self == NULL)
        return NULL;

    if (ensure_context_lock(&self->lock) < 0) {
        Py_DECREF(self);
        return NULL;
    }

    return (PyObject *) self;
}

static int ctr_context_init(CTRContextObject *self, PyObject *args, PyObject *kwargs) {
    Py_buffer key, iv;
    uint8_t key_copy[32], iv_copy[16];
    int state = 0;
    static char *keywords[] = {"key", "iv", "state", NULL};

    if (!PyArg_ParseTupleAndKeywords(args, kwargs, "y*y*|i:CTRContext",
                                     keywords, &key, &iv, &state))
        return -1;

    if (key.len != 32) {
        PyBuffer_Release(&key);
        PyBuffer_Release(&iv);
        PyErr_SetString(PyExc_ValueError, "Key size must be exactly 32 bytes");
        return -1;
    }

    if (iv.len != 16) {
        PyBuffer_Release(&key);
        PyBuffer_Release(&iv);
        PyErr_SetString(PyExc_ValueError, "IV size must be exactly 16 bytes");
        return -1;
    }

    if (state < 0 || state > 15) {
        PyBuffer_Release(&key);
        PyBuffer_Release(&iv);
        PyErr_SetString(PyExc_ValueError, "State value must be in the range [0, 15]");
        return -1;
    }

    /* Copy key/IV before taking the lock: lock waits can run other threads. */
    memcpy(key_copy, key.buf, sizeof(key_copy));
    memcpy(iv_copy, iv.buf, sizeof(iv_copy));
    PyBuffer_Release(&key);
    PyBuffer_Release(&iv);

    if (ensure_context_lock(&self->lock) < 0) {
        tgcrypto_wipe(key_copy, sizeof(key_copy));
        tgcrypto_wipe(iv_copy, sizeof(iv_copy));
        return -1;
    }

    context_lock_acquire(self->lock);
    self->initialized = 0;
    tgcrypto_aes_context_wipe(&self->aes);
    tgcrypto_wipe(self->iv, sizeof(self->iv));
    tgcrypto_aes_context_init(&self->aes, key_copy, 0);
    memcpy(self->iv, iv_copy, sizeof(self->iv));
    self->state = (uint8_t) state;
    self->initialized = 1;
    PyThread_release_lock(self->lock);

    tgcrypto_wipe(key_copy, sizeof(key_copy));
    tgcrypto_wipe(iv_copy, sizeof(iv_copy));
    return 0;
}

static void ctr_context_dealloc(CTRContextObject *self) {
    tgcrypto_aes_context_wipe(&self->aes);
    tgcrypto_wipe(self->iv, sizeof(self->iv));

    if (self->lock != NULL) {
        PyThread_type_lock lock = self->lock;
        self->lock = NULL;
        PyThread_free_lock(lock);
    }

    Py_TYPE(self)->tp_free((PyObject *) self);
}

static PyObject *ctr_context_update(CTRContextObject *self, PyObject *const *args, Py_ssize_t nargs) {
    Py_buffer data;
    PyObject *out;
    size_t n;

    if (nargs != 1)
        return update_arg_count_error(nargs);

    if (context_update_args(args[0], 1, &data, &out, &n) < 0)
        return NULL;

    if (self->lock == NULL) {
        PyBuffer_Release(&data);
        Py_DECREF(out);
        PyErr_SetString(PyExc_RuntimeError, "context is not initialized");
        return NULL;
    }

    context_lock_acquire(self->lock);

    if (!self->initialized) {
        PyThread_release_lock(self->lock);
        PyBuffer_Release(&data);
        Py_DECREF(out);
        PyErr_SetString(PyExc_RuntimeError, "context is not initialized");
        return NULL;
    }

    uint8_t *outbuf = (uint8_t *) PyBytes_AS_STRING(out);
    const int immutable = PyBytes_Check(data.obj);

    if (n < TGCRYPTO_GIL_THRESHOLD || immutable) {
        const uint8_t *input = (const uint8_t *) data.buf;
        if (n >= TGCRYPTO_GIL_THRESHOLD) {
            Py_BEGIN_ALLOW_THREADS
                ctr256_ctx(input, outbuf, n,
                           &self->aes, self->iv, &self->state);
            Py_END_ALLOW_THREADS
        } else {
            ctr256_ctx(input, outbuf, n,
                       &self->aes, self->iv, &self->state);
        }
    } else if (n <= TGCRYPTO_SNAPSHOT_MAX) {
        uint8_t *snapshot = PyMem_Malloc(n);

        if (snapshot == NULL) {
            PyThread_release_lock(self->lock);
            PyBuffer_Release(&data);
            Py_DECREF(out);
            return PyErr_NoMemory();
        }

        memcpy(snapshot, (const uint8_t *) data.buf, n);
        Py_BEGIN_ALLOW_THREADS
            ctr256_ctx(snapshot, outbuf, n,
                       &self->aes, self->iv, &self->state);
        Py_END_ALLOW_THREADS
        tgcrypto_wipe(snapshot, n);
        PyMem_Free(snapshot);
    } else {
        /* >64 MiB mutable: hold GIL to avoid torn reads. */
        ctr256_ctx((const uint8_t *) data.buf, outbuf, n,
                   &self->aes, self->iv, &self->state);
    }

    PyThread_release_lock(self->lock);
    PyBuffer_Release(&data);
    return out;
}

static PyObject *ctr_context_repr(CTRContextObject *self) {
    return PyUnicode_FromFormat("CTRContext(initialized=%s)",
                                self->initialized ? "True" : "False");
}

static PyObject *ctr_context_reduce(CTRContextObject *self) {
    (void) self;
    PyErr_SetString(PyExc_TypeError, "CTRContext cannot be pickled");
    return NULL;
}

static PyMethodDef ctr_context_methods[] = {
    {"update", (PyCFunction) ctr_context_update, METH_FASTCALL,
     "update(data, /) -> bytes\n--\n\nEncrypt or decrypt the next data chunk."},
        {"__reduce__", (PyCFunction) ctr_context_reduce, METH_NOARGS,
     "Pickling is not supported."},
    {"__getstate__", (PyCFunction) ctr_context_reduce, METH_NOARGS,
     "Pickling is not supported."},
{NULL}
};

static PyTypeObject CTRContextType = {
    PyVarObject_HEAD_INIT(NULL, 0)
    .tp_name = "tgcrypto.CTRContext",
    .tp_doc = "Reusable AES-256-CTR context.",
    .tp_basicsize = sizeof(CTRContextObject),
    .tp_flags = Py_TPFLAGS_DEFAULT,
    .tp_methods = ctr_context_methods,
    .tp_repr = (reprfunc) ctr_context_repr,
    .tp_init = (initproc) ctr_context_init,
    .tp_new = ctr_context_new,
    .tp_dealloc = (destructor) ctr_context_dealloc,
};

typedef struct {
    PyObject_HEAD
    tgcrypto_aes_context aes;
    uint8_t iv[32];
    uint8_t decrypt;
    uint8_t initialized;
    PyThread_type_lock lock;
} IGEContextObject;

static PyObject *ige_context_new(PyTypeObject *type, PyObject *args, PyObject *kwargs) {
    IGEContextObject *self = (IGEContextObject *) type->tp_alloc(type, 0);

    (void) args;
    (void) kwargs;

    if (self == NULL)
        return NULL;

    if (ensure_context_lock(&self->lock) < 0) {
        Py_DECREF(self);
        return NULL;
    }

    return (PyObject *) self;
}

static int ige_context_init(IGEContextObject *self, PyObject *args, PyObject *kwargs) {
    Py_buffer key, iv;
    uint8_t key_copy[32], iv_copy[32];
    int decrypt = 0;
    static char *keywords[] = {"key", "iv", "decrypt", NULL};

    if (!PyArg_ParseTupleAndKeywords(args, kwargs, "y*y*|p:IGEContext",
                                     keywords, &key, &iv, &decrypt))
        return -1;

    if (key.len != 32) {
        PyBuffer_Release(&key);
        PyBuffer_Release(&iv);
        PyErr_SetString(PyExc_ValueError, "Key size must be exactly 32 bytes");
        return -1;
    }

    if (iv.len != 32) {
        PyBuffer_Release(&key);
        PyBuffer_Release(&iv);
        PyErr_SetString(PyExc_ValueError, "IV size must be exactly 32 bytes");
        return -1;
    }

    memcpy(key_copy, key.buf, sizeof(key_copy));
    memcpy(iv_copy, iv.buf, sizeof(iv_copy));
    PyBuffer_Release(&key);
    PyBuffer_Release(&iv);

    if (ensure_context_lock(&self->lock) < 0) {
        tgcrypto_wipe(key_copy, sizeof(key_copy));
        tgcrypto_wipe(iv_copy, sizeof(iv_copy));
        return -1;
    }

    context_lock_acquire(self->lock);
    self->initialized = 0;
    tgcrypto_aes_context_wipe(&self->aes);
    tgcrypto_wipe(self->iv, sizeof(self->iv));
    tgcrypto_aes_context_init(&self->aes, key_copy, (uint8_t) decrypt);
    memcpy(self->iv, iv_copy, sizeof(self->iv));
    self->decrypt = (uint8_t) decrypt;
    self->initialized = 1;
    PyThread_release_lock(self->lock);

    tgcrypto_wipe(key_copy, sizeof(key_copy));
    tgcrypto_wipe(iv_copy, sizeof(iv_copy));
    return 0;
}

static void ige_context_dealloc(IGEContextObject *self) {
    tgcrypto_aes_context_wipe(&self->aes);
    tgcrypto_wipe(self->iv, sizeof(self->iv));

    if (self->lock != NULL) {
        PyThread_type_lock lock = self->lock;
        self->lock = NULL;
        PyThread_free_lock(lock);
    }

    Py_TYPE(self)->tp_free((PyObject *) self);
}

static PyObject *ige_context_update(IGEContextObject *self, PyObject *const *args, Py_ssize_t nargs) {
    Py_buffer data;
    PyObject *out;
    size_t n;

    if (nargs != 1)
        return update_arg_count_error(nargs);

    if (context_update_args(args[0], AES_BLOCK_SIZE, &data, &out, &n) < 0)
        return NULL;

    if (self->lock == NULL) {
        PyBuffer_Release(&data);
        Py_DECREF(out);
        PyErr_SetString(PyExc_RuntimeError, "context is not initialized");
        return NULL;
    }

    context_lock_acquire(self->lock);

    if (!self->initialized) {
        PyThread_release_lock(self->lock);
        PyBuffer_Release(&data);
        Py_DECREF(out);
        PyErr_SetString(PyExc_RuntimeError, "context is not initialized");
        return NULL;
    }

    uint8_t *outbuf = (uint8_t *) PyBytes_AS_STRING(out);
    const int immutable = PyBytes_Check(data.obj);

    if (n < TGCRYPTO_GIL_THRESHOLD || immutable) {
        const uint8_t *input = (const uint8_t *) data.buf;
        if (n >= TGCRYPTO_GIL_THRESHOLD) {
            Py_BEGIN_ALLOW_THREADS
                ige256_ctx(input, outbuf, n,
                           &self->aes, self->iv, (uint8_t) !self->decrypt);
            Py_END_ALLOW_THREADS
        } else {
            ige256_ctx(input, outbuf, n,
                       &self->aes, self->iv, (uint8_t) !self->decrypt);
        }
    } else if (n <= TGCRYPTO_SNAPSHOT_MAX) {
        uint8_t *snapshot = PyMem_Malloc(n);

        if (snapshot == NULL) {
            PyThread_release_lock(self->lock);
            PyBuffer_Release(&data);
            Py_DECREF(out);
            return PyErr_NoMemory();
        }

        memcpy(snapshot, (const uint8_t *) data.buf, n);
        Py_BEGIN_ALLOW_THREADS
            ige256_ctx(snapshot, outbuf, n,
                       &self->aes, self->iv, (uint8_t) !self->decrypt);
        Py_END_ALLOW_THREADS
        tgcrypto_wipe(snapshot, n);
        PyMem_Free(snapshot);
    } else {
        /* >64 MiB mutable: hold GIL to avoid torn reads. */
        ige256_ctx((const uint8_t *) data.buf, outbuf, n,
                   &self->aes, self->iv, (uint8_t) !self->decrypt);
    }

    PyThread_release_lock(self->lock);
    PyBuffer_Release(&data);
    return out;
}

static PyObject *ige_context_repr(IGEContextObject *self) {
    return PyUnicode_FromFormat("IGEContext(initialized=%s)",
                                self->initialized ? "True" : "False");
}

static PyObject *ige_context_reduce(IGEContextObject *self) {
    (void) self;
    PyErr_SetString(PyExc_TypeError, "IGEContext cannot be pickled");
    return NULL;
}

static PyMethodDef ige_context_methods[] = {
    {"update", (PyCFunction) ige_context_update, METH_FASTCALL,
     "update(data, /) -> bytes\n--\n\nEncrypt or decrypt the next block-aligned data chunk."},
        {"__reduce__", (PyCFunction) ige_context_reduce, METH_NOARGS,
     "Pickling is not supported."},
    {"__getstate__", (PyCFunction) ige_context_reduce, METH_NOARGS,
     "Pickling is not supported."},
{NULL}
};

static PyTypeObject IGEContextType = {
    PyVarObject_HEAD_INIT(NULL, 0)
    .tp_name = "tgcrypto.IGEContext",
    .tp_doc = "Reusable AES-256-IGE context.",
    .tp_basicsize = sizeof(IGEContextObject),
    .tp_flags = Py_TPFLAGS_DEFAULT,
    .tp_methods = ige_context_methods,
    .tp_repr = (reprfunc) ige_context_repr,
    .tp_init = (initproc) ige_context_init,
    .tp_new = ige_context_new,
    .tp_dealloc = (destructor) ige_context_dealloc,
};

typedef struct {
    PyObject_HEAD
    tgcrypto_aes_context aes;
    uint8_t iv[16];
    uint8_t decrypt;
    uint8_t initialized;
    PyThread_type_lock lock;
} CBCContextObject;

static PyObject *cbc_context_new(PyTypeObject *type, PyObject *args, PyObject *kwargs) {
    CBCContextObject *self = (CBCContextObject *) type->tp_alloc(type, 0);

    (void) args;
    (void) kwargs;

    if (self == NULL)
        return NULL;

    if (ensure_context_lock(&self->lock) < 0) {
        Py_DECREF(self);
        return NULL;
    }

    return (PyObject *) self;
}

static int cbc_context_init(CBCContextObject *self, PyObject *args, PyObject *kwargs) {
    Py_buffer key, iv;
    uint8_t key_copy[32], iv_copy[16];
    int decrypt = 0;
    static char *keywords[] = {"key", "iv", "decrypt", NULL};

    if (!PyArg_ParseTupleAndKeywords(args, kwargs, "y*y*|p:CBCContext",
                                     keywords, &key, &iv, &decrypt))
        return -1;

    if (key.len != 32) {
        PyBuffer_Release(&key);
        PyBuffer_Release(&iv);
        PyErr_SetString(PyExc_ValueError, "Key size must be exactly 32 bytes");
        return -1;
    }

    if (iv.len != 16) {
        PyBuffer_Release(&key);
        PyBuffer_Release(&iv);
        PyErr_SetString(PyExc_ValueError, "IV size must be exactly 16 bytes");
        return -1;
    }

    memcpy(key_copy, key.buf, sizeof(key_copy));
    memcpy(iv_copy, iv.buf, sizeof(iv_copy));
    PyBuffer_Release(&key);
    PyBuffer_Release(&iv);

    if (ensure_context_lock(&self->lock) < 0) {
        tgcrypto_wipe(key_copy, sizeof(key_copy));
        tgcrypto_wipe(iv_copy, sizeof(iv_copy));
        return -1;
    }

    context_lock_acquire(self->lock);
    self->initialized = 0;
    tgcrypto_aes_context_wipe(&self->aes);
    tgcrypto_wipe(self->iv, sizeof(self->iv));
    tgcrypto_aes_context_init(&self->aes, key_copy, (uint8_t) decrypt);
    memcpy(self->iv, iv_copy, sizeof(self->iv));
    self->decrypt = (uint8_t) decrypt;
    self->initialized = 1;
    PyThread_release_lock(self->lock);

    tgcrypto_wipe(key_copy, sizeof(key_copy));
    tgcrypto_wipe(iv_copy, sizeof(iv_copy));
    return 0;
}

static void cbc_context_dealloc(CBCContextObject *self) {
    tgcrypto_aes_context_wipe(&self->aes);
    tgcrypto_wipe(self->iv, sizeof(self->iv));

    if (self->lock != NULL) {
        PyThread_type_lock lock = self->lock;
        self->lock = NULL;
        PyThread_free_lock(lock);
    }

    Py_TYPE(self)->tp_free((PyObject *) self);
}

static PyObject *cbc_context_update(CBCContextObject *self, PyObject *const *args, Py_ssize_t nargs) {
    Py_buffer data;
    PyObject *out;
    size_t n;

    if (nargs != 1)
        return update_arg_count_error(nargs);

    if (context_update_args(args[0], AES_BLOCK_SIZE, &data, &out, &n) < 0)
        return NULL;

    if (self->lock == NULL) {
        PyBuffer_Release(&data);
        Py_DECREF(out);
        PyErr_SetString(PyExc_RuntimeError, "context is not initialized");
        return NULL;
    }

    context_lock_acquire(self->lock);

    if (!self->initialized) {
        PyThread_release_lock(self->lock);
        PyBuffer_Release(&data);
        Py_DECREF(out);
        PyErr_SetString(PyExc_RuntimeError, "context is not initialized");
        return NULL;
    }

    uint8_t *outbuf = (uint8_t *) PyBytes_AS_STRING(out);
    const int immutable = PyBytes_Check(data.obj);

    if (n < TGCRYPTO_GIL_THRESHOLD || immutable) {
        const uint8_t *input = (const uint8_t *) data.buf;
        if (n >= TGCRYPTO_GIL_THRESHOLD) {
            Py_BEGIN_ALLOW_THREADS
                cbc256_ctx(input, outbuf, n,
                           &self->aes, self->iv, (uint8_t) !self->decrypt);
            Py_END_ALLOW_THREADS
        } else {
            cbc256_ctx(input, outbuf, n,
                       &self->aes, self->iv, (uint8_t) !self->decrypt);
        }
    } else if (n <= TGCRYPTO_SNAPSHOT_MAX) {
        uint8_t *snapshot = PyMem_Malloc(n);

        if (snapshot == NULL) {
            PyThread_release_lock(self->lock);
            PyBuffer_Release(&data);
            Py_DECREF(out);
            return PyErr_NoMemory();
        }

        memcpy(snapshot, (const uint8_t *) data.buf, n);
        Py_BEGIN_ALLOW_THREADS
            cbc256_ctx(snapshot, outbuf, n,
                       &self->aes, self->iv, (uint8_t) !self->decrypt);
        Py_END_ALLOW_THREADS
        tgcrypto_wipe(snapshot, n);
        PyMem_Free(snapshot);
    } else {
        /* >64 MiB mutable: hold GIL to avoid torn reads. */
        cbc256_ctx((const uint8_t *) data.buf, outbuf, n,
                   &self->aes, self->iv, (uint8_t) !self->decrypt);
    }

    PyThread_release_lock(self->lock);
    PyBuffer_Release(&data);
    return out;
}

static PyObject *cbc_context_repr(CBCContextObject *self) {
    return PyUnicode_FromFormat("CBCContext(initialized=%s)",
                                self->initialized ? "True" : "False");
}

static PyObject *cbc_context_reduce(CBCContextObject *self) {
    (void) self;
    PyErr_SetString(PyExc_TypeError, "CBCContext cannot be pickled");
    return NULL;
}

static PyMethodDef cbc_context_methods[] = {
    {"update", (PyCFunction) cbc_context_update, METH_FASTCALL,
     "update(data, /) -> bytes\n--\n\nEncrypt or decrypt the next block-aligned data chunk."},
        {"__reduce__", (PyCFunction) cbc_context_reduce, METH_NOARGS,
     "Pickling is not supported."},
    {"__getstate__", (PyCFunction) cbc_context_reduce, METH_NOARGS,
     "Pickling is not supported."},
{NULL}
};

static PyTypeObject CBCContextType = {
    PyVarObject_HEAD_INIT(NULL, 0)
    .tp_name = "tgcrypto.CBCContext",
    .tp_doc = "Reusable AES-256-CBC context.",
    .tp_basicsize = sizeof(CBCContextObject),
    .tp_flags = Py_TPFLAGS_DEFAULT,
    .tp_methods = cbc_context_methods,
    .tp_repr = (reprfunc) cbc_context_repr,
    .tp_init = (initproc) cbc_context_init,
    .tp_new = cbc_context_new,
    .tp_dealloc = (destructor) cbc_context_dealloc,
};

PyDoc_STRVAR(
    ige256_encrypt_docs,
    "ige256_encrypt(data, key, iv, /)\n"
    "--\n\n"
    "AES-256-IGE Encryption"
);

PyDoc_STRVAR(
    ige256_decrypt_docs,
    "ige256_decrypt(data, key, iv, /)\n"
    "--\n\n"
    "AES-256-IGE Decryption"
);

PyDoc_STRVAR(
    ctr256_encrypt_docs,
    "ctr256_encrypt(data, key, iv, state, /)\n"
    "--\n\n"
    "AES-256-CTR Encryption.\n"
    "``iv`` and ``state`` must be writable buffers (e.g. bytearray):\n"
    "they are updated in place so encryption can be resumed chunk by chunk."
);

PyDoc_STRVAR(
    ctr256_decrypt_docs,
    "ctr256_decrypt(data, key, iv, state, /)\n"
    "--\n\n"
    "AES-256-CTR Decryption.\n"
    "``iv`` and ``state`` must be writable buffers (e.g. bytearray):\n"
    "they are updated in place so decryption can be resumed chunk by chunk."
);

PyDoc_STRVAR(
    cbc256_encrypt_docs,
    "cbc256_encrypt(data, key, iv, /)\n"
    "--\n\n"
    "AES-256-CBC Encryption.\n"
    "``iv`` must be a writable buffer (e.g. bytearray):\n"
    "it is updated in place to the last ciphertext block."
);

PyDoc_STRVAR(
    cbc256_decrypt_docs,
    "cbc256_decrypt(data, key, iv, /)\n"
    "--\n\n"
    "AES-256-CBC Decryption.\n"
    "``iv`` must be a writable buffer (e.g. bytearray):\n"
    "it is updated in place to the last ciphertext block."
);

static PyMethodDef methods[] = {
    {"ige256_encrypt", (PyCFunction) ige256_encrypt, METH_FASTCALL, ige256_encrypt_docs},
    {"ige256_decrypt", (PyCFunction) ige256_decrypt, METH_FASTCALL, ige256_decrypt_docs},
    {"ctr256_encrypt", (PyCFunction) ctr256_encrypt, METH_FASTCALL, ctr256_encrypt_docs},
    {"ctr256_decrypt", (PyCFunction) ctr256_decrypt, METH_FASTCALL, ctr256_decrypt_docs},
    {"cbc256_encrypt", (PyCFunction) cbc256_encrypt, METH_FASTCALL, cbc256_encrypt_docs},
    {"cbc256_decrypt", (PyCFunction) cbc256_decrypt, METH_FASTCALL, cbc256_decrypt_docs},
    {"hardware_aes_available", (PyCFunction) hardware_aes_available, METH_NOARGS,
     "hardware_aes_available() -> bool\n--\n\n"
     "True if a hardware AES backend (AES-NI or NEON) is active on this CPU."},
    {NULL}
};

static struct PyModuleDef module = {
    PyModuleDef_HEAD_INIT,
    "tgcrypto",
    DESCRIPTION,
    -1,
    methods
};

PyMODINIT_FUNC PyInit_tgcrypto(void) {
    PyObject *m = PyModule_Create(&module);

    if (m == NULL)
        return NULL;

#if PY_VERSION_HEX >= 0x030D0000 && defined(Py_GIL_DISABLED)
    /* Contexts serialize with their own lock; one-shot state is local. */
    if (PyUnstable_Module_SetGIL(m, Py_MOD_GIL_NOT_USED) < 0) {
        Py_DECREF(m);
        return NULL;
    }
#endif

    if (PyModule_AddStringConstant(m, "__version__", TGCRYPTO_VERSION) < 0) {
        Py_DECREF(m);
        return NULL;
    }

    if (PyType_Ready(&CTRContextType) < 0) {
        Py_DECREF(m);
        return NULL;
    }

    if (PyType_Ready(&IGEContextType) < 0 || PyType_Ready(&CBCContextType) < 0) {
        Py_DECREF(m);
        return NULL;
    }

    Py_INCREF(&CTRContextType);
    if (PyModule_AddObject(m, "CTRContext", (PyObject *) &CTRContextType) < 0) {
        Py_DECREF(&CTRContextType);
        Py_DECREF(m);
        return NULL;
    }

    Py_INCREF(&IGEContextType);
    if (PyModule_AddObject(m, "IGEContext", (PyObject *) &IGEContextType) < 0) {
        Py_DECREF(&IGEContextType);
        Py_DECREF(m);
        return NULL;
    }

    Py_INCREF(&CBCContextType);
    if (PyModule_AddObject(m, "CBCContext", (PyObject *) &CBCContextType) < 0) {
        Py_DECREF(&CBCContextType);
        Py_DECREF(m);
        return NULL;
    }

    return m;
}
