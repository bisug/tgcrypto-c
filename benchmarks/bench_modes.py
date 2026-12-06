"""Compare one-shot functions with reusable contexts.

Prints nanoseconds per call and the context speedup for each mode and size.
CTR-state7 starts at a nonzero counter offset to exercise the streaming path.
"""

import argparse
import timeit

import tgcrypto


SIZES = (16, 1024, 1024 * 1024)


def calls_for(size):
    if size == 16:
        return 10_000
    if size == 1024:
        return 1_000
    return 10


def measure(function, number, repeat):
    elapsed = min(timeit.repeat(function, number=number, repeat=repeat))
    return elapsed / number * 1e9


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--repeat", type=int, default=5)
    args = parser.parse_args()

    key = bytes(range(32))
    print(f"tgcrypto {tgcrypto.__version__}")
    print("mode,size,oneshot_ns,context_ns,context_speedup")

    for size in SIZES:
        data = bytes(size)
        number = calls_for(size)
        cases = (
            (
                "CTR",
                lambda data=data: tgcrypto.ctr256_encrypt(
                    data, key, bytearray(16), bytearray(1)
                ),
                tgcrypto.CTRContext(key, bytes(16)),
            ),
            (
                "CTR-state7",
                lambda data=data: tgcrypto.ctr256_encrypt(
                    data, key, bytearray(16), bytearray([7])
                ),
                tgcrypto.CTRContext(key, bytes(16), 7),
            ),
            (
                "IGE",
                lambda data=data: tgcrypto.ige256_encrypt(data, key, bytes(32)),
                tgcrypto.IGEContext(key, bytes(32)),
            ),
            (
                "CBC",
                lambda data=data: tgcrypto.cbc256_encrypt(data, key, bytearray(16)),
                tgcrypto.CBCContext(key, bytes(16)),
            ),
        )

        for name, oneshot, context in cases:
            oneshot_ns = measure(oneshot, number, args.repeat)
            context_ns = measure(
                lambda context=context, data=data: context.update(data),
                number,
                args.repeat,
            )
            print(
                f"{name},{size},{oneshot_ns:.1f},{context_ns:.1f},"
                f"{oneshot_ns / context_ns:.2f}"
            )


if __name__ == "__main__":
    main()
