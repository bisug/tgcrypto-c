"""Benchmarks: one-shot vs context cost, and thread scaling.

Methodology (kept deliberately plain):

- Buffers are preallocated per caller/worker. No allocation happens inside
  any timed call, for either API style.
- Streaming state evolves across calls (CTR counter, CBC/IGE chaining).
  Sizes are multiples of 16 bytes, so an initial CTR state (0 or 7) is the
  same at the start of every call. Per-call work is identical each round.
- Best of --repeat runs is reported. Thread timing starts after a barrier
  releases all workers, so thread creation is excluded.
- Sizes below 8 KiB do not release the GIL; thread scaling there reflects
  serialization, not AES throughput.
"""

import argparse
import os
import sys
import threading
import time
import timeit

import tgcrypto

KEY = bytes(range(32))
IV16, IV32 = bytes(16), bytes(32)
MODES = ("CTR", "CTR-state7", "IGE", "CBC")
COMPARE_SIZES = (16, 1024, 1024 * 1024)
GIL_THRESHOLD = 8192


def make_oneshot(mode, data):
    """One-shot call with caller-owned buffers allocated once, here."""
    if mode == "CTR":
        iv, state = bytearray(16), bytearray(1)
        return lambda: tgcrypto.ctr256_encrypt(data, KEY, iv, state)
    if mode == "CTR-state7":
        iv, state = bytearray(16), bytearray([7])
        return lambda: tgcrypto.ctr256_encrypt(data, KEY, iv, state)
    if mode == "IGE":
        return lambda: tgcrypto.ige256_encrypt(data, KEY, IV32)
    if mode == "CBC":
        iv = bytearray(16)
        return lambda: tgcrypto.cbc256_encrypt(data, KEY, iv)
    raise ValueError(f"unknown mode: {mode}")


def make_context(mode, data):
    """Reusable-context call; context created once, outside timing."""
    if mode == "CTR":
        ctx = tgcrypto.CTRContext(KEY, IV16)
    elif mode == "CTR-state7":
        ctx = tgcrypto.CTRContext(KEY, IV16, 7)
    elif mode == "IGE":
        ctx = tgcrypto.IGEContext(KEY, IV32)
    elif mode == "CBC":
        ctx = tgcrypto.CBCContext(KEY, IV16)
    else:
        raise ValueError(f"unknown mode: {mode}")
    return lambda: ctx.update(data)


def calls_for(size):
    if size <= 16:
        return 10_000
    if size <= 1024:
        return 1_000
    return 10


def bench_compare(sizes, modes, repeat):
    print(f"# tgcrypto {tgcrypto.__version__}: one-shot vs context (best of {repeat})")
    print("mode,size,oneshot_ns,context_ns,context_speedup,oneshot_mb_s,context_mb_s")
    for size in sizes:
        data = os.urandom(size)
        number = calls_for(size)
        for mode in modes:
            oneshot, context = make_oneshot(mode, data), make_context(mode, data)
            oneshot()  # warm-up: caches, pages, branch predictors
            context()
            oneshot_ns = min(
                timeit.repeat(oneshot, number=number, repeat=repeat)
            ) / number * 1e9
            context_ns = min(
                timeit.repeat(context, number=number, repeat=repeat)
            ) / number * 1e9
            print(
                f"{mode},{size},{oneshot_ns:.1f},{context_ns:.1f},"
                f"{oneshot_ns / context_ns:.2f},"
                f"{size * 1000 / oneshot_ns:.1f},{size * 1000 / context_ns:.1f}"
            )


def run_threaded(make_call, threads, rounds):
    """Run worker callables behind a barrier; time only the released work."""
    barrier = threading.Barrier(threads + 1)

    def worker():
        call = make_call()
        barrier.wait()
        for _ in range(rounds):
            call()

    workers = [threading.Thread(target=worker) for _ in range(threads)]
    for thread in workers:
        thread.start()
    barrier.wait()
    begin = time.perf_counter()
    for thread in workers:
        thread.join()
    return time.perf_counter() - begin


def bench_threads(sizes, modes, thread_counts, repeat):
    print(f"# tgcrypto {tgcrypto.__version__}, {os.cpu_count()} CPUs (best of {repeat})")
    print("mode,size,threads,throughput_mb_s,speedup_vs_1_thread")
    counts = list(dict.fromkeys(thread_counts))
    for size in sizes:
        if size < GIL_THRESHOLD:
            print(
                f"# warning: size {size} < {GIL_THRESHOLD} does not release"
                " the GIL; expect no thread scaling",
                file=sys.stderr,
            )
        data = os.urandom(size)
        rounds = max(1, (16 * 1024 * 1024) // size)
        for mode in modes:

            def throughput(threads, mode=mode, data=data, rounds=rounds, size=size):
                best = min(
                    run_threaded(
                        lambda mode=mode, data=data: make_oneshot(mode, data),
                        threads,
                        rounds,
                    )
                    for _ in range(repeat)
                )
                return threads * rounds * size / best / 1e6

            single = throughput(1)
            for threads in counts:
                rate = single if threads == 1 else throughput(threads)
                print(f"{mode},{size},{threads},{rate:.1f},{rate / single:.2f}")


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument(
        "--bench", choices=("compare", "threads", "all"), default="all",
        help="which benchmark to run (default: all)",
    )
    parser.add_argument("--repeat", type=int, default=5)
    parser.add_argument(
        "--sizes", nargs="+", type=int, default=None,
        help="buffer sizes in bytes, multiples of 16 "
        "(compare default: 16 1024 1048576; threads default: 65536 1048576)",
    )
    parser.add_argument("--modes", nargs="+", default=list(MODES), choices=MODES)
    parser.add_argument(
        "--threads", nargs="+", type=int, default=[1, 2, (os.cpu_count() or 1)],
        help="thread counts for the scaling benchmark; speedup is always vs 1",
    )
    args = parser.parse_args()

    if any(size % 16 for size in args.sizes or ()):
        parser.error("--sizes must be multiples of 16 (IGE/CBC block size)")

    if args.bench in ("compare", "all"):
        bench_compare(args.sizes or list(COMPARE_SIZES), args.modes, args.repeat)
    if args.bench in ("threads", "all"):
        bench_threads(
            args.sizes or [64 * 1024, 1024 * 1024],
            args.modes,
            args.threads,
            args.repeat,
        )


if __name__ == "__main__":
    main()
