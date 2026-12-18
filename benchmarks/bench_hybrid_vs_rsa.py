
import json
import statistics
import timeit

from pathlib import Path
from datetime import datetime, timezone

from src.hybrid_crypto.kem_x25519 import (
    generate_keypair as generate_x25519_keypair,
)
from src.hybrid_crypto.hybrid_cipher import (
    encrypt_for_recipient as x25519_encrypt,
    decrypt_from_sender as x25519_decrypt,
)
from src.hybrid_crypto.rsa_baseline import (
    generate_keypair as generate_rsa_keypair,
    encrypt_for_recipient as rsa_encrypt,
    decrypt_from_sender as rsa_decrypt,
)


def measure_execution(
    function,
    repeats=10,
    warmups=2,
    operations_per_sample=1,
):
    for _ in range(warmups):
        for _ in range(operations_per_sample):
            function()

    samples = []

    for _ in range(repeats):
        elapsed = timeit.timeit(
            function,
            number=operations_per_sample,
        )
        samples.append(elapsed / operations_per_sample)

    return {
        "median_seconds": statistics.median(samples),
        "mean_seconds": statistics.mean(samples),
        "stdev_seconds": (
            statistics.stdev(samples) if len(samples) > 1 else 0
        ),
        "samples": samples,
    }


def benchmark_key_generation(repeats=10, warmups=2):
    return {
        "x25519": measure_execution(
            generate_x25519_keypair,
            repeats,
            warmups,
        ),
        "rsa_3072": measure_execution(
            generate_rsa_keypair,
            repeats,
            warmups,
        ),
    }


def run_benchmark(message_size, repeats=10, warmups=2):
    plaintext = b"A" * message_size

    x25519_private, x25519_public = generate_x25519_keypair()
    rsa_private, rsa_public = generate_rsa_keypair()

    x25519_package = x25519_encrypt(plaintext, x25519_public)
    rsa_package = rsa_encrypt(plaintext, rsa_public)

    def x25519_encrypt_operation():
        x25519_encrypt(plaintext, x25519_public)

    def x25519_decrypt_operation():
        x25519_decrypt(x25519_private, *x25519_package)

    def x25519_round_trip():
        package = x25519_encrypt(plaintext, x25519_public)
        recovered = x25519_decrypt(x25519_private, *package)
        assert recovered == plaintext

    def rsa_encrypt_operation():
        rsa_encrypt(plaintext, rsa_public)

    def rsa_decrypt_operation():
        rsa_decrypt(rsa_private, *rsa_package)

    def rsa_round_trip():
        package = rsa_encrypt(plaintext, rsa_public)
        recovered = rsa_decrypt(rsa_private, *package)
        assert recovered == plaintext

    if message_size <= 100 * 1024:
        operations_per_sample = 100
    elif message_size <= 1024 * 1024:
        operations_per_sample = 20
    elif message_size <= 10 * 1024 * 1024:
        operations_per_sample = 3
    else:
        operations_per_sample = 1

    measurements = {
        "x25519": {
            "encryption": measure_execution(
                x25519_encrypt_operation,
                repeats,
                warmups,
                operations_per_sample,
            ),
            "decryption": measure_execution(
                x25519_decrypt_operation,
                repeats,
                warmups,
                operations_per_sample,
            ),
            "round_trip": measure_execution(
                x25519_round_trip,
                repeats,
                warmups,
                operations_per_sample,
            ),
        },
        "rsa_3072": {
            "encryption": measure_execution(
                rsa_encrypt_operation,
                repeats,
                warmups,
                operations_per_sample,
            ),
            "decryption": measure_execution(
                rsa_decrypt_operation,
                repeats,
                warmups,
                operations_per_sample,
            ),
            "round_trip": measure_execution(
                rsa_round_trip,
                repeats,
                warmups,
                operations_per_sample,
            ),
        },
    }

    message_size_mib = message_size / (1024 * 1024)

    for algorithm in measurements.values():
        encryption_time = algorithm["encryption"]["median_seconds"]
        round_trip_time = algorithm["round_trip"]["median_seconds"]

        algorithm["encryption_throughput_mib_per_second"] = (
            message_size_mib / encryption_time
        )

        algorithm["round_trip_throughput_mib_per_second"] = (
            message_size_mib / round_trip_time
        )

    return {
        "message_size_bytes": message_size,
        "operations_per_sample": operations_per_sample,
        "measurements": measurements,
    }


def run_benchmarks(message_sizes, repeats=10, warmups=2):
    return {
        "configuration": {
            "repeats": repeats,
            "warmups": warmups,
        },
        "key_generation": benchmark_key_generation(repeats, warmups),
        "message_size_results": [
            run_benchmark(size, repeats, warmups)
            for size in message_sizes
        ],
    }


def save_results(results, filename="benchmark_results.json"):
    output_dir = Path("benchmark_results")
    output_dir.mkdir(exist_ok=True)

    results["metadata"] = {
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "benchmark": "X25519 vs RSA-3072",
    }

    output_path = output_dir / filename

    with output_path.open("w", encoding="utf-8") as file:
        json.dump(results, file, indent=4)

    print(f"\nResults saved to: {output_path}")


if __name__ == "__main__":
    sizes = [
        1024,
        100 * 1024,
        1024 * 1024,
        10 * 1024 * 1024,
    ]

    results = run_benchmarks(sizes)

    print(json.dumps(results, indent=4))

    save_results(results)
