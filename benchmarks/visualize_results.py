
import json
from pathlib import Path

import matplotlib.pyplot as plt


PROJECT_ROOT = Path(__file__).resolve().parent.parent
RESULTS_FILE = PROJECT_ROOT / "benchmark_results" / "benchmark_results.json"
PLOTS_DIR = PROJECT_ROOT / "benchmark_results" / "plots"


def load_results():
    with RESULTS_FILE.open("r", encoding="utf-8") as file:
        return json.load(file)


def save_plot(filename):
    plt.tight_layout()
    plt.savefig(PLOTS_DIR / filename, dpi=300)
    plt.close()


def plot_key_generation(data):
    keygen = data["key_generation"]

    algorithms = ["X25519", "RSA-3072"]
    times = [
        keygen["x25519"]["median_seconds"] * 1000,
        keygen["rsa_3072"]["median_seconds"] * 1000,
    ]

    plt.figure(figsize=(8, 5))
    plt.bar(algorithms, times)
    plt.title("Key Generation Performance")
    plt.ylabel("Median execution time (ms)")
    plt.xlabel("Algorithm")
    plt.grid(axis="y", alpha=0.3)

    save_plot("key_generation.png")


def plot_operation(data, operation, title, filename):
    results = data["message_size_results"]

    sizes = [
        result["message_size_bytes"] / (1024 ** 2)
        for result in results
    ]

    x25519_times = [
        result["measurements"]["x25519"][operation]["median_seconds"] * 1000
        for result in results
    ]

    rsa_times = [
        result["measurements"]["rsa_3072"][operation]["median_seconds"] * 1000
        for result in results
    ]

    labels = [
        "1 KiB",
        "100 KiB",
        "1 MiB",
        "10 MiB",
    ]

    positions = range(len(sizes))

    plt.figure(figsize=(9, 5))

    plt.plot(positions, x25519_times, marker="o", label="X25519")
    plt.plot(positions, rsa_times, marker="o", label="RSA-3072")

    plt.xticks(positions, labels)
    plt.title(title)
    plt.xlabel("Message size")
    plt.ylabel("Median execution time (ms)")
    plt.legend()
    plt.grid(alpha=0.3)

    save_plot(filename)


def main():
    PLOTS_DIR.mkdir(parents=True, exist_ok=True)

    data = load_results()

    plot_key_generation(data)

    plot_operation(
        data,
        "encryption",
        "Encryption Performance",
        "encryption_time.png",
    )

    plot_operation(
        data,
        "decryption",
        "Decryption Performance",
        "decryption_time.png",
    )

    plot_operation(
        data,
        "round_trip",
        "Round-Trip Performance",
        "round_trip_time.png",
    )

    print(f"Charts saved in: {PLOTS_DIR}")


if __name__ == "__main__":
    main()
