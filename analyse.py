"""Build the report tables and plots from a raw.csv produced by my_project.py.

Usage:
    python analyse.py results/run-1 [label]

Reads <dir>/raw.csv (never modifies it) and writes into <dir>:
    table_kem.md / .csv, table_signature.md / .csv, table_aead.md / .csv
    plot_kem.png, plot_signature.png, plot_aead.png

Statistics exclude run 0 (the warm-up). Median via statistics.median;
IQR = Q3 - Q1 with statistics.quantiles(data, n=4). Times are in milliseconds,
rounded to three significant figures.
"""

import csv
import os
import statistics
import sys
from collections import defaultdict

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402

KEM_ALGS = ["RSA-OAEP-3072", "RSA-OAEP-7680", "ECDH-P-256", "ECDH-P-384", "ECDH-P-521",
            "X25519", "ML-KEM-768", "ML-KEM-1024"]
SIG_ALGS = ["RSA-PSS-3072", "RSA-PSS-7680", "ECDSA-P-256", "ECDSA-P-384", "ECDSA-P-521",
            "Ed25519", "ML-DSA-44", "ML-DSA-65", "ML-DSA-87"]
AEAD_ALGS = ["AES-128-GCM", "AES-256-GCM", "ChaCha20-Poly1305", "AES-256-GCM-SIV"]
AEAD_LENGTHS = [64, 1024, 16384, 1048576]

COLOURS = ["#4C72B0", "#DD8452", "#55A868", "#C44E52"]


def sig3(x):
    """Format a number to three significant figures without scientific notation."""
    if x == 0:
        return "0"
    exponent = int(f"{x:.2e}".split("e")[1])  # exponent after rounding to 3 s.f.
    digits = 2 - exponent
    return f"{round(x, digits):.{max(digits, 0)}f}"


def load(path):
    runs = defaultdict(list)
    with open(path, newline="") as f:
        for row in csv.DictReader(f):
            if int(row["run"]) == 0:
                continue  # warm-up
            key = (row["part"], row["algorithm"], row["operation"], int(row["message_bytes"]))
            runs[key].append(int(row["nanoseconds"]) / 1e6)  # ms
    stats = {}
    for key, values in runs.items():
        q1, _, q3 = statistics.quantiles(values, n=4)
        stats[key] = (statistics.median(values), q3 - q1, len(values))
    return stats


def write_tables(outdir, name, header_ops, rows, first_cols):
    """rows: list of (first_col_values, [(median, iqr) per op])."""
    md = os.path.join(outdir, f"table_{name}.md")
    cs = os.path.join(outdir, f"table_{name}.csv")
    with open(md, "w") as f:
        head = first_cols + [f"{op} {s}" for op in header_ops for s in ("median (ms)", "IQR (ms)")]
        f.write("| " + " | ".join(head) + " |\n")
        f.write("|" + "|".join(["---"] * len(head)) + "|\n")
        for firsts, vals in rows:
            cells = list(firsts) + [sig3(v) for m_i in vals for v in m_i]
            f.write("| " + " | ".join(cells) + " |\n")
    with open(cs, "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(first_cols + [f"{op}_{s}_ms" for op in header_ops for s in ("median", "iqr")])
        for firsts, vals in rows:
            w.writerow(list(firsts) + [sig3(v) for m_i in vals for v in m_i])


def grouped_bar(outdir, name, stats, part, algs, ops, title):
    fig, ax = plt.subplots(figsize=(11, 5.5))
    width = 0.8 / len(ops)
    xs = range(len(algs))
    for i, op in enumerate(ops):
        heights = [stats[(part, a, op, 0)][0] for a in algs]
        ax.bar([x + (i - (len(ops) - 1) / 2) * width for x in xs], heights, width,
               label=op, color=COLOURS[i])
    ax.set_yscale("log")
    ax.set_xticks(list(xs))
    ax.set_xticklabels(algs, rotation=25, ha="right")
    ax.set_xlabel("Algorithm")
    ax.set_ylabel("Median time (ms, log scale)")
    ax.set_title(title)
    ax.legend()
    ax.grid(axis="y", which="major", alpha=0.4)
    fig.tight_layout()
    fig.savefig(os.path.join(outdir, f"plot_{name}.png"), dpi=200)
    plt.close(fig)


def aead_plot(outdir, stats, title):
    fig, ax = plt.subplots(figsize=(8, 5.5))
    for i, alg in enumerate(AEAD_ALGS):
        ys = [stats[("aead", alg, "encrypt", n)][0] for n in AEAD_LENGTHS]
        ax.plot(AEAD_LENGTHS, ys, marker="o", label=alg, color=COLOURS[i])
    ax.set_xscale("log")
    ax.set_yscale("log")
    ax.set_xticks(AEAD_LENGTHS)
    ax.set_xticklabels(["64 B", "1 KiB", "16 KiB", "1 MiB"])
    ax.set_xlabel("Message length (bytes, log scale)")
    ax.set_ylabel("Median encrypt time (ms, log scale)")
    ax.set_title(title)
    ax.legend()
    ax.grid(which="major", alpha=0.4)
    fig.tight_layout()
    fig.savefig(os.path.join(outdir, "plot_aead.png"), dpi=200)
    plt.close(fig)


def main():
    if len(sys.argv) not in (2, 3):
        sys.exit("usage: python analyse.py <results-dir> [environment label]")
    outdir = sys.argv[1]
    label = sys.argv[2] if len(sys.argv) == 3 else os.path.basename(os.path.normpath(outdir))
    stats = load(os.path.join(outdir, "raw.csv"))

    kem_ops = ["keygen", "encapsulate", "decapsulate"]
    write_tables(outdir, "kem", kem_ops,
                 [((a,), [stats[("kem", a, op, 0)][:2] for op in kem_ops]) for a in KEM_ALGS],
                 ["Algorithm"])
    grouped_bar(outdir, "kem", stats, "kem", KEM_ALGS, kem_ops,
                f"Key establishment: median times ({label})")

    sig_ops = ["keygen", "sign", "verify"]
    write_tables(outdir, "signature", sig_ops,
                 [((a,), [stats[("signature", a, op, 0)][:2] for op in sig_ops]) for a in SIG_ALGS],
                 ["Algorithm"])
    grouped_bar(outdir, "signature", stats, "signature", SIG_ALGS, sig_ops,
                f"Digital signatures: median times ({label})")

    aead_ops = ["encrypt", "decrypt"]
    write_tables(outdir, "aead", aead_ops,
                 [((a, str(n)), [stats[("aead", a, op, n)][:2] for op in aead_ops])
                  for a in AEAD_ALGS for n in AEAD_LENGTHS],
                 ["Algorithm", "Message (B)"])
    aead_plot(outdir, stats, f"Authenticated encryption: median encrypt time ({label})")

    # Sanity check on run counts.
    for (part, alg, op, n), (_, _, count) in sorted(stats.items()):
        expected = 20 if (op == "keygen" and alg.startswith("RSA")) else 100
        if count != expected:
            print(f"WARNING: {part} {alg} {op} {n}: {count} runs, expected {expected}")
    print(f"Wrote tables and plots to {outdir}")


if __name__ == "__main__":
    main()
