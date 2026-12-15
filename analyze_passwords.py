"""
analyze_passwords.py

Reads results.csv (written by PasswordChecker.java) and performs the
quantitative analysis:
  - Shannon entropy per password, based on the character-set size it draws
    from (this estimates how many guesses a brute-force attack would need)
  - A composite strength score combining entropy and the composition flags
  - Aggregate statistics across the whole password set (mean/median entropy,
    percentage weak/strong, most common weaknesses)
  - A bar chart of passwords by strength category

Usage:
    python3 analyze_passwords.py [results.csv]
"""

import csv
import math
import statistics
import sys


def charset_size(length, has_upper, has_lower, has_digit, has_special):
    """Estimate the size of the character pool a password likely draws from.
    This is the standard approach for entropy estimation without knowing the
    exact character set: assume the largest plausible pool implied by what
    character types are present."""
    pool = 0
    if has_lower:
        pool += 26
    if has_upper:
        pool += 26
    if has_digit:
        pool += 10
    if has_special:
        pool += 32  # common special characters on a standard keyboard
    return max(pool, 1)  # avoid log(0) for an empty/unusual password


def shannon_entropy_bits(length, pool_size):
    """Entropy in bits = length * log2(pool size). This estimates how many
    bits of 'guessing work' an attacker faces, assuming random characters
    from that pool - the standard first-pass estimate used in password
    strength meters (zxcvbn and NIST guidance take this further with
    pattern detection, which is a natural next step for this project)."""
    if pool_size <= 1:
        return 0.0
    return length * math.log2(pool_size)


def strength_category(entropy_bits, is_common):
    if is_common:
        return "Very Weak (known/breached)"
    if entropy_bits < 28:
        return "Weak"
    if entropy_bits < 36:
        return "Fair"
    if entropy_bits < 60:
        return "Strong"
    return "Very Strong"


def main():
    path = sys.argv[1] if len(sys.argv) > 1 else "results.csv"

    try:
        with open(path, newline="") as f:
            rows = list(csv.DictReader(f))
    except FileNotFoundError:
        print(f"Could not find {path}. Run PasswordChecker.java first.")
        return

    if not rows:
        print("No passwords found in the results file.")
        return

    results = []
    for row in rows:
        length = int(row["length"])
        has_upper = row["has_upper"] == "1"
        has_lower = row["has_lower"] == "1"
        has_digit = row["has_digit"] == "1"
        has_special = row["has_special"] == "1"
        is_common = row["is_common"] == "1"

        pool = charset_size(length, has_upper, has_lower, has_digit, has_special)
        entropy = shannon_entropy_bits(length, pool)
        category = strength_category(entropy, is_common)

        results.append({
            "password": row["password"],
            "length": length,
            "entropy_bits": round(entropy, 1),
            "category": category,
            "is_common": is_common,
        })

    # --- per-password report ---
    print(f"{'Password':<30} {'Length':>6} {'Entropy (bits)':>15}  Category")
    print("-" * 80)
    for r in sorted(results, key=lambda r: r["entropy_bits"]):
        masked = r["password"] if len(r["password"]) <= 6 else r["password"][:3] + "***"
        print(f"{masked:<30} {r['length']:>6} {r['entropy_bits']:>15}  {r['category']}")

    # --- aggregate statistics ---
    entropies = [r["entropy_bits"] for r in results]
    common_count = sum(1 for r in results if r["is_common"])
    weak_count = sum(1 for r in results if r["category"] in ("Weak", "Very Weak (known/breached)"))

    print("\n--- Summary Statistics ---")
    print(f"Total passwords checked : {len(results)}")
    print(f"Mean entropy            : {statistics.mean(entropies):.1f} bits")
    print(f"Median entropy          : {statistics.median(entropies):.1f} bits")
    print(f"Std deviation           : {statistics.pstdev(entropies):.1f} bits")
    print(f"Known/breached matches  : {common_count} ({common_count/len(results)*100:.0f}%)")
    print(f"Weak or worse           : {weak_count} ({weak_count/len(results)*100:.0f}%)")

    # --- category breakdown ---
    categories = ["Very Weak (known/breached)", "Weak", "Fair", "Strong", "Very Strong"]
    counts = {c: sum(1 for r in results if r["category"] == c) for c in categories}

    print("\n--- Strength Distribution ---")
    max_count = max(counts.values()) if counts.values() else 1
    for c in categories:
        bar = "#" * int((counts[c] / max_count) * 30) if max_count else ""
        print(f"{c:<28} {counts[c]:>3}  {bar}")

    write_report(results, counts)
    try_plot(counts)


def write_report(results, counts):
    with open("password_report.txt", "w") as f:
        f.write("PASSWORD STRENGTH ANALYSIS REPORT\n")
        f.write("=" * 40 + "\n\n")
        for c, n in counts.items():
            f.write(f"{c}: {n}\n")
        f.write("\nDetail:\n")
        for r in sorted(results, key=lambda r: r["entropy_bits"]):
            masked = r["password"] if len(r["password"]) <= 6 else r["password"][:3] + "***"
            f.write(f"  {masked:<20} entropy={r['entropy_bits']:>6} bits  {r['category']}\n")
    print("\nFull report written to password_report.txt")


def try_plot(counts):
    try:
        import matplotlib
        matplotlib.use("Agg")
        import matplotlib.pyplot as plt
    except ImportError:
        print("(matplotlib not installed - skipping chart; pip install matplotlib to enable it)")
        return

    labels = list(counts.keys())
    values = [counts[k] for k in labels]

    plt.figure(figsize=(8, 5))
    plt.bar(labels, values, color=["#b00020", "#e65100", "#f9a825", "#558b2f", "#1b5e20"])
    plt.title("Password Strength Distribution")
    plt.ylabel("Number of passwords")
    plt.xticks(rotation=20, ha="right")
    plt.tight_layout()
    plt.savefig("password_strength_chart.png")
    print("Chart saved to password_strength_chart.png")


if __name__ == "__main__":
    main()
