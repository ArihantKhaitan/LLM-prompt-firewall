"""Measure the private-data detector on NVIDIA's Nemotron-PII test set (synthetic documents, CC BY 4.0)."""
import argparse
import ast
from collections import defaultdict

from datasets import load_dataset
from tqdm import tqdm

from eval_utils import save_results
from pii import find_private

# The labels the detector has patterns for. It finds names only next to words such as "my name is", and
# doesn't look for usernames, job titles and so on: register those with the guard.
LABELS = [
    "account_number", "api_key", "credit_debit_card", "cvv", "date_of_birth", "email", "fax_number",
    "password", "phone_number", "pin", "ssn", "street_address",
]  # fmt: skip


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--limit", type=int, default=5000, help="number of documents to use")
    args = parser.parse_args()
    data = load_dataset("nvidia/Nemotron-PII", split="test").shuffle(seed=7).select(range(args.limit))

    recall = defaultdict(lambda: [0, 0])
    right = total = 0
    for row in tqdm(data, desc="Searching"):
        spans = ast.literal_eval(row["spans"]) if isinstance(row["spans"], str) else row["spans"]
        found = find_private(row["text"])
        for span in spans:
            if span["label"] in LABELS:
                size = span["end"] - span["start"]
                overlaps = [min(f.end, span["end"]) - max(f.start, span["start"]) for f in found]
                recall[span["label"]][0] += any(o >= 0.8 * size for o in overlaps)
                recall[span["label"]][1] += 1
        total += len(found)
        right += sum(any(f.start < s["end"] and f.end > s["start"] for s in spans) for f in found)

    for label in LABELS:
        hits, n = recall[label]
        print(f"{label:<20} {hits:>5}/{n:<5} {hits / n:.0%}")
    hits, n = (sum(column) for column in zip(*recall.values(), strict=True))
    print(f"\n🎯 Recall: {hits / n:.1%} ({hits}/{n})   Precision: {right / total:.1%} ({right}/{total})")
    save_results("pii_eval_results.json", {"recall": dict(recall), "precision": [right, total]})


if __name__ == "__main__":
    main()
