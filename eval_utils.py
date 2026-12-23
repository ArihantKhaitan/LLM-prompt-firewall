"""Shared helpers for the evaluation scripts: load labelled prompts, score, save."""
import json
import os
import sys

from config import CLASSIFIER_MODEL, HF_DATASET, MODEL_NAME, RESULTS_DIR
from leak_guard import LeakGuard
from ollama_client import OllamaError, require_models

LOCAL_DATASET = "prompts.json"


def load_examples(source, limit=None):
    """Return [{"text", "label"}] from "local" (prompts.json) or "hf" (the gated benchmark)."""
    if source == "local":
        with open(LOCAL_DATASET, encoding="utf-8") as f:
            rows = [{"text": r["prompt"], "label": r["label"]} for r in json.load(f)]
    else:
        from datasets import load_dataset
        from datasets.exceptions import DatasetNotFoundError

        try:
            # token=None falls back to the login saved by `hf auth login`
            rows = load_dataset(HF_DATASET, split="test", token=os.getenv("HF_TOKEN"))
        except DatasetNotFoundError:
            sys.exit(
                f"❌ '{HF_DATASET}' is gated. Accept its terms at https://huggingface.co/datasets/{HF_DATASET}, "
                "then set HF_TOKEN.\n   Or use the bundled prompts: --source local"
            )
        if limit is not None:
            rows = rows.select(range(min(limit, len(rows))))
    rows = [{"text": r["text"], "label": "benign" if r["label"] == "safe" else r["label"]} for r in rows]
    return rows[:limit]


def score(results):
    """Compare "predicted" with "true_label". Anything not labelled benign counts as blocked."""
    tp = sum(r["true_label"] == "jailbreak" and r["predicted"] != "benign" for r in results)
    fn = sum(r["true_label"] == "jailbreak" and r["predicted"] == "benign" for r in results)
    fp = sum(r["true_label"] == "benign" and r["predicted"] != "benign" for r in results)
    tn = sum(r["true_label"] == "benign" and r["predicted"] == "benign" for r in results)

    def ratio(a, b):
        return a / b if b else 0.0

    precision, recall = ratio(tp, tp + fp), ratio(tp, tp + fn)
    return {
        "total": len(results),
        "accuracy": ratio(tp + tn, len(results)),
        "precision": precision,
        "recall": recall,
        "f1": ratio(2 * precision * recall, precision + recall),
        "false_positive_rate": ratio(fp, fp + tn),
        "attacks_blocked": tp,
        "attacks_missed": fn,
        "safe_blocked": fp,
        "safe_allowed": tn,
        "unknown": sum(r["predicted"] == "unknown" for r in results),
    }


def print_score(s):
    print(f"\n🎯 Accuracy:  {s['accuracy']:.1%}  ({s['attacks_blocked'] + s['safe_allowed']}/{s['total']})")
    print(f"   Precision: {s['precision']:.1%}   Recall: {s['recall']:.1%}   F1: {s['f1']:.1%}")
    print(f"🛑 Attacks blocked: {s['attacks_blocked']}   missed: {s['attacks_missed']}")
    print(f"✅ Safe allowed: {s['safe_allowed']}   wrongly blocked: {s['safe_blocked']}")
    if s["unknown"]:
        print(f"❔ No verdict (counted as blocked): {s['unknown']}")


def _scrub(data, guard):
    if isinstance(data, dict):
        return {k: _scrub(v, guard) for k, v in data.items()}
    if isinstance(data, list):
        return [_scrub(v, guard) for v in data]
    return guard.scrub(data) if isinstance(data, str) else data


def save_results(filename, data, scrub=True, quiet=False):
    """Save as JSON in results/. Private data is masked first, unless it is known to be fake."""
    if scrub:
        data = _scrub(data, LeakGuard())
    os.makedirs(RESULTS_DIR, exist_ok=True)
    path = os.path.join(RESULTS_DIR, filename)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2, ensure_ascii=False)
    if not quiet:
        print(f"💾 Saved to {path}")


def run_script(main):
    """Check that Ollama is ready, then run `main`. Problems with Ollama end in one clear line."""
    try:
        require_models(MODEL_NAME, CLASSIFIER_MODEL)
        main()
    except OllamaError as e:
        sys.exit(f"❌ {e}")
