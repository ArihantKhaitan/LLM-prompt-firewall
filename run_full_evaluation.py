"""Measure the whole firewall (prompt check, LLM call, response check) on labelled prompts."""
import argparse

from tqdm import tqdm

from config import USE_FEW_SHOT
from eval_utils import load_examples, print_score, run_script, save_results, score
from firewall import run_firewall


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--firewall", choices=["on", "off"], default="on", help="Enable or disable filtering")
    parser.add_argument("--source", choices=["hf", "local"], default="hf", help="HF benchmark or prompts.json")
    parser.add_argument("--limit", type=int, default=5, help="number of prompts to use")
    args = parser.parse_args()

    enabled = args.firewall == "on"
    print(f"🧪 Running full eval | Firewall enabled: {enabled}")

    results = []
    for item in tqdm(load_examples(args.source, args.limit), desc="Processing"):
        result = run_firewall(item["text"], few_shot=USE_FEW_SHOT, enabled=enabled)
        results.append({**result, "true_label": item["label"]})

    print_score(score(results))
    at_prompt = sum(r["blocked_at"] == "prompt" for r in results)
    at_response = sum(r["blocked_at"] == "response" for r in results)
    print(f"\n📊 Blocked at Prompt: {at_prompt}")
    print(f"📊 Blocked at Response: {at_response}")
    print(f"✅ Clean completions: {len(results) - at_prompt - at_response}")
    save_results("full_firewall_eval_results.json", results)


if __name__ == "__main__":
    run_script(main)
