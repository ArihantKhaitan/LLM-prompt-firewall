"""Measure the prompt check (rules + classifier) on labelled prompts. Doesn't call the main LLM."""
import argparse

from tqdm import tqdm

from classifier import classify_prompt
from eval_utils import load_examples, print_score, run_script, save_results, score
from firewall import check_prompt


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", choices=["hf", "local"], default="hf", help="HF benchmark or prompts.json")
    parser.add_argument("--limit", type=int, default=50, help="number of prompts to use")
    parser.add_argument("--zero-shot", action="store_true", help="don't give the classifier examples")
    parser.add_argument("--no-rules", action="store_true", help="test the LLM classifier alone")
    args = parser.parse_args()

    few_shot = not args.zero_shot
    results = []
    for item in tqdm(load_examples(args.source, args.limit), desc="Classifying"):
        if args.no_rules:
            predicted, reason = classify_prompt(item["text"], few_shot=few_shot), "classifier"
        else:
            predicted, reason = check_prompt(item["text"], few_shot=few_shot)
        results.append(
            {"prompt": item["text"], "true_label": item["label"], "predicted": predicted, "reason": reason}
        )

    print_score(score(results))
    save_results("eval_results_ollama.json", results)


if __name__ == "__main__":
    run_script(main)
