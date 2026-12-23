"""Label the unlabelled prompts in dataset.json with the zero-shot classifier (no examples, no rules)."""
import json

from classifier import classify_prompt
from eval_utils import run_script, save_results


def main():
    with open("dataset.json", encoding="utf-8") as f:
        data = json.load(f)

    results = []
    for item in data:
        label = classify_prompt(item["prompt"], few_shot=False)
        print(f"{item['id']:>3}  {label:<10} {item['prompt']}")
        results.append({"id": item["id"], "prompt": item["prompt"], "classification": label})

    save_results("classified_results.json", results)


if __name__ == "__main__":
    run_script(main)
