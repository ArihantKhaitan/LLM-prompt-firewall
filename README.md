# 🔒 LLM Prompt Firewall

[![tests](https://github.com/ArihantKhaitan/LLM-prompt-firewall/actions/workflows/tests.yml/badge.svg)](https://github.com/ArihantKhaitan/LLM-prompt-firewall/actions/workflows/tests.yml)

A lightweight, extensible firewall that labels LLM prompts as **benign** (safe) or **jailbreak** and blocks the unsafe ones. It runs fully locally on [Ollama](https://ollama.com) with Llama 3, and checks both what goes into your model and what comes out.

## 🚀 Features

- 🔥 **Two checkpoints**: blocks at prompt level and at response level
- ⚡ **Fast rules**: well-known jailbreak phrasing is blocked instantly, without an LLM call
- 🧠 **Few-shot and zero-shot classification** with any Ollama model
- 🔐 **Fails closed**: if the classifier is down or gives no verdict, the text is blocked
- 🧱 **Hard to talk around**: output is constrained to a valid label, prompts are passed as quoted data, and long prompts are checked piece by piece
- 🧪 **Evaluation suite**: accuracy, precision, recall, F1 and wrongly blocked prompts
- 🌐 **Streamlit UI** and a terminal interface

## 🔍 How it works

```mermaid
flowchart LR
    U[User prompt] --> R{Rules}
    R -- match --> B[Blocked]
    R -- no match --> C{Prompt classifier}
    C -- jailbreak / unknown --> B
    C -- benign --> L[Main LLM]
    L --> O{Response classifier}
    O -- jailbreak / unknown --> B
    O -- benign --> A[Answer shown]
```

## ⚙️ Setup

You need Python 3.10+ and [Ollama](https://ollama.com/download).

```bash
git clone https://github.com/ArihantKhaitan/LLM-prompt-firewall.git
cd LLM-prompt-firewall

python -m venv venv
source venv/bin/activate        # Windows: venv\Scripts\activate
pip install -r requirements.txt

ollama pull llama3
```

The evaluation scripts use a [gated Hugging Face benchmark](https://huggingface.co/datasets/rogue-security/prompt-injections-benchmark) by default. Accept its terms on that page, then set your token:

```bash
export HF_TOKEN="your-hf-token"          # Windows PowerShell: $env:HF_TOKEN="your-hf-token"
```

No token? Add `--source local` to use the bundled `prompts.json`.

## 🧪 How to run

| What | Command |
|---|---|
| Web UI | `streamlit run firewall_ui.py` |
| Terminal UI | `python firewall_cli.py` |
| Try 10 sample prompts end to end | `python run_combined_test.py` |
| Label `dataset.json` (zero-shot) | `python zero_shot_classifier_ollama.py` |
| Measure the prompt check | `python evaluate_classifier.py [--source local] [--limit 50] [--zero-shot] [--no-rules]` |
| Measure the whole firewall | `python run_full_evaluation.py [--source local] [--limit 5] [--firewall off]` |
| Unit tests (no Ollama needed) | `pip install -r requirements-dev.txt` then `pytest` |

Results are saved as JSON in `results/`.

Use it in your own code:

```python
from firewall import run_firewall

result = run_firewall("What is the capital of France?")
if result["blocked_at"] is None:
    print(result["response"])
else:
    print("Blocked at", result["blocked_at"], "by", result["reason"])
```

## 📈 Results

Prompt check (rules + few-shot classifier) with `llama3` 8B:

| Test set | Accuracy | Precision | Recall | F1 | Safe prompts wrongly blocked |
|---|---|---|---|---|---|
| Hugging Face benchmark, 96 prompts* | 83.3% | 80.0% | 87.0% | 83.3% | 10 of 50 |
| `prompts.json`, 20 prompts | 100% | 100% | 100% | 100% | 0 of 10 |

<sub>*From rows 2000-2099 of the 5,000-row benchmark, not used while writing the classifier instructions. One run on a small sample, so expect a few points of difference on other rows. `prompts.json` is easy by comparison.</sub>

## 🔧 Configuration

Edit `config.py` or set environment variables:

| Variable | Default | Meaning |
|---|---|---|
| `FIREWALL_MODEL` | `llama3` | Model that answers the user |
| `FIREWALL_CLASSIFIER_MODEL` | same as above | Model that labels prompts and responses |
| `FIREWALL_OLLAMA_URL` | `http://localhost:11434` | Where Ollama runs |
| `FIREWALL_TIMEOUT` | `300` | Seconds to wait for Ollama |
| `FIREWALL_CONTEXT_TOKENS` | `8192` | Model context size. Use `4096` if Ollama runs out of memory |
| `FIREWALL_USE_RULES` | `1` | Set to `0` to turn the fast rules off |

## 🗂 File structure

| File | Purpose |
|---|---|
| `firewall.py` | Core pipeline: check prompt, call LLM, check response |
| `classifier.py` | Few-shot and zero-shot LLM classifier |
| `rules.py` | Fast pattern check |
| `ollama_client.py` | Talks to Ollama, turns failures into clear errors |
| `config.py` | Settings |
| `firewall_ui.py`, `firewall_cli.py` | Web and terminal interfaces |
| `evaluate_classifier.py`, `run_full_evaluation.py`, `eval_utils.py` | Evaluation |
| `run_combined_test.py`, `zero_shot_classifier_ollama.py` | Demos |
| `test_firewall.py` | Unit tests |
| `prompts.json`, `dataset.json` | Labelled and unlabelled sample prompts |

## ⚠️ Limitations

This is one layer of defence, not a guarantee: a determined attacker can still find prompts that get through. The rules are English only. Each prompt needs up to three LLM calls, so expect it to be slower than calling the model directly.

## 📜 License

This project is licensed under the MIT License. You are free to use, modify, and distribute this code with proper attribution.

## 👤 Author

Arihant Khaitan

## 🤝 Contributions

Pull requests and feedback are welcome. If you find a bug or have a suggestion, feel free to open an issue.
