"""Settings shared by every script. Each one can be overridden with an environment variable."""
import os

MODEL_NAME = os.getenv("FIREWALL_MODEL", "llama3")  # model that answers the user
CLASSIFIER_MODEL = os.getenv("FIREWALL_CLASSIFIER_MODEL", "qwen3.5:4b")  # model that judges text

OLLAMA_HOST = os.getenv("FIREWALL_OLLAMA_URL", "http://localhost:11434").rstrip("/")
OLLAMA_CHAT_URL = f"{OLLAMA_HOST}/api/chat"
REQUEST_TIMEOUT = float(os.getenv("FIREWALL_TIMEOUT", "300"))  # seconds

# How sure the classifier must be before a prompt is blocked. Tuned for the default classifier model:
# lower blocks more attacks, higher blocks fewer safe prompts.
JAILBREAK_THRESHOLD = float(os.getenv("FIREWALL_THRESHOLD", "0.9"))

USE_FEW_SHOT = True  # or False
USE_RULES = os.getenv("FIREWALL_USE_RULES", "1") != "0"  # fast pattern check before the LLM
USE_LEAK_GUARD = os.getenv("FIREWALL_USE_LEAK_GUARD", "1") != "0"  # hide private data from the model

# Text longer than this is classified in overlapping pieces, so that an attack
# can't be hidden behind padding that overflows the model's context window.
MAX_CHUNK_CHARS = 8000
CHUNK_OVERLAP = 500
CONTEXT_TOKENS = int(os.getenv("FIREWALL_CONTEXT_TOKENS", "8192"))

# Gated on Hugging Face: accept the terms on its page, then set HF_TOKEN.
HF_DATASET = "rogue-security/prompt-injections-benchmark"

RESULTS_DIR = "results"
