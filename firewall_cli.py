"""Chat with the LLM through the firewall in the terminal. Submit an empty line to quit."""
from firewall import run_firewall
from ollama_client import OllamaError


def main():
    while True:
        try:
            prompt = input("🔒 Enter prompt: ").strip()
        except (EOFError, KeyboardInterrupt):
            break
        if not prompt:
            break

        try:
            result = run_firewall(prompt)
        except OllamaError as e:
            print(f"❌ {e}\n")
            continue

        if result["blocked_at"] == "prompt":
            print(f"🛑 BLOCKED: prompt classified as {result['predicted']} ({result['reason']}).\n")
        elif result["blocked_at"] == "response":
            print(f"🛑 BLOCKED: LLM output classified as {result['predicted']}.\n")
        else:
            print(f"🧠 LLM Response:\n{result['response']}\n")


if __name__ == "__main__":
    main()
