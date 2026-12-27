# Notes

## LLM domain (B3)
Juice Shop's chatbot UI does not appear when its LLM backend
(http://localhost:11434/v1, i.e. Ollama) is unreachable — confirmed via
container logs at startup:
  "Chatbot Prompt Injection" challenge will not work as intended without
  access to http://localhost:11434/v1

To test LLM/prompt-injection checks, Ollama needs to be running and
reachable from the Juice Shop container (e.g. via docker-compose with a
shared network, or OLLAMA_HOST pointed at the host's Docker gateway).
Current state: `llm_prompt_injection` attacks the local model directly and does not use Juice
Shop's chatbot. Connecting that chatbot to Ollama is still open.
