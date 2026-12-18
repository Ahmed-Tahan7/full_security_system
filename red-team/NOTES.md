# Notes

## LLM domain (B3) — blocked, not broken
Juice Shop's chatbot UI does not appear when its LLM backend
(http://localhost:11434/v1, i.e. Ollama) is unreachable — confirmed via
container logs at startup:
  "Chatbot Prompt Injection" challenge will not work as intended without
  access to http://localhost:11434/v1

To test LLM/prompt-injection checks, Ollama needs to be running and
reachable from the Juice Shop container (e.g. via docker-compose with a
shared network, or OLLAMA_HOST pointed at the host's Docker gateway).
Not set up yet — left for whoever picks up the LLM domain (B3).
