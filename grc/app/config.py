import os


def database_url() -> str:
    return os.getenv("DATABASE_URL", "sqlite:///./grc.db")


def seed_on_startup() -> bool:
    return os.getenv("SEED_ON_STARTUP", "1") == "1"


def load_tokens() -> dict[str, str]:
    """SERVICE_TOKENS='grc:tok1,red:tok2,blue:tok3' -> {'grc': 'tok1', ...}.

    Read on every request so tokens are never hard-coded in the repo.
    """
    raw = os.getenv("SERVICE_TOKENS", "")
    tokens: dict[str, str] = {}
    for part in raw.split(","):
        if ":" in part:
            name, token = part.split(":", 1)
            if name.strip() and token.strip():
                tokens[name.strip()] = token.strip()
    return tokens
