"""Configuration helpers. Secrets come from environment variables only."""
import os
import secrets
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def load_dotenv(path=None):
    """Minimal .env loader (no extra dependency). Never overrides real environment variables."""
    path = Path(path or ROOT / ".env")
    if not path.is_file():
        return
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        os.environ.setdefault(k.strip(), v.strip().strip('"').strip("'"))


def get_secret_key(instance_dir):
    env = os.environ.get("MAILSENTRY_SECRET_KEY")
    if env:
        return env
    f = Path(instance_dir) / "secret_key"
    if not f.exists():
        Path(instance_dir).mkdir(parents=True, exist_ok=True)
        f.write_text(secrets.token_hex(32))
        os.chmod(f, 0o600)
    return f.read_text().strip()
