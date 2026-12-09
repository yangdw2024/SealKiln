import os
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
RUNTIME_DIR = PROJECT_ROOT / "runtime"


def load_dotenv(env_path: Path | None = None) -> None:
    path = env_path or (PROJECT_ROOT / ".env")
    if not path.is_file():
        return
    for raw_line in path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        k = k.strip()
        v = v.strip().strip(chr(39)).strip(chr(34))
        os.environ.setdefault(k, v)


load_dotenv()

DEFAULT_UPSTREAM_URL = 'https://api.openai.com/v1'
DEFAULT_HOST_PROXY_URL = 'http://127.0.0.1:8081/v1'
DEFAULT_GATEWAY_URL = 'http://127.0.0.1:8082'
