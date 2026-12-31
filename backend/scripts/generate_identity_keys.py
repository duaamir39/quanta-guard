"""Generate a long-term ML-DSA-65 service identity keypair outside the git repo.

Usage:
    ~/qg-env/bin/python scripts/generate_identity_keys.py /path/outside/git
"""

import argparse
import hashlib
import os
from pathlib import Path
import sys

BACKEND_DIR = Path(__file__).resolve().parent.parent
REPO_ROOT = BACKEND_DIR.parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.services.signature import generate_keypair  # noqa: E402


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Generate Quanta Guard ML-DSA-65 service identity keys outside git."
    )
    parser.add_argument(
        "output_dir",
        help="Directory outside the git repository where keys will be written.",
    )
    parser.add_argument(
        "--prefix",
        default="service_mldsa65",
        help="Filename prefix (default: service_mldsa65).",
    )
    args = parser.parse_args()

    out_dir = Path(args.output_dir).expanduser().resolve()
    try:
        out_dir.relative_to(REPO_ROOT.resolve())
    except ValueError:
        pass
    else:
        raise SystemExit(
            f"Refusing to write service identity keys inside git repository: {REPO_ROOT}"
        )

    out_dir.mkdir(parents=True, exist_ok=True)
    priv_path = out_dir / f"{args.prefix}.sk"
    pub_path = out_dir / f"{args.prefix}.pk"

    if priv_path.exists() or pub_path.exists():
        raise SystemExit("Refusing to overwrite existing key files.")

    public_key, secret_key = generate_keypair()

    # Create private key atomically with 0600 permissions before writing bytes.
    fd = os.open(priv_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(secret_key)

    pub_path.write_bytes(public_key)
    os.chmod(pub_path, 0o644)

    fingerprint = hashlib.sha256(public_key).hexdigest()
    print(f"Wrote private key (0600): {priv_path}")
    print(f"Wrote public key  (0644): {pub_path}")
    print(f"Public key SHA-256 fingerprint: {fingerprint}")
    print(
        "Generate CHALLENGE_ENCRYPTION_KEY separately with:\n"
        '  ~/qg-env/bin/python -c "import base64, os; print(base64.b64encode(os.urandom(32)).decode())"'
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
