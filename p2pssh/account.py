"""Delete this device's account: key, trusted contacts and settings.

Only files p2pssh created are removed, one by one, never a whole folder.
Received files in downloads/ are kept.
"""
from pathlib import Path

from p2pssh.config import config_path
from p2pssh.identity import PRIVATE_NAME, PUBLIC_NAME


def delete_account(cfg) -> None:
    keys = Path(cfg.key_dir)
    for path in (keys / PRIVATE_NAME, keys / PUBLIC_NAME, Path(cfg.trust_path), config_path()):
        path.unlink(missing_ok=True)
