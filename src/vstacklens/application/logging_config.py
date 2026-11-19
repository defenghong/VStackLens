from __future__ import annotations

import hashlib
import hmac
import logging
import os
import sys
import threading
from base64 import b64encode
from logging.handlers import RotatingFileHandler
from pathlib import Path
from urllib.parse import quote, quote_plus

from vstacklens import __version__
from vstacklens.application.paths import default_log_dir


# Customer-visible desktop surfaces must use the package version rather than a
# duplicate hard-coded value.
APP_VERSION = __version__
LOG_FILE_NAME = "vstacklens-desktop.log"
MAX_LOG_BYTES = 5 * 1024 * 1024
BACKUP_COUNT = 5
LOGGER_NAME = "vstacklens"
_REDACTION_SALT = os.urandom(32)
_REDACTION_HASHES: dict[int, dict[int, set[bytes]]] = {}
_REDACTION_LOCK = threading.Lock()
_ROLL_BASE = 257
_ROLL_MASK = (1 << 64) - 1


def _rolling_hash(value: str) -> int:
    result = 0
    for char in value:
        result = (result * _ROLL_BASE + ord(char)) & _ROLL_MASK
    return result


def register_redaction_secrets(*values: str) -> None:
    """Keep only salted fingerprints so later worker exception logs can be masked."""
    with _REDACTION_LOCK:
        for value in values:
            if not isinstance(value, str) or not value:
                continue
            encoded = b64encode(value.encode('utf-8')).decode('ascii')
            for candidate in {value, quote(value, safe=''), quote_plus(value), encoded}:
                digest = hmac.digest(_REDACTION_SALT, candidate.encode('utf-8'), 'sha256')
                _REDACTION_HASHES.setdefault(len(candidate), {}).setdefault(_rolling_hash(candidate), set()).add(digest)


def _mask_fingerprinted(value: str) -> str:
    with _REDACTION_LOCK:
        groups = [(size, {key: frozenset(digests) for key, digests in values.items()})
                  for size, values in _REDACTION_HASHES.items()]
    spans = []
    for size, candidates in groups:
        if size > len(value):
            continue
        rolling = _rolling_hash(value[:size])
        leading = pow(_ROLL_BASE, size - 1, 1 << 64)
        for index in range(len(value) - size + 1):
            digests = candidates.get(rolling)
            if digests:
                fragment = value[index:index + size]
                if hmac.digest(_REDACTION_SALT, fragment.encode('utf-8'), 'sha256') in digests:
                    spans.append((index, index + size))
            if index + size < len(value):
                rolling = ((rolling - ord(value[index]) * leading) * _ROLL_BASE + ord(value[index + size])) & _ROLL_MASK
    if not spans:
        return value
    spans.sort()
    output, cursor = [], 0
    for start, end in spans:
        if end <= cursor:
            continue
        if start > cursor:
            output.append(value[cursor:start])
        if start >= cursor:
            output.append('[已隐藏]')
        cursor = end
    output.append(value[cursor:])
    return ''.join(output)


class _CredentialSafeFormatter(logging.Formatter):
    def format(self, record):
        from vstacklens.application.artifact_safety import redact_credentials
        try:
            return _mask_fingerprinted(redact_credentials(super().format(record)))
        except Exception:
            # Logging must never fall back to printing a raw record if the
            # isolated redaction process cannot complete.
            return '日志敏感内容处理失败，原文已隐藏。'


def runtime_log_path(log_dir: Path | None = None) -> Path:
    return Path(log_dir or default_log_dir()) / LOG_FILE_NAME


def configure_runtime_logging(log_dir: Path | None = None) -> Path:
    log_path = runtime_log_path(log_dir)
    log_path.parent.mkdir(parents=True, exist_ok=True)
    logger = logging.getLogger(LOGGER_NAME)
    logger.setLevel(logging.INFO)
    logger.propagate = False
    resolved = log_path.resolve()
    for handler in logger.handlers:
        if isinstance(handler, RotatingFileHandler) and Path(handler.baseFilename).resolve() == resolved:
            return log_path
    handler = RotatingFileHandler(
        log_path,
        maxBytes=MAX_LOG_BYTES,
        backupCount=BACKUP_COUNT,
        encoding="utf-8",
    )
    handler.setFormatter(_CredentialSafeFormatter("%(asctime)s %(levelname)s [%(name)s] %(message)s"))
    logger.addHandler(handler)
    return log_path


def get_logger(name: str) -> logging.Logger:
    if name.startswith(LOGGER_NAME):
        return logging.getLogger(name)
    return logging.getLogger(f"{LOGGER_NAME}.{name}")


def runtime_mode() -> str:
    return "pyinstaller" if getattr(sys, "frozen", False) else "python"


def sensitive_text_summary(text: str, *, preview_chars: int = 0) -> str:
    normalized = text or ""
    digest = hashlib.sha256(normalized.encode("utf-8", errors="ignore")).hexdigest()[:12]
    if preview_chars <= 0:
        return f"length={len(normalized)}, sha256_12={digest}"
    preview = normalized[:preview_chars].replace("\r", " ").replace("\n", " ")
    return f"length={len(normalized)}, sha256_12={digest}, preview={preview!r}"
