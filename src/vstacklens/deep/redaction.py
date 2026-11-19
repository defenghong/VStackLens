"""Scrub Deep credentials while preserving customer names and source data."""
from __future__ import annotations

import re
from typing import Any

from pydantic import BaseModel

from vstacklens.application.artifact_safety import credential_field, redact_credentials
from vstacklens.deep.contracts import DeepDataset


_AUTH_CONTEXT = re.compile(r"\b(?:password|passwd|pwd|credentials?|login|authentication|authorization)\b", re.I)


def literal_passwords(passwords) -> tuple[str, ...]:
    """Short tokens are meaningful only in an authentication context."""
    return tuple(value for value in passwords if value and len(value) >= 4)


def _scrub_text(value, passwords):
    cleaned = redact_credentials(value, *literal_passwords(passwords))
    if _AUTH_CONTEXT.search(cleaned):
        for secret in passwords:
            if secret and len(secret) < 4:
                boundary = r"(?<![\w.-])" + re.escape(secret) + r"(?![\w.-])"
                cleaned = re.sub(boundary, "[已隐藏]", cleaned, flags=re.I)
    return value if cleaned == value else cleaned


def scrub_credentials(value: Any, passwords=()) -> Any:
    """Copy only changed branches so large log and event inputs stay bounded."""
    if isinstance(value, str):
        return _scrub_text(value, passwords)
    if isinstance(value, BaseModel):
        updates = {}
        for name, original in value.__dict__.items():
            cleaned = scrub_credentials(original, passwords)
            if cleaned is not original:
                updates[name] = cleaned
        extra = value.model_extra
        cleaned_extra = scrub_credentials(extra, passwords)
        if not updates and cleaned_extra is extra:
            return value
        result = value.model_copy(update=updates)
        if cleaned_extra is not extra:
            object.__setattr__(result, "__pydantic_extra__", cleaned_extra)
        return result
    if isinstance(value, dict):
        result = {}
        changed = False
        for key, original in value.items():
            if credential_field(key):
                changed = True
                continue
            safe_key = _scrub_text(key, ()) if isinstance(key, str) else key
            cleaned = scrub_credentials(original, passwords)
            changed |= safe_key is not key or cleaned is not original
            result[safe_key] = cleaned
        return result if changed else value
    if isinstance(value, (list, tuple)):
        items = [scrub_credentials(item, passwords) for item in value]
        if all(cleaned is original for cleaned, original in zip(items, value)):
            return value
        return tuple(items) if isinstance(value, tuple) else items
    return value


def redact_dataset_credentials(
    dataset: DeepDataset, *, passwords: list[str] | tuple[str, ...] = (),
    usernames: list[str] | tuple[str, ...] = (),
) -> DeepDataset:
    """Retain the usernames argument for existing callers; only scrub credentials."""
    return scrub_credentials(dataset, tuple(passwords))
