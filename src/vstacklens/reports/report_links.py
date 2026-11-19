"""Web-only evidence links, shared by compatibility adapters and templates."""
from html import escape
from urllib.parse import urlsplit


def safe_evidence_url(value):
    text = str(value or '').strip()
    try:
        parsed = urlsplit(text)
        valid = parsed.scheme.lower() in {'https', 'http'} and parsed.netloc and not parsed.username and not parsed.password
    except ValueError:
        valid = False
    return text if valid else ''


def evidence_link(value):
    url = safe_evidence_url(value)
    return f'<a href="{escape(url, quote=True)}" target="_blank" rel="noopener">认证条目</a>' if url else ''
