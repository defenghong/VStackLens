from __future__ import annotations

import json
import io
import hashlib
from html import unescape
import os
import re
import string
import subprocess
import sys
import threading
import zipfile
from dataclasses import dataclass
from contextlib import contextmanager
from contextvars import ContextVar
from functools import lru_cache
from functools import wraps
from pathlib import Path
from typing import Any
from urllib.parse import quote, quote_plus
from xml.etree import ElementTree

from docx import Document


SENSITIVE_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"(?i)\btraceback\b"), "包含底层 traceback"),
    (re.compile(r"(?i)(?<!异常类型：)\bTimeoutError\b"), "包含底层 TimeoutError"),
    (re.compile(r"(?i)\bsite-packages\b"), "包含本机 Python 路径"),
    (re.compile(r"(?i)[A-Z]:\\Users\\[^\s\"'<>|]*"), "包含本机用户目录路径"),
    (re.compile(r"D:\\示例项目(?:\\|$)[^\s\"'<>|]*"), "包含本机源码路径"),
    (re.compile(r"(?i)src\\+vstacklens"), "包含本机源码相对路径"),
)

_CREDENTIAL_LABEL = (r'(?:(?:host|ssh|vc|vcenter|esxi|backup|controller|service[_-]?account)[_-]?)?passwords?|passwd|pwd|'
                     r'(?:key[_-]?)?passphrase|(?:client[_-]?)?secrets?|credentials|'
                     r'(?:proxy[_-]?)?authorization|(?:set[_-]?)?cookies?|'
                     r'(?:avi[_-]?)?session(?:[_-]?id|[_-]?token)?|csrf[_-]?token|'
                     r'(?:(?:access|refresh|api|auth|bearer)[_-]?)?token|(?:api|license|private)[_-]?keys?')
CREDENTIAL_ASSIGNMENT = re.compile(
    r'''(?i)(?<![\w.-])["']?(?P<field>''' + _CREDENTIAL_LABEL + r''')\b["']?\s*[:=]\s*'''
    r'''(?:"((?:\\.|[^"\\])*)"|'((?:\\.|[^'\\])*)'|(\[[^\]\r\n]*\]|\{[^}\r\n]*\})|([^,\s;<>"'{}\[\]]+))''')
BEARER_CREDENTIAL = re.compile(r'(?i)\bbearer[ \t]+(?:[a-z0-9._-]{16,}|[a-z0-9]+(?:[._-][a-z0-9]+)+)\b')
AUTH_HEADER = re.compile(r'''(?i)\b(?:proxy-)?authorization["']?\s*[:=]\s*["']?(?:basic|bearer)\s+[^\s,"';<>]+''')
REDACTED_VALUES = {"", "none", "null", "[redacted]", "[redacted_credential]", "[已隐藏]", "[敏感字段已隐藏]"}
PRIVATE_KEY = re.compile(r"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----", re.IGNORECASE)
CREDENTIAL_URL = re.compile(r'''(?i)([a-z][a-z0-9+.-]*://)[^\s/@<>"']+:[^\s/@<>"']*@''')
CREDENTIAL_XML = re.compile(r'(?is)<(?:[\w.-]+:)?(?:' + _CREDENTIAL_LABEL + r')(?=[\s>/])[^>]*>\s*([^<]+)')
PDF_INFO_TEXT_LIMIT = 1024 * 1024
_SCAN_RECEIPTS = ContextVar('vstacklens_scan_receipts', default=None)
_SCAN_WORKER_ACTIVE = False
_SCAN_PROCESS_LIMIT = threading.BoundedSemaphore(2)
_SCAN_PROCESS_THRESHOLD = 64 * 1024
_SCAN_STREAM_CHARS = 32 * 1024
_SCAN_WORKER_ARGUMENT = '--vstacklens-artifact-scan-worker'


def _scan_worker_command() -> list[str]:
    if getattr(sys, 'frozen', False):
        return [sys.executable, _SCAN_WORKER_ARGUMENT]
    source_root = str(Path(__file__).resolve().parents[2])
    bootstrap = ('import sys;sys.path.insert(0,sys.argv[1]);'
                 'from vstacklens.application.artifact_safety import _scan_worker_main;'
                 'sys.exit(_scan_worker_main())')
    return [sys.executable, '-I', '-c', bootstrap, source_root]


def _run_scan_worker(request: dict, *, text: str | None = None) -> dict:
    """Run the unchanged scan semantics out of the GUI interpreter's GIL.

    Secrets and optional text travel only through a private pipe. The child
    returns reasons and hashes, never the contents it scanned.
    """
    header = (json.dumps(request, ensure_ascii=True, separators=(',', ':')) + '\n').encode('utf-8')
    with _SCAN_PROCESS_LIMIT:
        process = subprocess.Popen(_scan_worker_command(), stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                   stderr=subprocess.DEVNULL,
                                   creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))
        try:
            assert process.stdin is not None
            process.stdin.write(header)
            if text is not None:
                for offset in range(0, len(text), _SCAN_STREAM_CHARS):
                    process.stdin.write(text[offset:offset + _SCAN_STREAM_CHARS].encode('utf-8', 'surrogatepass'))
            process.stdin.close()
            process.stdin = None
            output, _ = process.communicate(timeout=120)
            if process.returncode != 0:
                raise RuntimeError('扫描子进程未能完成')
            result = json.loads(output.decode('utf-8'))
            if not isinstance(result, dict) or result.get('status') != 'ok':
                raise RuntimeError('扫描子进程返回无效结果')
            return result
        except BaseException:
            if process.poll() is None:
                process.kill()
            process.wait()
            raise


def _run_text_transform_worker(mode: str, text: str, secrets: tuple[str, ...], *, max_chars=None) -> str:
    """Stream large redaction input and output without putting secrets on disk."""
    import codecs
    request = {'mode': mode, 'secrets': list(secrets), 'max_chars': max_chars}
    header = (json.dumps(request, ensure_ascii=True, separators=(',', ':')) + '\n').encode('utf-8')
    with _SCAN_PROCESS_LIMIT:
        process = subprocess.Popen(_scan_worker_command(), stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                   stderr=subprocess.DEVNULL,
                                   creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))
        failures = []
        pieces = []

        def write_input():
            try:
                assert process.stdin is not None
                process.stdin.write(header)
                for offset in range(0, len(text), _SCAN_STREAM_CHARS):
                    process.stdin.write(text[offset:offset + _SCAN_STREAM_CHARS].encode('utf-8', 'surrogatepass'))
            except Exception:
                failures.append('input')
            finally:
                if process.stdin is not None:
                    try:
                        process.stdin.close()
                    except Exception:
                        failures.append('input')

        def read_output():
            try:
                assert process.stdout is not None
                decoder = codecs.getincrementaldecoder('utf-8')('surrogatepass')
                for chunk in iter(lambda: process.stdout.read(64 * 1024), b''):
                    pieces.append(decoder.decode(chunk))
                pieces.append(decoder.decode(b'', final=True))
            except Exception:
                failures.append('output')

        writer = threading.Thread(target=write_input, name='vsl-redaction-input')
        reader = threading.Thread(target=read_output, name='vsl-redaction-output')
        try:
            writer.start()
            reader.start()
            process.wait(timeout=120)
        except BaseException:
            if process.poll() is None:
                process.kill()
            process.wait()
            raise
        finally:
            if writer.ident is not None:
                writer.join(timeout=5)
            if reader.ident is not None:
                reader.join(timeout=5)
            if process.stdout is not None:
                process.stdout.close()
        if process.returncode != 0 or failures or writer.is_alive() or reader.is_alive():
            raise RuntimeError('敏感文本处理失败，已阻止继续。')
        return ''.join(pieces)


@contextmanager
def scan_receipt_scope():
    token = _SCAN_RECEIPTS.set({})
    try:
        yield
    finally:
        _SCAN_RECEIPTS.reset(token)


def scoped_scan_receipts(function):
    @wraps(function)
    def wrapper(*args, **kwargs):
        with scan_receipt_scope():
            return function(*args, **kwargs)
    return wrapper


def _file_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open('rb') as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b''):
            digest.update(chunk)
    return digest.hexdigest()


def relocate_scan_receipts(source: Path, destination: Path) -> None:
    """Transfer in-memory proof only if the published bytes still match."""
    receipts = _SCAN_RECEIPTS.get()
    if receipts is None:
        return
    source, destination = Path(source).absolute(), Path(destination).absolute()
    for old, proof in list(receipts.items()):
        try:
            relative = old.relative_to(source)
            new = destination / relative
        except ValueError:
            if old != source:
                continue
            new = destination
        if new.is_file() and _file_sha256(new) == proof[0]:
            receipts[new] = proof


def credential_field(value: object) -> bool:
    """Recognize credential fields while allowing ordinary object keys."""
    normalized = re.sub(r'[^a-z0-9]', '', str(value).casefold())
    if normalized in {'secretvalues', 'credentials', 'csrftoken', 'keypassphrase'}:
        return True
    return bool(re.fullmatch(_CREDENTIAL_LABEL, normalized))

CUSTOMER_FORBIDDEN_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"(?i)\bP4\b"), "客户产物包含 P4"),
    (re.compile(r"(?i)P4\s*级"), "客户产物包含 P4级"),
    (re.compile(r"期望值"), "客户产物包含期望值"),
    (re.compile(r"期望状态"), "客户产物包含期望状态"),
    (re.compile(r"(?i)\bPDF\s*/\s*PPT\b"), "客户产物包含 PDF/PPT"),
    (re.compile(r"(?i)\bPDF\b"), "客户产物包含 PDF"),
    (re.compile(r"(?i)\bPPT\b"), "客户产物包含 PPT"),
    (re.compile(r"(?i)PDF\s*导出"), "客户产物包含 PDF导出"),
    (re.compile(r"(?i)PPT\s*导出"), "客户产物包含 PPT导出"),
)


@dataclass(frozen=True, slots=True)
class ArtifactScanFinding:
    path: Path
    reason: str


class UnsafeArtifactError(RuntimeError):
    def __init__(self, findings: list[ArtifactScanFinding]) -> None:
        self.findings = findings
        super().__init__("交付已阻止：产物含敏感内容或无法完成有效扫描。" + "；".join(f"{item.path.name}: {item.reason}" for item in findings))


def redact_assignment(match: re.Match[str]) -> str:
    """Keep the credential field and surrounding syntax, replacing its value."""
    group = next(index for index in range(2, 6) if match.group(index) is not None)
    start, end = match.start(group) - match.start(), match.end(group) - match.start()
    return match[0][:start] + '[已隐藏]' + match[0][end:]


def redact_credentials(value: Any, *secrets: str) -> str:
    """Remove credential values from collected text and keep customer data intact."""
    text = '' if value is None else str(value)
    if not _SCAN_WORKER_ACTIVE and len(text) >= _SCAN_PROCESS_THRESHOLD:
        return _run_text_transform_worker('redact', text, secrets)
    return _redact_credentials_local(text, *secrets)


def _redact_credentials_local(text: str, *secrets: str) -> str:
    text = CREDENTIAL_URL.sub(r'\1', text)
    text = AUTH_HEADER.sub('[认证信息已移除]', text)
    text = BEARER_CREDENTIAL.sub('[认证信息已移除]', text)
    text = CREDENTIAL_ASSIGNMENT.sub(redact_assignment, text)
    text = CREDENTIAL_XML.sub(lambda match: match[0][:match.start(1)-match.start()] + '[已隐藏]', text)
    text = re.sub(r'(?is)-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----.*?(?:-----END (?:[A-Z0-9]+ )*PRIVATE KEY-----|$)',
                  '[私钥已移除]', text)
    candidates = {candidate for secret in secrets if secret for candidate in (secret, quote(secret, safe=''), quote_plus(secret))}
    for candidate in sorted(candidates, key=len, reverse=True):
        text = re.sub(re.escape(candidate), '[已隐藏]', text, flags=re.IGNORECASE)
    return text


def redact_record_credentials(value: Any, *secrets: str, excluded_fields=()) -> Any:
    """Project credential-free JSON data at the collection boundary."""
    def clean(item):
        if isinstance(item, dict):
            return {redact_credentials(key, *secrets): clean(child) for key, child in item.items()
                    if str(key).casefold().replace('-', '_') not in excluded_fields and not credential_field(key)}
        if isinstance(item, list):
            return [clean(child) for child in item]
        if isinstance(item, tuple):
            return tuple(clean(child) for child in item)
        return redact_credentials(item, *secrets) if isinstance(item, str) else item

    return clean(value)


def sanitize_text(value: Any, *secrets: str, max_chars: int | None = 4000) -> str:
    text = '' if value is None else str(value)
    if not _SCAN_WORKER_ACTIVE and len(text) >= _SCAN_PROCESS_THRESHOLD:
        return _run_text_transform_worker('sanitize', text, secrets, max_chars=max_chars)
    return _sanitize_text_local(text, *secrets, max_chars=max_chars)


def _sanitize_text_local(text: str, *secrets: str, max_chars: int | None = 4000) -> str:
    text = _redact_credentials_local(text, *secrets)
    text = re.sub(r"(?i)[A-Z]:\\Users\\[^\s;\"'<>|]+", "[本机路径已隐藏]", text)
    text = re.sub(r"(?i)[A-Z]:\\[^\s;\"'<>|]*(?:site-packages|codex_extracted|示例项目)[^\s;\"'<>|]*", "[本机路径已隐藏]", text)
    text = re.sub(r"(?i)\bsrc\\+vstacklens[^\s;\"'<>|]*", "[本机路径已隐藏]", text)
    text = re.sub(r"(?i)\btraceback\b", "异常摘要", text)
    text = re.sub(r"(?i)(?<!异常类型：)\bTimeoutError\b", "连接超时", text)
    return text if max_chars is None else text[:max_chars]


_CREDENTIAL_TERMS = (
    'password', 'passwd', 'pwd', 'passphrase', 'secret', 'credentials',
    'authorization', 'cookie', 'session', 'token',
    'api_key', 'api-key', 'apikey', 'license_key', 'license-key', 'licensekey',
    'private_key', 'private-key', 'privatekey',
)
_URL_SCHEME_CHARS = frozenset(string.ascii_letters + string.digits + '+.-' + 'İıſK')
_URL_SCHEME_LETTERS = frozenset(string.ascii_letters + 'İıſK')


def _assignment_matches(text: str, folded: str):
    """Find the same non-overlapping matches, checking bounded label candidates.

    Every permitted label contains one of the terms above, and its optional
    prefix is at most 17 characters. If Unicode case folding changes offsets,
    or Python's special dotless-i matching applies, use the original pattern.
    The full value is still matched by the original regex, without truncation.
    """
    if len(folded) != len(text) or 'ı' in folded:
        yield from CREDENTIAL_ASSIGNMENT.finditer(text)
        return
    matches = {}
    for term in _CREDENTIAL_TERMS:
        pos = folded.find(term)
        while pos >= 0:
            for start in range(max(0, pos - 24), pos + 1):
                match = CREDENTIAL_ASSIGNMENT.match(text, start)
                if (match and match.start('field') <= pos
                        and match.end('field') >= pos + len(term)):
                    matches[start] = match
            pos = folded.find(term, pos + 1)
    end = 0
    for start, match in sorted(matches.items()):
        if start >= end:
            yield match
            end = match.end()


def _url_has_credentials(text: str) -> bool:
    """Check the same URL regex around each scheme delimiter, without truncation."""
    authority = _url_authority_pattern()
    pos = text.find('://')
    while pos >= 0:
        if authority.match(text, pos + 3):
            start = pos - 1
            while start >= 0 and text[start] in _URL_SCHEME_CHARS:
                if text[start] in _URL_SCHEME_LETTERS:
                    return True
                start -= 1
        pos = text.find('://', pos + 3)
    return False


@lru_cache(maxsize=1)
def _url_authority_pattern():
    return re.compile(r'''[^\s/@<>"']+:[^\s/@<>"']*@''')


def credential_reasons(text: str, secrets=()) -> set[str]:
    if not _SCAN_WORKER_ACTIVE and len(text) >= _SCAN_PROCESS_THRESHOLD:
        try:
            result = _run_scan_worker({'mode': 'credential', 'secrets': list(secrets)}, text=text)
            reasons = result.get('reasons')
            if not isinstance(reasons, list) or not all(isinstance(item, str) for item in reasons):
                raise ValueError('扫描子进程返回无效结果')
            return set(reasons)
        except Exception:
            # A caller that cannot scan must reject the data, never accept it.
            return {'无法有效扫描凭据'}
    return _credential_reasons_local(text, secrets)


def _credential_reasons_local(text: str, secrets=()) -> set[str]:
    reasons = set()
    folded = text.casefold()
    unicode_fallback = len(folded) != len(text) or 'ı' in folded
    if (unicode_fallback or 'bearer' in folded) and BEARER_CREDENTIAL.search(text):
        reasons.add('包含 Bearer token')
    if (unicode_fallback or 'authorization' in folded) and AUTH_HEADER.search(text):
        reasons.add('包含 Authorization 敏感字段')
    for match in _assignment_matches(text, folded):
        value = next((part for part in match.groups()[1:] if part is not None), '').strip()
        if value[:1] in ('[', '{') and value[-1:] in (']', '}') and not value[1:-1].strip():
            continue
        if value.casefold() not in REDACTED_VALUES:
            reasons.add('包含凭据或会话字段')
            if match['field'].casefold() == 'authorization':
                reasons.add('包含 Authorization 敏感字段')
    if PRIVATE_KEY.search(text):
        reasons.add('包含私钥')
    if _url_has_credentials(text):
        reasons.add('包含 URL 凭据')
    if ('<' in text and (unicode_fallback or any(term in folded for term in _CREDENTIAL_TERMS))
            and any(match[1].strip().casefold() not in REDACTED_VALUES for match in CREDENTIAL_XML.finditer(text))):
        reasons.add('包含 XML 凭据或会话值')
    if any(candidate.casefold() in folded for secret in secrets if secret for candidate in (secret, quote(secret, safe=''), quote_plus(secret))):
        reasons.add('包含本次会话凭据')
    return reasons


def _needs_scan_worker(paths: list[Path]) -> bool:
    for path in paths:
        if not path:
            continue
        # A small compressed file may expand into a very large text projection.
        if path.suffix.lower() in {'.docx', '.zip', '.pdf'}:
            return True
        try:
            if path.stat().st_size >= _SCAN_PROCESS_THRESHOLD:
                return True
        except OSError:
            pass  # The regular scanner reports an unavailable file.
    return False


def scan_artifacts(paths: list[Path], *, engineering_paths: set[Path] | None = None, secrets: tuple[str, ...] = (), customer_copy: bool = True) -> list[ArtifactScanFinding]:
    if _SCAN_WORKER_ACTIVE:
        return _scan_artifacts_local(paths, engineering_paths=engineering_paths, secrets=secrets, customer_copy=customer_copy)
    receipts = _SCAN_RECEIPTS.get()
    if receipts is not None and not customer_copy:
        pending = []
        for path in paths:
            if not path:
                continue
            proof = receipts.get(path.absolute())
            try:
                if proof and proof[1] == secrets and path.is_file() and _file_sha256(path) == proof[0]:
                    continue
            except OSError:
                pass  # The scanner below reports the file as unavailable.
            pending.append(path)
        paths = pending
        if not paths:
            return []
    if not _needs_scan_worker(paths):
        return _scan_artifacts_local(paths, engineering_paths=engineering_paths, secrets=secrets, customer_copy=customer_copy)
    initial = {}
    if receipts is not None and not customer_copy:
        initial = {str(path): proof[0] for path, proof in list(receipts.items()) if proof[1] == secrets}
    request = {'mode': 'artifacts', 'paths': [str(path) if path else '' for path in paths],
               'engineering_paths': [str(path) for path in engineering_paths or ()],
               'secrets': list(secrets), 'customer_copy': customer_copy,
               'pdf_info_text_limit': PDF_INFO_TEXT_LIMIT,
               'receipts_enabled': receipts is not None, 'receipts': initial}
    try:
        result = _run_scan_worker(request)
        rows = result.get('findings')
        if not isinstance(rows, list):
            raise ValueError('扫描子进程返回无效结果')
        allowed_paths = {str(path) for path in paths if path}
        findings = []
        for row in rows:
            if (not isinstance(row, list) or len(row) != 2 or row[0] not in allowed_paths
                    or not isinstance(row[1], str)):
                raise ValueError('扫描子进程返回无效结果')
            findings.append(ArtifactScanFinding(Path(row[0]), row[1]))
        if receipts is not None and not customer_copy:
            allowed_receipts = {str(path.absolute()) for path in paths if path}
            for item in result.get('receipts', []):
                if (not isinstance(item, list) or len(item) != 2 or item[0] not in allowed_receipts
                        or not isinstance(item[1], str) or not re.fullmatch(r'[0-9a-f]{64}', item[1])):
                    raise ValueError('扫描子进程返回无效回执')
                receipts[Path(item[0])] = (item[1], secrets)
        return findings
    except Exception:
        return [ArtifactScanFinding(path, '无法扫描：扫描子进程失败') for path in paths if path]


def _scan_artifacts_local(paths: list[Path], *, engineering_paths: set[Path] | None = None, secrets: tuple[str, ...] = (), customer_copy: bool = True) -> list[ArtifactScanFinding]:
    engineering_paths = {path.resolve() for path in engineering_paths or set()}
    findings: list[ArtifactScanFinding] = []
    for path in paths:
        if not path:
            continue
        if not path.is_file():
            findings.append(ArtifactScanFinding(path, "无法扫描：文件不存在或不是文件"))
            continue
        try:
            receipts = _SCAN_RECEIPTS.get()
            receipt = receipts.get(path.absolute()) if receipts is not None and not customer_copy else None
            if receipt and receipt[1] == secrets and _file_sha256(path) == receipt[0]:
                continue
            content = path.read_bytes()
            text = unescape(_artifact_bytes_text(content, path.suffix.lower()))
            is_customer = customer_copy and path.resolve() not in engineering_paths
            # Word/PDF/archive customer wording is a distinct projection. Plain
            # text formats use exactly the same projection in both roles.
            customer_text = (unescape(_artifact_bytes_text(content, path.suffix.lower(), customer_wording=True))
                             if is_customer and path.suffix.lower() in {'.docx', '.zip', '.pdf'}
                             else text if is_customer else '')
        except Exception as exc:
            findings.append(ArtifactScanFinding(path, f"无法扫描：{type(exc).__name__}"))
            continue
        resolved = path.resolve()
        matched_reasons = credential_reasons(text, secrets)
        is_customer = customer_copy and resolved not in engineering_paths
        # Credential checks are shared by every artifact role. Customer-only
        # checks concern wording and diagnostic disclosure, not secret strength.
        for pattern, reason in SENSITIVE_PATTERNS if is_customer else ():
            if pattern.search(text):
                matched_reasons.add(reason)
        for pattern, reason in CUSTOMER_FORBIDDEN_PATTERNS if is_customer else ():
            if pattern.search(customer_text):
                matched_reasons.add(reason)
        if not matched_reasons and receipts is not None and not customer_copy:
            receipts[path.absolute()] = (hashlib.sha256(content).hexdigest(), secrets)
        findings.extend(ArtifactScanFinding(path, reason) for reason in sorted(matched_reasons))
    return findings


def _worker_binary_streams():
    """Use inherited pipes even when a windowed frozen app has no sys.std*."""
    incoming = getattr(sys.stdin, 'buffer', None)
    outgoing = getattr(sys.stdout, 'buffer', None)
    if incoming is not None and outgoing is not None:
        return incoming, outgoing
    if sys.platform != 'win32':
        raise OSError('worker pipe unavailable')
    import ctypes
    import msvcrt
    from ctypes import wintypes
    kernel = ctypes.WinDLL('kernel32', use_last_error=True)
    kernel.GetStdHandle.argtypes = [wintypes.DWORD]
    kernel.GetStdHandle.restype = wintypes.HANDLE

    def pipe_handle(number, flags, mode):
        handle = kernel.GetStdHandle(wintypes.DWORD(number))
        if not handle or handle == ctypes.c_void_p(-1).value:
            raise OSError('worker pipe unavailable')
        descriptor = msvcrt.open_osfhandle(int(handle), flags | os.O_BINARY)
        return os.fdopen(descriptor, mode, buffering=0)

    if incoming is None:
        incoming = pipe_handle(-10, os.O_RDONLY, 'rb')
    if outgoing is None:
        outgoing = pipe_handle(-11, os.O_WRONLY, 'wb')
    return incoming, outgoing


def _scan_worker_main() -> int:
    """Private stdin/stdout protocol for source and frozen-app subprocesses."""
    global _SCAN_WORKER_ACTIVE, PDF_INFO_TEXT_LIMIT
    _SCAN_WORKER_ACTIVE = True
    token = None
    try:
        incoming, outgoing = _worker_binary_streams()
        request = json.loads(incoming.readline().decode('utf-8'))
        secrets = tuple(request.get('secrets', ()))
        if request.get('mode') in {'redact', 'sanitize'}:
            text = incoming.read().decode('utf-8', 'surrogatepass')
            if request['mode'] == 'redact':
                transformed = _redact_credentials_local(text, *secrets)
            else:
                transformed = _sanitize_text_local(text, *secrets, max_chars=request.get('max_chars'))
            for offset in range(0, len(transformed), _SCAN_STREAM_CHARS):
                data = memoryview(transformed[offset:offset + _SCAN_STREAM_CHARS].encode('utf-8', 'surrogatepass'))
                while data:
                    written = outgoing.write(data)
                    if not written:
                        raise OSError('worker pipe unavailable')
                    data = data[written:]
            outgoing.flush()
            return 0
        if request.get('mode') == 'credential':
            text = incoming.read().decode('utf-8', 'surrogatepass')
            result = {'status': 'ok', 'reasons': sorted(_credential_reasons_local(text, secrets))}
        elif request.get('mode') == 'artifacts':
            info_limit = request.get('pdf_info_text_limit', PDF_INFO_TEXT_LIMIT)
            if not isinstance(info_limit, int) or isinstance(info_limit, bool) or info_limit < 0:
                return 1
            PDF_INFO_TEXT_LIMIT = info_limit
            paths = [Path(item) if item else None for item in request['paths']]
            engineering_paths = {Path(item) for item in request.get('engineering_paths', ())}
            if request.get('receipts_enabled'):
                initial = {Path(path): (digest, secrets) for path, digest in request.get('receipts', {}).items()}
                token = _SCAN_RECEIPTS.set(initial)
            findings = _scan_artifacts_local(paths, engineering_paths=engineering_paths, secrets=secrets,
                                             customer_copy=bool(request.get('customer_copy', True)))
            allowed = {path.absolute() for path in paths if path}
            proofs = _SCAN_RECEIPTS.get() or {}
            result = {'status': 'ok', 'findings': [[str(item.path), item.reason] for item in findings],
                      'receipts': [[str(path), proof[0]] for path, proof in proofs.items()
                                   if path in allowed and proof[1] == secrets]}
        else:
            return 1
        outgoing.write(json.dumps(result, ensure_ascii=True, separators=(',', ':')).encode('utf-8'))
        outgoing.flush()
        return 0
    except Exception:
        # No exception text, paths, or credential values are written to logs.
        return 1
    finally:
        if token is not None:
            _SCAN_RECEIPTS.reset(token)


def _artifact_text(path: Path, *, customer_wording: bool = False) -> str:
    return _artifact_bytes_text(path.read_bytes(), path.suffix.lower(), customer_wording=customer_wording)


@lru_cache(maxsize=1)
def _default_docx_thumbnail_sha() -> str:
    import docx
    template = Path(docx.__file__).parent / "templates" / "default.docx"
    with zipfile.ZipFile(template) as archive:
        return hashlib.sha256(archive.read("docProps/thumbnail.jpeg")).hexdigest()


def _pdf_info_projection(document: Any) -> dict[str, Any] | None:
    """Decode trailer.Info only; document.metadata omits arbitrary Info keys."""
    import pymupdf

    api = pymupdf.mupdf
    pdf = api.PdfDocument(document.this)
    root = api.pdf_dict_gets(api.pdf_trailer(pdf), "Info")
    node_count = 0
    text_chars = 0
    reference_stack: set[int] = set()

    def text(value: str) -> str:
        nonlocal text_chars
        text_chars += len(value)
        if text_chars > PDF_INFO_TEXT_LIMIT:
            raise ValueError("PDF Info text budget exceeded")
        return value

    def visit(value: Any, depth: int) -> Any:
        nonlocal node_count
        node_count += 1
        if depth > 8 or node_count > 512:
            raise ValueError("PDF Info traversal budget exceeded")
        if not value.m_internal:
            return None
        if api.pdf_is_indirect(value):
            xref = api.pdf_to_num(value)
            if xref in reference_stack or not 0 < xref < document.xref_length():
                raise ValueError("PDF Info cyclic or invalid reference")
            if document.xref_is_stream(xref):
                raise ValueError("PDF Info stream cannot be scanned")
            reference_stack.add(xref)
            try:
                resolved = api.pdf_load_object(pdf, xref)
                if not resolved.m_internal:
                    raise ValueError("PDF Info unresolved reference")
                return visit(resolved, depth + 1)
            finally:
                reference_stack.remove(xref)
        if api.pdf_is_null(value):
            return None
        if api.pdf_is_dict(value):
            return {text(api.pdf_to_name(api.pdf_dict_get_key(value, index))): visit(api.pdf_dict_get_val(value, index), depth + 1)
                    for index in range(api.pdf_dict_len(value))}
        if api.pdf_is_array(value):
            return [visit(api.pdf_array_get(value, index), depth + 1) for index in range(api.pdf_array_len(value))]
        if api.pdf_is_string(value):
            return text(api.pdf_to_text_string(value))
        if api.pdf_is_name(value):
            return text(api.pdf_to_name(value))
        if api.pdf_is_bool(value):
            return bool(api.pdf_to_bool(value))
        if api.pdf_is_int(value):
            return api.pdf_to_int64(value)
        if api.pdf_is_real(value):
            return api.pdf_to_real(value)
        raise ValueError("PDF Info value type cannot be scanned")

    info = visit(root, 0)
    if info is not None and not isinstance(info, dict):
        raise ValueError("PDF Info must be a dictionary")
    return info


def _artifact_bytes_text(content: bytes, suffix: str, depth: int = 0, *, customer_wording: bool = False) -> str:
    if depth > 8:
        raise ValueError("nested artifact depth limit reached")
    if suffix in {".docx", ".zip"}:
        chunks = []
        with zipfile.ZipFile(io.BytesIO(content)) as archive:
            if archive.testzip() is not None:
                raise ValueError("archive integrity check failed")
            for name in archive.namelist():
                if name.endswith("/"):
                    continue
                if not customer_wording:
                    chunks.append(name)
                member_suffix = ".rels" if name.rsplit("/", 1)[-1] == ".rels" else Path(name).suffix.lower()
                if suffix == ".docx" and name == "docProps/thumbnail.jpeg":
                    if hashlib.sha256(archive.read(name)).hexdigest() == _default_docx_thumbnail_sha():
                        continue
                    raise ValueError("DOCX thumbnail cannot be scanned")
                if suffix == ".docx" and name.startswith(("word/media/", "word/embeddings/")) and not name.endswith("/"):
                    from vstacklens.resources import package_resource_path
                    logo = package_resource_path("assets", "icons", "vstacklens.png")
                    if name.startswith("word/media/") and logo.is_file() and hashlib.sha256(archive.read(name)).digest() == hashlib.sha256(logo.read_bytes()).digest():
                        continue
                    raise ValueError("embedded media cannot be scanned")
                if member_suffix in {".xml", ".rels"}:
                    raw = archive.read(name)
                    root = ElementTree.fromstring(raw)
                    chunks.extend(["".join(root.itertext()), raw.decode("utf-8")])
                elif member_suffix in {".html", ".json", ".ndjson", ".txt", ".md", ".js", ".css", ".svg", ".docx", ".pdf", ".zip"}:
                    chunks.append(_artifact_bytes_text(archive.read(name), member_suffix, depth + 1, customer_wording=customer_wording))
                else:
                    raise ValueError("archive member format cannot be scanned")
        if not chunks:
            raise ValueError("archive has no scannable content")
        return "\n".join(chunks)
    if suffix == ".pdf":
        import pymupdf
        with pymupdf.open(stream=content, filetype="pdf") as document:
            if document.needs_pass:
                raise ValueError("encrypted PDF cannot be scanned")
            texts = [page.get_text() for page in document]
            if any(not text.strip() and page.get_images() for text, page in zip(texts, document)):
                raise ValueError("PDF image-only page cannot be scanned")
            if not any(text.strip() for text in texts):
                raise ValueError("PDF has no readable text; scan is unavailable")
            # These two values are computed by the parser, rather than stored
            # document metadata. In particular format='PDF 1.7' is not wording
            # supplied by the report. Keep all actual metadata and attachments.
            metadata = {key: value for key, value in document.metadata.items() if key not in {"format", "encryption"}}
            texts.append(json.dumps(metadata, ensure_ascii=False))
            # Preserve actual custom keys and decoded string values, including
            # indirect/nested fields. Limits and unsupported representations
            # raise instead of silently accepting an incompletely scanned PDF.
            texts.append(json.dumps(_pdf_info_projection(document), ensure_ascii=False))
            xmp = document.get_xml_metadata()
            if xmp:
                root = ElementTree.fromstring(xmp)
                if customer_wording:
                    for node in root.iter():
                        if node.tag == "{http://purl.org/dc/elements/1.1/}format" and (node.text or "").strip().lower() == "application/pdf":
                            node.text = ""  # Standard MIME descriptor, not report wording; raw XMP is still security-scanned.
                texts.append(" ".join(root.itertext()))
                texts.extend(value for node in root.iter() for value in node.attrib.values())
                if not customer_wording:
                    texts.append(xmp)
            for name in document.embfile_names():
                texts.extend([name, json.dumps(document.embfile_info(name), ensure_ascii=False)])
                texts.append(_artifact_bytes_text(document.embfile_get(name), Path(name).suffix.lower(), depth + 1, customer_wording=customer_wording))
            return "\n".join(texts)
    if suffix == ".json":
        return json.dumps(json.loads(content.decode("utf-8")), ensure_ascii=False)
    if suffix == ".ndjson":
        return "\n".join(json.dumps(json.loads(line), ensure_ascii=False) for line in content.decode("utf-8").splitlines() if line.strip())
    if suffix in {".md", ".html", ".txt", ".log", ".xml", ".rels", ".js", ".css", ".svg"}:
        return content.decode("utf-8")
    raise ValueError("artifact format cannot be scanned")


def ensure_artifacts_safe(paths: list[Path], *, secrets: tuple[str, ...] = ()) -> None:
    findings = scan_artifacts(paths, secrets=secrets, customer_copy=False)
    if findings:
        raise UnsafeArtifactError(findings)


def _docx_table_text(path: Path) -> str:
    document = Document(path)
    return "\n".join(cell.text for table in document.tables for row in table.rows for cell in row.cells)


def _zip_text(path: Path) -> str:
    return _artifact_bytes_text(path.read_bytes(), ".zip")


def summarize_scan_findings(findings: list[ArtifactScanFinding]) -> list[dict[str, str]]:
    return [{"file": finding.path.name, "reason": finding.reason} for finding in findings]


def json_summary(value: Any) -> str:
    return sanitize_text(json.dumps(value, ensure_ascii=False, indent=2))
