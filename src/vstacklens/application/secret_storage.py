"""Per-Windows-user DPAPI protection; never fall back to plaintext storage."""
from __future__ import annotations

import base64
import ctypes
from ctypes import wintypes
import sys


class SecretProtectionError(RuntimeError):
    pass


class _Blob(ctypes.Structure):
    _fields_ = [('cbData', wintypes.DWORD), ('pbData', ctypes.POINTER(ctypes.c_ubyte))]


def _transform(data: bytes, *, protect: bool) -> bytes:
    if sys.platform != 'win32':
        raise SecretProtectionError('当前系统不支持 Windows 用户密钥保护，未保存密钥。')
    crypt = ctypes.WinDLL('crypt32', use_last_error=True)
    kernel = ctypes.WinDLL('kernel32', use_last_error=True)
    kernel.LocalFree.argtypes = [ctypes.c_void_p]
    kernel.LocalFree.restype = ctypes.c_void_p
    buffer = (ctypes.c_ubyte * len(data)).from_buffer_copy(data)
    source = _Blob(len(data), ctypes.cast(buffer, ctypes.POINTER(ctypes.c_ubyte)))
    result = _Blob()
    if protect:
        fn = crypt.CryptProtectData
        fn.argtypes = [ctypes.POINTER(_Blob), wintypes.LPCWSTR, ctypes.c_void_p, ctypes.c_void_p,
                       ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(_Blob)]
    else:
        fn = crypt.CryptUnprotectData
        fn.argtypes = [ctypes.POINTER(_Blob), ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p,
                       ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(_Blob)]
    fn.restype = wintypes.BOOL
    if not fn(ctypes.byref(source), None, None, None, None, 1, ctypes.byref(result)):
        raise SecretProtectionError('无法使用当前 Windows 用户保护或读取密钥。')
    try:
        return ctypes.string_at(result.pbData, result.cbData)
    finally:
        kernel.LocalFree(result.pbData)


def protect_secret(value: str) -> str:
    if not value:
        return ''
    return base64.b64encode(_transform(value.encode('utf-8'), protect=True)).decode('ascii')


def unprotect_secret(value: str) -> str:
    if not value:
        return ''
    try:
        return _transform(base64.b64decode(value, validate=True), protect=False).decode('utf-8')
    except (ValueError, UnicodeDecodeError) as exc:
        raise SecretProtectionError('保存的密钥无法解码，请重新输入。') from exc
