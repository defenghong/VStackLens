"""Optional, isolated Microsoft Word TOC update, with an always-valid fallback."""
from __future__ import annotations

import ctypes
from ctypes import wintypes
from contextlib import contextmanager
from contextvars import ContextVar
from copy import deepcopy
import json
import logging
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import time
import uuid
from zipfile import ZipFile
from io import BytesIO
from xml.etree import ElementTree as ET

LOG = logging.getLogger('vstacklens.report_generation')
_NATIVE_WORD_WAIT = ContextVar('vstacklens_native_word_wait', default=None)


@contextmanager
def notify_native_word_wait(callback):
    """Signal when report data is no longer read and native Word is starting."""
    token = _NATIVE_WORD_WAIT.set(callback)
    try:
        yield
    finally:
        _NATIVE_WORD_WAIT.reset(token)


def _notify_native_word_wait() -> None:
    callback = _NATIVE_WORD_WAIT.get()
    if callback is not None:
        try:
            callback()
        except Exception:
            LOG.warning('Word 并行准备通知失败，继续原有目录更新。')

WORKER = r'''
param([string]$DocumentPath, [string]$StatePath, [string]$FirstPassPath)
$ErrorActionPreference='Stop'
$prior=@(Get-Process WINWORD -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Id)
$app=$null;$doc=$null;$blank=$null;$window=$null;$owned=$false;$shared=$false;$state=@{status='starting';owned=$false}
function Save-State { $state | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $StatePath -Encoding UTF8 }
try {
 Save-State
 Add-Type -TypeDefinition 'using System; using System.Runtime.InteropServices; public static class WordWindowOwner { [DllImport("user32.dll")] public static extern uint GetWindowThreadProcessId(IntPtr hWnd, out uint pid); }'
 $app=New-Object -ComObject Word.Application
 if($app.UserControl -or $app.Visible){$shared=$true;throw 'Refuse a user-controlled or visible Word session'}
 # Do not change application settings or create a document in an existing
 # hidden Word session belonging to another task.
 $created=@()
 for($i=0;$i -lt 10;$i++){
  $created=@(Get-Process WINWORD -ErrorAction SilentlyContinue | Where-Object {$prior -notcontains $_.Id})
  if($created.Count -gt 0){break}
  Start-Sleep -Milliseconds 100
 }
 if($created.Count -ne 1){$shared=$true;throw 'No uniquely new private Word process'}
 $expectedPid=[int]$created[0].Id
 $app.Visible=$false
 $app.DisplayAlerts=0
 $app.AutomationSecurity=3
 # Unlike Excel, Word exposes the HWND on a Window, not Application.
 # Bootstrap one private blank document without showing a window.
 $blank=$app.Documents.Add()
 $window=$blank.ActiveWindow
 [uint32]$wordPid=0
 [void][WordWindowOwner]::GetWindowThreadProcessId([IntPtr]$window.Hwnd,[ref]$wordPid)
 if($wordPid -eq 0 -or [int]$wordPid -ne $expectedPid -or $prior -contains [int]$wordPid){$shared=$true;throw 'No new privately owned Word instance; do not modify an existing user session'}
 $owned=$true
 $state=@{status='owned';owned=$true;pid=[int]$wordPid;creation_filetime=(Get-Process -Id $wordPid).StartTime.ToFileTimeUtc()}
 Save-State
 $app.Visible=$false
 $app.DisplayAlerts=0
 $app.AutomationSecurity=3
 $blank.Close(0)
 [void][Runtime.InteropServices.Marshal]::FinalReleaseComObject($window);$window=$null
 [void][Runtime.InteropServices.Marshal]::FinalReleaseComObject($blank);$blank=$null
 $doc=$app.Documents.Open($DocumentPath,$false,$false,$false)
 $doc.Repaginate()
 foreach($toc in $doc.TablesOfContents){$toc.Update()}
 [void]$doc.Fields.Update()
 $doc.Repaginate()
 foreach($toc in $doc.TablesOfContents){$toc.Update()}
 $doc.Save()
 $state.has_toc=($doc.TablesOfContents.Count -gt 0)
 if($state.has_toc){
  # Word can repaginate a newly populated TOC differently after its first
  # save/reopen, even in the same private process and print view.
  $doc.Close(0)
  [void][Runtime.InteropServices.Marshal]::FinalReleaseComObject($doc);$doc=$null
  if(-not $FirstPassPath -or (Test-Path -LiteralPath $FirstPassPath)){throw 'TOC first-pass path is unavailable'}
  [IO.File]::Copy($DocumentPath,$FirstPassPath,$false)
  $doc=$app.Documents.Open($DocumentPath,$false,$false,$false)
  $doc.Repaginate()
  foreach($toc in $doc.TablesOfContents){$toc.UpdatePageNumbers()}
  $doc.Save()
 }
 $state.status='updated';Save-State
} catch {
 $state.status='fallback';$state.reason=$_.Exception.Message;Save-State
} finally {
 if($null -ne $blank){try{$blank.Close(0)}catch{}}
 if($owned){
  if($null -ne $doc){try{$doc.Close(0)}catch{}}
  if($null -ne $app){try{$app.Quit(0)}catch{}}
 } elseif($null -ne $app -and -not $shared -and $prior.Count -eq 0){
  try{$app.Quit(0)}catch{}
 }
 if($null -ne $window){[void][Runtime.InteropServices.Marshal]::FinalReleaseComObject($window)}
 if($null -ne $blank){[void][Runtime.InteropServices.Marshal]::FinalReleaseComObject($blank)}
 if($null -ne $doc){[void][Runtime.InteropServices.Marshal]::FinalReleaseComObject($doc)}
 if($null -ne $app){[void][Runtime.InteropServices.Marshal]::FinalReleaseComObject($app)}
 [GC]::Collect();[GC]::WaitForPendingFinalizers()
}
'''


def word_executable() -> Path | None:
    if sys.platform != 'win32':
        return None
    import winreg
    for view in (winreg.KEY_WOW64_64KEY, winreg.KEY_WOW64_32KEY):
        try:
            with winreg.OpenKey(winreg.HKEY_CLASSES_ROOT, 'Word.Application\\CLSID', 0, winreg.KEY_READ | view) as key:
                clsid = winreg.QueryValue(key, None)
            with winreg.OpenKey(winreg.HKEY_CLASSES_ROOT, f'CLSID\\{clsid}\\LocalServer32', 0, winreg.KEY_READ | view) as key:
                command = winreg.QueryValue(key, None)
            match = re.match(r'^"?(.+?WINWORD\.EXE)"?(?:\s|$)', command, flags=re.I)
            if match and Path(match.group(1)).is_file():
                return Path(match.group(1))
        except (OSError, ValueError):
            continue
    return None


def _creation_time(pid: int) -> int | None:
    if sys.platform != 'win32':
        return None
    kernel = ctypes.WinDLL('kernel32', use_last_error=True)
    kernel.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    kernel.OpenProcess.restype = wintypes.HANDLE
    kernel.GetProcessTimes.argtypes = [wintypes.HANDLE, *([ctypes.POINTER(wintypes.FILETIME)] * 4)]
    kernel.GetProcessTimes.restype = wintypes.BOOL
    kernel.GetExitCodeProcess.argtypes = [wintypes.HANDLE,ctypes.POINTER(wintypes.DWORD)]
    kernel.GetExitCodeProcess.restype = wintypes.BOOL
    kernel.CloseHandle.argtypes = [wintypes.HANDLE]
    handle = kernel.OpenProcess(0x1000, False, pid)
    if not handle:
        return None if ctypes.get_last_error() in (87,1168) else -1
    try:
        status=wintypes.DWORD()
        if not kernel.GetExitCodeProcess(handle,ctypes.byref(status)):
            return -1
        if status.value!=259:
            return None # A terminated process object can still have open handles.
        values = [wintypes.FILETIME() for _ in range(4)]
        if not kernel.GetProcessTimes(handle, *(ctypes.byref(v) for v in values)):
            return -1
        return (values[0].dwHighDateTime << 32) | values[0].dwLowDateTime
    finally:
        kernel.CloseHandle(handle)


def _cleanup_owned(state: dict) -> bool:
    if not state.get('owned') or not state.get('pid'):
        return True
    pid, expected = int(state['pid']), int(state.get('creation_filetime') or 0)
    actual = _creation_time(pid)
    if actual==-1:
        return False
    if actual is None or actual != expected:
        return True  # Ended or PID reused; never touch a different process.
    # Quit may be asynchronous. Give the private instance a short grace period.
    for _ in range(10):
        identity=_creation_time(pid)
        if identity==-1:return False
        if identity != expected:
            return True
        time.sleep(0.1)
    subprocess.run(['taskkill.exe', '/PID', str(pid), '/T', '/F'], capture_output=True, timeout=10,
                   creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))
    for _ in range(40):
        identity=_creation_time(pid)
        if identity==-1:return False
        if identity != expected:
            return True
        time.sleep(0.1)
    return False


_W = '{http://schemas.openxmlformats.org/wordprocessingml/2006/main}'
_TOC_STYLE = re.compile(r'(?i)toc[1-9]')
_TOC_BOOKMARK = re.compile(r'_Toc\d+')
_WORD_TEXT_PART = re.compile(r'word/(?:header\d+|footer\d+|footnotes|endnotes)\.xml')


def _xml_signature(node, *, ignore_font_hint: bool = False):
    if node is None:
        return None
    attrs = tuple(sorted((name, value) for name, value in node.attrib.items()
                         if not (ignore_font_hint and node.tag == _W + 'rFonts' and name == _W + 'hint')))
    children = tuple(signature for child in node
                     if (signature := _xml_signature(child, ignore_font_hint=ignore_font_hint)) is not None)
    if ignore_font_hint and node.tag in {_W + 'rFonts', _W + 'rPr'} and not attrs and not children and not (node.text or '').strip():
        return None
    return node.tag, attrs, node.text or '', children


def _toc_paragraphs(document):
    rows = []
    for paragraph in document.iter(_W + 'p'):
        style = paragraph.find('./' + _W + 'pPr/' + _W + 'pStyle')
        style_id = style.get(_W + 'val', '') if style is not None else ''
        if _TOC_STYLE.fullmatch(style_id):
            rows.append(paragraph)
    return rows


def _paragraph_text_without_toc_page(paragraph):
    nodes = list(paragraph.iter(_W + 't'))
    skip = None
    style = paragraph.find('./' + _W + 'pPr/' + _W + 'pStyle')
    style_id = style.get(_W + 'val', '') if style is not None else ''
    if _TOC_STYLE.fullmatch(style_id):
        present = [index for index, node in enumerate(nodes) if (node.text or '').strip()]
        if not present or not re.fullmatch(r'\d+', (nodes[present[-1]].text or '').strip()):
            raise ValueError('无法安全核对目录页码，已保留原报告。')
        skip = present[-1]
    return ''.join(node.text or '' for index, node in enumerate(nodes) if index != skip)


def _toc_identity(document, paragraphs):
    targets = {}
    for index, paragraph in enumerate(document.iter(_W + 'p')):
        heading = ''.join(node.text or '' for node in paragraph.iter(_W + 't'))
        for bookmark in paragraph.iter(_W + 'bookmarkStart'):
            name = bookmark.get(_W + 'name', '')
            if _TOC_BOOKMARK.fullmatch(name):
                if name in targets:
                    raise ValueError('目录书签重复，已保留原报告。')
                targets[name] = (index, heading)
    result = []
    for paragraph in paragraphs:
        style = paragraph.find('./' + _W + 'pPr/' + _W + 'pStyle').get(_W + 'val', '')
        instructions = ' '.join(node.text or '' for node in paragraph.iter(_W + 'instrText'))
        refs = _TOC_BOOKMARK.findall(instructions)
        if not refs:
            refs = [node.get(_W + 'anchor', '') for node in paragraph.iter(_W + 'hyperlink')
                    if _TOC_BOOKMARK.fullmatch(node.get(_W + 'anchor', ''))]
        if len(refs) != 1 or refs[0] not in targets:
            raise ValueError('目录链接无法安全核对，已保留原报告。')
        result.append((style, _paragraph_text_without_toc_page(paragraph), refs[0], targets[refs[0]]))
    return result


def _visible_text(archive, document):
    names = sorted(name for name in archive.namelist() if _WORD_TEXT_PART.fullmatch(name))
    parts = {'word/document.xml': [_paragraph_text_without_toc_page(p) for p in document.iter(_W + 'p')]}
    for name in names:
        root = ET.fromstring(archive.read(name))
        parts[name] = [''.join(node.text or '' for node in paragraph.iter(_W + 't')) for paragraph in root.iter(_W + 'p')]
    return parts


def _toc_styles(archive):
    root = ET.fromstring(archive.read('word/styles.xml'))
    return {style.get(_W + 'styleId', ''): _xml_signature(style)
            for style in root.iter(_W + 'style') if _TOC_STYLE.fullmatch(style.get(_W + 'styleId', ''))}


def _preserve_toc_font_hints(first_pass: ZipFile, updated: ZipFile) -> bytes:
    """Keep native TOC presentation while allowing only page-number changes."""
    from lxml import etree
    parser = etree.XMLParser(resolve_entities=False, no_network=True, load_dtd=False)
    before = etree.fromstring(first_pass.read('word/document.xml'), parser)
    after = etree.fromstring(updated.read('word/document.xml'), parser)
    old_rows, new_rows = _toc_paragraphs(before), _toc_paragraphs(after)
    if not old_rows or len(old_rows) != len(new_rows):
        raise ValueError('目录条目数量发生变化，已保留原报告。')
    if _toc_identity(before, old_rows) != _toc_identity(after, new_rows):
        raise ValueError('目录条目或链接发生变化，已保留原报告。')
    if _toc_styles(first_pass) != _toc_styles(updated) or _visible_text(first_pass, before) != _visible_text(updated, after):
        raise ValueError('报告文字或目录样式发生变化，已保留原报告。')
    for old, new in zip(old_rows, new_rows):
        old_ppr, new_ppr = old.find(_W + 'pPr'), new.find(_W + 'pPr')
        if _xml_signature(old_ppr, ignore_font_hint=True) != _xml_signature(new_ppr, ignore_font_hint=True):
            raise ValueError('目录段落样式发生变化，已保留原报告。')
        if old_ppr is None or new_ppr is None:
            raise ValueError('目录字体样式无法核对，已保留原报告。')
        # Word may drop the entire rFonts node when its only value was the
        # East Asian hint. Restore the verified first-pass paragraph properties.
        new.replace(new_ppr, deepcopy(old_ppr))
    return etree.tostring(after, encoding='utf-8', xml_declaration=True, standalone=True)


def update_word_toc(path: Path, *, timeout: float = 30) -> dict:
    """Never fail report delivery just because an optional layout engine fails."""
    path = Path(path)
    original = path.read_bytes()
    result = {'mode': 'open_on_update', 'reason': '', 'owned_process_exited': True}
    if os.environ.get('VSTACKLENS_WORD_TOC_MODE') == 'disabled':
        result['reason'] = 'disabled_for_automatic_tests'
    elif word_executable() is None:
        result['reason'] = 'microsoft_word_not_installed'
    else:
        state = {}
        timed_out = False
        try:
            with tempfile.TemporaryDirectory(prefix='vsl-word-toc-') as temporary:
                root = Path(temporary)
                candidate=root/'report.docx'
                first_pass=root/'first-pass.docx'
                shutil.copy2(path,candidate)
                script, state_file = root / 'update.ps1', root / 'state.json'
                script.write_text(WORKER, 'utf-8-sig')
                command = ['powershell.exe', '-NoProfile', '-NonInteractive', '-File', str(script),
                           '-DocumentPath', str(candidate), '-StatePath', str(state_file),
                           '-FirstPassPath', str(first_pass)]
                try:
                    _notify_native_word_wait()
                    process = subprocess.run(command, capture_output=True, timeout=timeout,
                                             creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))
                    result['reason'] = 'word_worker_failed' if process.returncode else 'word_update_failed'
                except subprocess.TimeoutExpired:
                    timed_out=True
                    result['reason'] = 'word_update_timeout'
                    result['owned_process_exited'] = False
                finally:
                    if state_file.exists():
                        state = json.loads(state_file.read_text('utf-8-sig'))
                    if timed_out and not state.get('owned'):
                        # The worker may have timed out before recording a PID;
                        # never claim exit or kill an unidentified Word process.
                        result['owned_process_exited'] = False
                        result['reason'] = 'word_update_timeout_ownership_unconfirmed'
                    else:
                        result['owned_process_exited'] = _cleanup_owned(state)
                if state.get('status') == 'updated' and not timed_out and result['owned_process_exited']:
                    with ZipFile(candidate) as archive:
                        assert archive.testzip() is None
                        ET.fromstring(archive.read('word/document.xml'))
                    document_xml = None
                    if state.get('has_toc'):
                        with ZipFile(first_pass) as first, ZipFile(candidate) as updated:
                            document_xml = _preserve_toc_font_hints(first, updated)
                    # Preserve software metadata after Office updates its cache.
                    buffer=BytesIO()
                    with ZipFile(candidate) as source, ZipFile(buffer,'w') as target:
                        for info in source.infolist():
                            content=source.read(info.filename)
                            if info.filename=='word/document.xml' and document_xml is not None:
                                content=document_xml
                            elif info.filename=='docProps/core.xml':
                                # xsi:type contains a QName (dcterms:W3CDTF).
                                # Keep its namespace binding when updating metadata;
                                # ElementTree renames element prefixes but not this value.
                                from lxml import etree
                                metadata=etree.fromstring(content)
                                for element in metadata:
                                    if element.tag.rsplit('}',1)[-1] in {'creator','lastModifiedBy'}:
                                        element.text='VStackLens'
                                content=etree.tostring(metadata,encoding='utf-8',xml_declaration=True,standalone=True)
                            target.writestr(info,content)
                    candidate.write_bytes(buffer.getvalue())
                    from vstacklens.application.artifact_safety import scan_artifacts
                    if scan_artifacts([candidate], customer_copy=False):
                        result['reason']='native_output_failed_safety_scan_original_retained'
                    elif path.read_bytes()!=original:
                        result['reason']='generated_document_changed_no_overwrite'
                    else:
                        pending=path.with_name(path.name+'.toc-'+uuid.uuid4().hex)
                        try:
                            shutil.copy2(candidate,pending)
                            os.replace(pending,path)
                            # The candidate was already scanned; transfer its
                            # proof only after verifying the published bytes.
                            # A failed transfer simply triggers the normal scan.
                            try:
                                from vstacklens.application.artifact_safety import relocate_scan_receipts
                                relocate_scan_receipts(candidate, path)
                            except Exception:
                                LOG.warning('Word 扫描回执无法复用，将重新扫描。')
                        finally:
                            if pending.exists():pending.unlink()
                        result.update(mode='native_word',reason='table_of_contents_updated')
                elif state.get('reason'):
                    result['reason'] = state['reason']
        except Exception as error:
            if timed_out or result['mode'] == 'native_word':
                # A transient lock can prevent removal of our private temp
                # directory even after Word exits; preserve the real outcome.
                result['cleanup_warning'] = type(error).__name__
                LOG.warning('Word 收尾未完成：%s', type(error).__name__)
            else:
                result['reason'] = f'{type(error).__name__}: {error}'
    # Word only ever opens the private candidate. Every fallback leaves the
    # generated original (with its standard open-on-update TOC) byte-for-byte.
    LOG.info('Word TOC generation: %s', json.dumps(result, ensure_ascii=False))
    return result
