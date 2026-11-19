"""Explicitly selected operational evidence; never package the data directory."""
from __future__ import annotations

from datetime import datetime, timezone
import json
import os
from pathlib import Path
import platform
import re
import tempfile
import zipfile

from vstacklens import __version__
from vstacklens.application.artifact_safety import ensure_artifacts_safe, redact_credentials


def _safe_log_projection(text: str) -> str:
    """Project known operational markers, never arbitrary legacy log values.

    Older logs may contain an unlabelled password that cannot be recognized
    after restart. Their free text is therefore not exported automatically.
    """
    output = ['旧日志按安全字段投影；未能确认安全的原始文字未导出。']
    for line in text.splitlines():
        stamp = re.match(r'^(\d{4}-\d\d-\d\d[ T]\d\d:\d\d:\d\d(?:[,.]\d+)?)\s+(DEBUG|INFO|WARNING|ERROR|CRITICAL)', line)
        if not stamp:
            frame = re.match(r'^\s*File "([^"\r\n]+)", line (\d+) in ([\w.<>-]+)\s*$', line)
            thread = re.match(r'^(Current thread|Thread) 0x[0-9a-fA-F]+', line)
            if frame:
                name = Path(frame.group(1).replace('\\', '/')).name
                output.append('崩溃堆栈 ' + name + ':' + frame.group(2) + ':' + frame.group(3))
            elif thread:
                output.append('崩溃线程 ' + thread.group(1))
            continue
        prefix = stamp.group(1) + ' ' + stamp.group(2)
        progress = re.search(r'\bstage=([A-Za-z0-9_:/.-]{1,120})\s+percent=(\d{1,3})\b', line)
        if progress:
            output.append(prefix + ' 巡检阶段=' + progress.group(1) + ' 进度=' + progress.group(2) + '%')
            continue
        if '界面卡顿超过' in line or '界面恢复：卡顿' in line:
            duration = re.search(r'(?:超过|卡顿)\s*(\d+(?:\.\d+)?)\s*秒', line)
            frames = re.findall(r'([^\r\n]*?\.py):(\d+):([A-Za-z_][A-Za-z_0-9]*)', line)
            safe_frames = [Path(path.strip().split(' <- ')[-1].replace('\\', '/')).name + ':' + number + ':' + function
                           for path, number, function in frames]
            output.append(prefix + (' 界面卡顿 ' + duration.group(1) + ' 秒' if duration else ' 界面卡顿记录')
                          + (' 栈=' + ' <- '.join(safe_frames) if safe_frames else ''))
            continue
        if stamp.group(2) in {'ERROR', 'CRITICAL', 'WARNING'}:
            error_type = re.search(r'(?:异常类型|类型)=([A-Za-z_][A-Za-z_0-9]{0,79})', line)
            stage = re.search(r'阶段=([A-Za-z_0-9:/.\-\u4e00-\u9fff]{1,80})', line)
            reason = next((word for word in ('权限不足', '读取超时', '内存不足', '文件不存在', '操作超时', '系统或文件操作失败')
                           if word in line), '')
            output.append(prefix + (' 阶段=' + stage.group(1) if stage else '')
                          + (' 类型=' + error_type.group(1) if error_type else '')
                          + (' 原因=' + reason if reason else ' 详细原因未安全导出'))
    return '\n'.join(output) + '\n'


def _safe_engineering_projection(text: str) -> str:
    if not text.startswith('# VStackLens 工程诊断'):
        raise ValueError('工程诊断文件格式不受支持，未导出诊断包。')
    output = ['# VStackLens 工程诊断', '', '仅导出可验证的数值摘要；原始自由文本未自动导出。']
    for line in text.splitlines():
        if re.fullmatch(r'- (?:采集 warning 数量|passed|failed|unavailable|not_applicable|error)：\d+', line):
            output.append(line)
    return '\n'.join(output) + '\n'


def export_diagnostic_bundle(destination: Path, *, log_dir: Path, report_root: Path,
                             recent_runs: int = 5, secrets: tuple[str, ...] = ()) -> Path:
    """Export logs and recent generated engineering summaries, with a safety gate.

    Callers should provide active session secrets for exact-value redaction.
    Customer reports, databases, configurations and arbitrary files are excluded.
    """
    if not 1 <= recent_runs <= 50:
        raise ValueError('诊断包的近期记录数量必须在 1 至 50 之间。')
    destination, log_dir, report_root = Path(destination), Path(log_dir), Path(report_root)
    if destination.exists():
        raise FileExistsError('诊断包目标已存在，拒绝覆盖。')
    destination.parent.mkdir(parents=True, exist_ok=True)
    logs = []
    if log_dir.is_dir():
        logs = [p for p in log_dir.iterdir() if p.is_file() and not p.is_symlink()
                and (p.name == 'vstacklens-desktop.log' or p.name.startswith('vstacklens-desktop.log.')
                     or (p.name.startswith('crash-') and p.suffix == '.log'))]
    summaries = []
    if report_root.is_dir():
        root = report_root.resolve()
        summaries = [p for p in report_root.rglob('engineering_diagnostics.md')
                     if p.is_file() and not p.is_symlink() and p.resolve().is_relative_to(root)]
        summaries.sort(key=lambda p: p.stat().st_mtime_ns, reverse=True)
        summaries = summaries[:recent_runs]
    metadata = {'software_version': __version__, 'platform': platform.platform(),
                'python': platform.python_version(), 'exported_at_utc': datetime.now(timezone.utc).isoformat()}
    try:
        from vstacklens.core.build_info import read_build_info
        metadata['build'] = read_build_info()
    except ImportError:
        metadata['build'] = {'status': '未记录'}
    with tempfile.TemporaryDirectory(prefix='.diagnostics-', dir=destination.parent) as directory:
        candidate = Path(directory) / 'diagnostics.zip'
        with zipfile.ZipFile(candidate, 'w', compression=zipfile.ZIP_DEFLATED) as archive:
            archive.writestr('metadata.json', json.dumps(metadata, ensure_ascii=False, indent=2))
            for index, path in enumerate(sorted(logs, key=lambda p: p.name)):
                text = path.read_text(encoding='utf-8', errors='strict')
                archive.writestr(f'logs/log-{index + 1}.txt', redact_credentials(_safe_log_projection(text), *secrets))
            for index, path in enumerate(summaries):
                text = path.read_text(encoding='utf-8', errors='strict')
                archive.writestr(f'diagnostics/run-{index + 1}.md', redact_credentials(_safe_engineering_projection(text), *secrets))
        ensure_artifacts_safe([candidate], secrets=secrets)
        os.rename(candidate, destination)
    return destination
