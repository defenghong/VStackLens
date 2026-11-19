"""Offline report templates consume a saved view, never raw collectors or rules."""
from __future__ import annotations

import json
from copy import deepcopy
from html import escape
from pathlib import Path

from vstacklens.application.artifact_publish import staged_report
from vstacklens.application.artifact_safety import ensure_artifacts_safe
from vstacklens.application.report_names import is_report_name, report_filename
from vstacklens.resources import package_resource_path


TEMPLATES = {'compatibility': 'compatibility.html.j2', 'deep': 'deep-inspection.html.j2'}
PLACEHOLDER = '__REPORT_VIEW_JSON__'


def validate_view(kind: str, view: dict) -> None:
    if kind not in TEMPLATES or not isinstance(view, dict):
        raise ValueError('报告视图类型无效')
    meta = view.get('meta')
    if not isinstance(meta, dict) or not is_report_name(meta.get('title')):
        raise ValueError('报告视图缺少冻结名称')
    fields = ('hosts', 'items', 'devices') if kind == 'compatibility' else ('findings', 'chains')
    if any(not isinstance(view.get(field), list) for field in fields):
        raise ValueError('报告视图缺少必要的明细数组')
    for finding in view.get('findings', []):
        if finding.get('layer') == 'trend' and finding.get('level') is None:
            continue
        if finding.get('level') not in {'P1', 'P2', 'P3'}:
            raise ValueError('资料不足不能作为已分级发现输出')


def embedded_json(view: dict) -> str:
    return json.dumps(view, ensure_ascii=False, separators=(',', ':')).replace(
        '<', '\\u003c').replace('>', '\\u003e').replace('&', '\\u0026')


def prepare_view(kind: str, view: dict) -> dict:
    validate_view(kind, view)
    result = deepcopy(view)
    meta = result['meta']
    banner = meta.get('banner') or meta.get('example') or ''
    meta['banner'] = str(banner)
    meta['example'] = str(banner)
    return result


def render_view(kind: str, view: dict) -> str:
    view = prepare_view(kind, view)
    template = package_resource_path('reports', 'templates', TEMPLATES[kind]).read_text(encoding='utf-8')
    if template.count(PLACEHOLDER) != 1:
        raise ValueError('报告模板数据入口无效')
    rendered = template.replace(PLACEHOLDER, embedded_json(view)).replace('__REPORT_TITLE__', escape(view['meta']['title']))
    if kind == 'deep':
        from vstacklens.reports.deep_report_check import PLACEHOLDER as copy_placeholder, public_html

        rendered = rendered.replace(copy_placeholder, public_html(view), 1)
    return rendered


def _wording_audit(kind: str, view: dict) -> dict:
    from vstacklens.reports.report_check import audit_view

    if kind == 'deep':
        from vstacklens.reports.deep_report_check import audit_deep_view

        return audit_deep_view(view)
    return audit_view(view)


def write_view_stage(kind: str, view: dict, stage: Path, *, source=None, source_alias=None, secrets=()) -> Path:
    """Write into an owned private stage; the owning transaction publishes it."""
    from vstacklens.reports.report_check import save_check
    stage = Path(stage)
    view = prepare_view(kind, view)
    name = report_filename(view['meta']['title'], '.html')
    data = stage / 'data'
    files = [stage / name, data / 'report_view.json', data / 'customer_report_payload.json']
    if source_alias:
        if Path(source_alias).name != source_alias:
            raise ValueError('报告兼容数据文件名无效')
        files.append(stage / source_alias)
    if any(path.exists() for path in files):
        raise FileExistsError('拒绝覆盖已有报告或视图数据')
    data.mkdir(parents=True, exist_ok=True)
    audit = _wording_audit(kind, view)
    save_check(audit, stage)
    (data / 'report_view.json').write_text(json.dumps(view, ensure_ascii=False, indent=2), encoding='utf-8')
    if source is not None:
        serialized = json.dumps(source, ensure_ascii=False, indent=2)
        (data / 'customer_report_payload.json').write_text(serialized, encoding='utf-8')
        if source_alias:
            (stage / source_alias).write_text(serialized, encoding='utf-8')
    rendered = render_view(kind, view)
    (stage / name).write_text(rendered, encoding='utf-8')
    if kind == 'deep':
        from vstacklens.reports.deep_report_check import html_checks

        checked = html_checks(view, rendered)
        audit['formats'] = {'html': checked}
        audit['issues'].extend(checked['issues'])
        save_check(audit, stage, strict=False)
    ensure_artifacts_safe([path for path in stage.rglob('*') if path.is_file()], secrets=tuple(secrets))
    return stage / name


def write_view_report(kind: str, view: dict, destination: Path, *, source=None, source_alias=None, secrets=()) -> Path:
    """Publish HTML and its exact re-renderable input with the existing safety gate."""
    view = prepare_view(kind, view)
    from vstacklens.reports.report_check import save_check, strict_checks
    audit = _wording_audit(kind, view)
    if audit['issues'] and strict_checks():
        # A development failure keeps only its audit, never a customer HTML.
        save_check(audit, destination, strict=True)
    name = report_filename(view['meta']['title'], '.html')
    with staged_report(destination) as (stage, target):
        write_view_stage(kind, view, stage, source=source, source_alias=source_alias, secrets=secrets)
    return target / name
