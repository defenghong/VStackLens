"""Compile specialist views with the registered standard PDF runtime and publisher."""
from __future__ import annotations

from collections import defaultdict
from copy import deepcopy
import ipaddress
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

from vstacklens.reports.pdf_report import PdfReportEngine
from vstacklens.reports.report_check import audit_view, save_check
from vstacklens.reports.report_template import prepare_view
from vstacklens.resources import package_resource_path


TEMPLATES = {'compatibility': 'compatibility-document.typ', 'deep': 'deep-inspection-document.typ'}


def compressed_addresses(addresses):
    groups, plain = defaultdict(list), []
    for address in set(addresses):
        try:
            parsed = ipaddress.ip_address(address)
        except ValueError:
            plain.append(str(address))
            continue
        if parsed.version != 4:
            plain.append(str(parsed))
            continue
        prefix, tail = str(parsed).rsplit('.', 1)
        groups[prefix].append(int(tail))
    result = []
    for prefix in sorted(groups, key=lambda p: tuple(int(n) for n in p.split('.'))):
        values = sorted(set(groups[prefix]))
        start = last = values[0]
        for value in [*values[1:], None]:
            if value is not None and value == last + 1:
                last = value
                continue
            result.append(f'{prefix}.{start}' + (f'–{last}' if last != start else ''))
            start = last = value
    return '、'.join(result + sorted(plain))


def host_groups(hosts, addresses=None):
    selected = set(addresses) if addresses is not None else None
    groups = defaultdict(list)
    for host in hosts:
        if selected is None or host['ip'] in selected:
            groups[host.get('cluster') or '资料不足'].append(host['ip'])
    return [{'cluster': cluster, 'count': len(set(ips)), 'addresses': compressed_addresses(ips)} for cluster, ips in sorted(groups.items())]


def pdf_view(kind, view):
    source = prepare_view(kind, view)
    result = deepcopy(source)
    if kind == 'compatibility':
        if not source['hosts']:
            raise ValueError('资料不足，没有可用于客户 PDF 的主机记录；HTML 保留供核对')
        result['host_groups'] = host_groups(source['hosts'])
        for item in result['items']:
            item['host_groups'] = host_groups(source['hosts'], item['hosts'])
            for field in ('evidence', 'verify', 'boundary'):
                item['presentation'].pop(field, None)
        for field in ('devices', 'notes', 'links'):
            result.pop(field, None)
    else:
        if source.get('summary', {}).get('data_state') == 'unavailable' and not source['findings']:
            raise ValueError('资料不足，无法生成有可信内容的客户 PDF；HTML 保留供核对')
        for finding in result['findings']:
            for field in ('evidence', 'verify', 'boundary'):
                finding.pop(field, None)
        for field in ('timeline', 'environment'):
            result.pop(field, None)
        result['meta']['scopeText'] = result['meta'].get('scopeText', '').replace(
            '见巡检范围与资料', '见配套 HTML 报告“巡检范围与资料”')
        result['summary']['limitations'] = [line.replace('见资料范围', '见配套 HTML 报告“巡检范围与资料”')
                                              for line in result['summary'].get('limitations', [])]
    return result


def render_specialist_pdf(kind, view, output_path, *, secrets=()):
    output_path = Path(output_path)
    if output_path.exists():
        raise FileExistsError('PDF 文件已存在，未覆盖历史产物')
    payload = pdf_view(kind, view)
    audit_builder = audit_view
    if kind == 'deep':
        from vstacklens.reports.deep_report_check import audit_deep_view

        audit_builder = audit_deep_view
    audit = audit_builder(view, html_counts=view.get('statistics'), pdf_counts=payload.get('statistics'))
    save_check(audit, output_path.parent)
    engine = PdfReportEngine()
    typst = engine._typst_binary()
    work_parent = engine._compilation_parent(output_path, typst)
    with tempfile.TemporaryDirectory(prefix='vsl-specialist-', dir=work_parent) as temporary:
        root = Path(temporary)
        template = TEMPLATES[kind]
        for name in (template, 'report-style.typ'):
            shutil.copy2(package_resource_path('reports', 'templates', name), root / name)
        (root / 'payload.json').write_text(json.dumps(payload, ensure_ascii=False), encoding='utf-8')
        command = [str(typst), 'compile', '--root', str(root), str(root / template), str(root / 'report.pdf')]
        fonts = Path(os.environ.get('VSTACKLENS_PDF_FONT_DIR', r'C:\Windows\Fonts'))
        if fonts.is_dir():
            command[2:2] = ['--font-path', str(fonts)]
        result = subprocess.run(command, cwd=root, capture_output=True, text=True, encoding='utf-8', errors='replace', timeout=180,
                                creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))
        if result.returncode or not (root / 'report.pdf').is_file():
            raise RuntimeError('PDF 未生成：' + (result.stderr or result.stdout or '编译未产生文件')[-2000:])
        engine._publish_pdf(root / 'report.pdf', output_path, secrets=secrets)
    return output_path
