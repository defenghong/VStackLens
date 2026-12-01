"""Offline HTML and Word from the saved bp-1 result, without rule evaluation."""
from __future__ import annotations

import json
import re
from html import escape
from pathlib import Path
from urllib.parse import urlsplit

from docx import Document
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.shared import Cm, Pt, RGBColor

from vstacklens.application.artifact_publish import staged_report
from vstacklens.application.artifact_safety import credential_reasons, ensure_artifacts_safe
from vstacklens.reports.customer_format import local_time_text
from vstacklens.resources import package_resource_path


CATEGORIES = [('network', '网络'), ('host', '主机'), ('cluster', '集群'), ('storage', '存储'),
              ('vm', '虚拟机'), ('vcenter', 'vCenter'), ('vsan', 'vSAN'), ('hardening', '安全加固')]
STATUS = {'passed': '符合', 'failed': '不符合', 'not_applicable': '不适用', 'unavailable': '无法判断'}
LEVELS = {'P1': 'P1 严重', 'P2': 'P2 重要', 'P3': 'P3 建议优化'}
COLORS = {'P1': 'B3261E', 'P2': 'A15C07', 'P3': '3F6688'}
MISSING = '未采集到'


def _dict(value):
    return value if isinstance(value, dict) else {}


def _rows(value):
    return [row for row in value if isinstance(row, dict)] if isinstance(value, list) else []


def _text(value):
    if value is None or value == '':
        return MISSING
    if isinstance(value, bool):
        return '是' if value else '否'
    if isinstance(value, dict):
        return '\n'.join(f'{key} = {_text(item)}' for key, item in value.items()) or '无'
    if isinstance(value, (list, tuple)):
        return '、'.join(_text(item) for item in value) or '无'
    text = re.sub(r'VSL-BP-\d+|\bKB\s*\d+\b', '', str(value), flags=re.I)
    return re.sub(r'\bP4\b', '内部项', text).strip() or MISSING


def _number(value):
    return value if type(value) is int and value >= 0 else None


def _link(value):
    try:
        url = urlsplit(str(value or ''))
        if url.scheme in {'http', 'https'} and url.hostname and not url.username and not url.password:
            return str(value)
    except ValueError:
        pass
    return ''


def _blocks(payload):
    """A common ordered content stream keeps both formats on the same facts."""
    meta, summary = _dict(payload.get('meta')), _dict(payload.get('summary'))
    blocks = []

    def heading(title, level=1):
        blocks.append({'kind': 'heading', 'text': title, 'level': level})

    def paragraph(value):
        blocks.append({'kind': 'paragraph', 'text': _text(value)})

    def table(title, headers, rows, widths=None):
        if not rows:
            paragraph(f'{title}未采集到。')
            return
        blocks.append({'kind': 'table', 'title': title, 'headers': headers,
                       'rows': [[_text(cell) for cell in row] for row in rows],
                       'widths': widths or [1] * len(headers)})

    blocks.append({'kind': 'title', 'text': 'VMware 最佳实践巡检报告'})
    for label, value in [('客户', meta.get('customer_name')), ('环境', meta.get('environment_name')),
                         ('vCenter', meta.get('vcenter')), ('vCenter 版本', meta.get('vcenter_version')),
                         ('采集时间', local_time_text(meta.get('collected_at'))), ('工具版本', meta.get('tool_version')),
                         ('规则包版本', meta.get('rulepack_version'))]:
        paragraph(f'{label}　{_text(value)}')
    heading('执行摘要')
    counts = {key: _number(summary.get(key)) for key in ('checked', 'passed', 'failed', 'not_applicable', 'unavailable')}
    if counts['failed'] == 0 and counts['unavailable'] == 0 and counts['passed'] and counts['checked'] == counts['passed']:
        paragraph('本次检查全部符合最佳实践要求。')
    elif counts['failed'] == 0 and counts['unavailable'] == 0 and counts['passed']:
        paragraph('本次适用且完成的检查全部符合最佳实践要求。')
    elif counts['failed'] == 0 and counts['unavailable']:
        paragraph('已完成检查未发现不符合项，仍有检查无法判断，详见采集说明。')
    elif counts['failed']:
        paragraph(f"本次发现 {counts['failed']} 项不符合，建议先处理下列严重和重要事项。")
    else:
        paragraph('本次尚无可确认的检查结论，请查看采集说明。')
    table('检查汇总', ['检查项数', '符合', '不符合', '不适用', '无法判断', '符合率'], [[
        counts['checked'], counts['passed'], counts['failed'], counts['not_applicable'], counts['unavailable'],
        (f"{100 * counts['passed'] / (counts['passed'] + counts['failed']):.1f}%"
         if counts['passed'] is not None and counts['failed'] is not None and counts['passed'] + counts['failed'] else '无法计算')]])
    paragraph('符合率按符合项 ÷ 已完成判断的适用项计算。无法判断和不适用项单列。')
    levels = _dict(summary.get('by_level'))
    table('不符合项等级', list(LEVELS.values()), [[_number(levels.get(level)) for level in LEVELS]])
    overview = _dict(payload.get('inventory_overview'))
    table('巡检范围', ['vCenter', '集群', '主机', '虚拟机', '存储', 'vSAN 集群'], [[
        _number(overview.get(key)) for key in ('vcenters', 'clusters', 'hosts', 'vms', 'datastores', 'vsan_clusters')]])
    grouped = {key: [item for category in _rows(payload.get('categories')) if category.get('key') == key
                     for item in _rows(category.get('items'))] for key, _ in CATEGORIES}
    category_counts = _dict(summary.get('by_category'))
    table('各类别符合情况', ['类别', '检查', '符合', '不符合', '无法判断'], [
        [name, *[_number(_dict(category_counts.get(key)).get(field)) for field in ('checked', 'passed', 'failed', 'unavailable')]]
        for key, name in CATEGORIES if key != 'hardening'], [1.6, 1, 1, 1, 1])
    if 'hardening' in category_counts and (grouped['hardening'] or any(_dict(category_counts['hardening']).values())):
        table('安全加固（参考）汇总', ['类别', '检查', '符合', '不符合', '无法判断'], [[
            '安全加固（参考）', *[_number(_dict(category_counts['hardening']).get(field))
                           for field in ('checked', 'passed', 'failed', 'unavailable')]
        ]], [1.6, 1, 1, 1, 1])
    heading('优先处理', 2)
    priorities = [item for key, _ in CATEGORIES if key != 'hardening' for item in grouped[key]
                  if item.get('status') == 'failed' and item.get('level') in {'P1', 'P2'}]
    priorities.sort(key=lambda item: item['level'])
    table('严重和重要事项', ['等级', '检查项', '涉及对象数', '建议'], [
        [LEVELS[item['level']], item.get('title_zh'), _number(item.get('failed_count')), item.get('advice_zh')]
        for item in priorities], [.8, 2, .8, 3]) if priorities else paragraph('没有已确认的严重或重要不符合项。')
    appendix, references, unavailable = [], {}, []
    for key, name in CATEGORIES:
        items = grouped[key]
        if key == 'hardening':
            if not items:
                continue
            heading('安全加固（参考）')
            paragraph('以下为官方安全配置指南的加固建议，很多环境出于运维便利未按此配置，请结合安全要求评估，不作为配置错误。')
        else:
            heading(f'{name}检查结果')
        failures = sorted((item for item in items if item.get('status') == 'failed'),
                          key=lambda item: list(LEVELS).index(item['level']) if item.get('level') in LEVELS else 3)
        for item in failures:
            heading(_text(item.get('title_zh')), 2)
            paragraph(LEVELS.get(item.get('level'), '等级未记录'))
            for label, field in [('检查内容', 'check_zh'), ('最佳实践要求', 'expected_zh')]:
                paragraph(f'{label}　{_text(item.get(field))}')
            objects = _rows(item.get('objects'))
            affected = [obj for obj in objects if obj.get('status') != 'passed' and obj.get('status') != 'not_applicable']
            object_rows = [[obj.get('object_name'), obj.get('object_path'), obj.get('observed'), obj.get('detail_zh')] for obj in affected]
            table('涉及对象', ['对象', '所在位置', '现状', '说明'], object_rows[:20], [1.4, 1.7, 2, 2])
            if len(object_rows) > 20:
                paragraph(f'共 {len(object_rows)} 个，完整清单见附录 D。')
                appendix.append((_text(item.get('title_zh')), object_rows))
            for label, field in [('影响', 'impact_zh'), ('整改建议', 'advice_zh')]:
                paragraph(f'{label}　{_text(item.get(field))}')
            steps = item.get('steps_zh')
            if isinstance(steps, list) and steps:
                blocks.append({'kind': 'steps', 'items': [_text(step) for step in steps]})
        table(f'{name}全部检查项', ['检查项', '结果', '等级', '不符合对象', '检查对象'], [
            [item.get('title_zh'), STATUS.get(item.get('status'), '无法判断'),
             LEVELS.get(item.get('level'), '等级未记录') if item.get('status') == 'failed' else '—',
             _number(item.get('failed_count')), _number(item.get('checked_count'))] for item in items], [3, 1, 1.4, 1, 1])
        for item in items:
            if item.get('status') not in STATUS or item.get('status') == 'unavailable':
                objects = _rows(item.get('objects'))
                reasons = '\n'.join(dict.fromkeys(_text(obj.get('detail_zh')) for obj in objects))
                unavailable.append([name, item.get('title_zh'), reasons or '未采集到判断所需数据，请核对采集说明及读取权限。'])
            for ref in _rows(item.get('references')):
                url = _link(ref.get('url'))
                if url:
                    references.setdefault(url, _text(ref.get('title')))
    heading('附录 A 网络现状')
    networks = _rows(payload.get('network_overview'))
    if not networks:
        paragraph('网络现状未采集到。')
    policies = {'loadbalance_srcid': '基于虚拟端口 ID', 'loadbalance_ip': '基于 IP 哈希',
                'loadbalance_srcmac': '基于源 MAC 哈希', 'explicit': '显式故障切换顺序', 'loadbalance_loadbased': '基于物理网卡负载'}
    for host in networks:
        heading(f"主机 {_text(host.get('host'))}", 2)
        paragraph(f"所属集群　{_text(host.get('cluster'))}")
        table('物理网卡', ['网卡', '速率 Mb/s', '链路', '交换机', '驱动', '固件'], [
            [nic.get(field) for field in ('device', 'speed_mb', 'link', 'switch', 'driver', 'firmware')]
            for nic in _rows(host.get('pnics'))], [1, 1, 1, 1.5, 1.5, 1.5])
        switches = _rows(host.get('switches'))
        table('交换机', ['名称', '类型', 'MTU', '上联', '负载均衡策略'], [
            [sw.get('name'), sw.get('type'), sw.get('mtu'), sw.get('uplinks'),
             policies.get(_dict(sw.get('teaming')).get('policy'), _dict(sw.get('teaming')).get('policy'))]
            for sw in switches], [1.5, 1, .8, 2, 2])
        table('交换机 Teaming', ['交换机', '活动', '备用', '通知交换机', '故障检测', 'Failback'], [
            [sw.get('name'), *[_dict(sw.get('teaming')).get(field) for field in
                              ('active', 'standby', 'notify_switches', 'failure_detection', 'failback')]]
            for sw in switches], [1.5, 1.5, 1.5, 1, 1.2, 1])
        table('端口组 VLAN', ['端口组', '交换机', 'VLAN'], [
            [pg.get('name'), pg.get('switch'), pg.get('vlan')] for pg in _rows(host.get('portgroups'))], [2, 1.5, 1])
        vmks = _rows(host.get('vmks'))
        table('VMkernel 地址', ['设备', '端口组', 'IP', '掩码', '网关'], [
            [vmk.get(field) for field in ('device', 'portgroup', 'ip', 'netmask', 'gateway')] for vmk in vmks], [.7, 1.7, 1.5, 1.5, 1.5])
        table('VMkernel 服务与堆栈', ['设备', 'MTU', 'TCP/IP 堆栈', '服务'], [
            [vmk.get(field) for field in ('device', 'mtu', 'netstack', 'services')] for vmk in vmks], [.7, .7, 1.5, 3])
    heading('附录 B 参考依据')
    blocks.append({'kind': 'references', 'items': [(title, url) for url, title in references.items()]})
    heading('附录 C 采集说明')
    notes = payload.get('collection_notes')
    if isinstance(notes, list) and notes:
        for note in notes:
            paragraph(note)
    else:
        paragraph('未记录额外采集说明。')
    table('无法判断项及原因', ['类别', '检查项', '原因与补充方法'], unavailable, [1, 2, 4]) if unavailable else paragraph('没有记录为无法判断的检查项。')
    if appendix:
        heading('附录 D 完整对象清单')
        for title, rows in appendix:
            table(title, ['对象', '所在位置', '现状', '说明'], rows, [1.4, 1.7, 2, 2])
    return blocks


def _html(blocks):
    parts = []
    for block in blocks:
        kind = block['kind']
        if kind == 'title':
            parts.append(f'<header><h1>{escape(block["text"])}</h1></header>')
        elif kind == 'heading':
            level = block['level'] + 1
            parts.append(f'<h{level}>{escape(block["text"])}</h{level}>')
        elif kind == 'paragraph':
            parts.append(f'<p>{escape(block["text"])}</p>')
        elif kind == 'steps':
            parts.append('<ol>' + ''.join(f'<li>{escape(step)}</li>' for step in block['items']) + '</ol>')
        elif kind == 'references':
            parts.append('<ul>' + ''.join(f'<li><a href="{escape(url, quote=True)}">{escape(title)}</a></li>'
                                        for title, url in block['items']) + '</ul>' if block['items'] else '<p>未采集到参考文档。</p>')
        elif kind == 'table':
            caption = escape(block['title'])
            headers = ''.join(f'<th scope="col">{escape(cell)}</th>' for cell in block['headers'])
            rows = ''.join('<tr>' + ''.join(f'<td>{escape(cell)}</td>' for cell in row) + '</tr>' for row in block['rows'])
            parts.append(f'<div class="table-scroll" role="region" tabindex="0" aria-label="{caption}">'
                         f'<table><caption>{caption}</caption><thead><tr>{headers}</tr></thead><tbody>{rows}</tbody></table></div>')
    css = package_resource_path('reports', 'templates', 'bestpractice.css.j2').read_text('utf-8')
    return ('<!doctype html><html lang="zh-CN"><head><meta charset="utf-8">'
            '<meta name="viewport" content="width=device-width,initial-scale=1">'
            '<title>VMware 最佳实践巡检报告</title><style>' + css + '</style></head><body><main>'
            + ''.join(parts) + '</main></body></html>')


def _word(blocks, path):
    document = Document()
    section = document.sections[0]
    section.page_width, section.page_height = Cm(21), Cm(29.7)
    section.top_margin = section.bottom_margin = Cm(1.8)
    section.left_margin = section.right_margin = Cm(1.5)
    for name in ('Normal', 'Title', 'Heading 1', 'Heading 2'):
        style = document.styles[name]
        style.font.name = 'Microsoft YaHei'
        style.element.get_or_add_rPr().get_or_add_rFonts().set(qn('w:eastAsia'), 'Microsoft YaHei')
        style.font.size = Pt(24 if name == 'Title' else 15 if name == 'Heading 1' else 12 if name == 'Heading 2' else 10.5)
        style.font.color.rgb = RGBColor.from_string('000000' if name == 'Title' else '163B63' if name.startswith('Heading') else '24364A')
        style.paragraph_format.line_spacing = 1.15
    footer = section.footer.paragraphs[0]
    footer.add_run('VStackLens · 第 ')
    field = OxmlElement('w:fldSimple')
    field.set(qn('w:instr'), 'PAGE')
    footer._p.append(field)
    footer.add_run(' 页')
    for block in blocks:
        kind = block['kind']
        if kind == 'title':
            document.add_paragraph(block['text'], 'Title')
        elif kind == 'heading':
            document.add_heading(block['text'], block['level'])
        elif kind == 'paragraph':
            document.add_paragraph(block['text'])
        elif kind == 'steps':
            for index, step in enumerate(block['items'], 1):
                document.add_paragraph(f'{index}. {step}')
        elif kind == 'references':
            for title, url in block['items']:
                document.add_paragraph(title)
                document.add_paragraph(url)
            if not block['items']:
                document.add_paragraph('未采集到参考文档。')
        elif kind == 'table':
            caption = document.add_paragraph(block['title'])
            caption.paragraph_format.keep_with_next = True
            table = document.add_table(rows=1, cols=len(block['headers']))
            table.style = 'Table Grid'
            table.autofit = False
            widths = [Cm(18 * value / sum(block['widths'])) for value in block['widths']]
            for column, width in zip(table.columns, widths):
                column.width = width
            header = table.rows[0]
            repeat = OxmlElement('w:tblHeader')
            header._tr.get_or_add_trPr().append(repeat)
            for cell, label, width in zip(header.cells, block['headers'], widths):
                cell.width, cell.text = width, label
                fill = OxmlElement('w:shd')
                fill.set(qn('w:fill'), '163B63')
                cell._tc.get_or_add_tcPr().append(fill)
                for run in cell.paragraphs[0].runs:
                    run.bold = True
                    run.font.color.rgb = RGBColor(255, 255, 255)
                cell.paragraphs[0].paragraph_format.keep_with_next = True
            for values in block['rows']:
                row = table.add_row()
                for cell, value, width in zip(row.cells, values, widths):
                    cell.width, cell.text = width, value
                    for paragraph in cell.paragraphs:
                        paragraph.paragraph_format.space_after = Pt(3)
                        paragraph.paragraph_format.keep_together = True
                        for run in paragraph.runs:
                            if value in LEVELS.values():
                                run.font.color.rgb = RGBColor.from_string(COLORS[value[:2]])
    document.core_properties.title = 'VMware 最佳实践巡检报告'
    document.core_properties.author = 'VStackLens'
    document.save(path)


def render_bestpractice_reports(payload: dict, out_dir: Path) -> dict[str, Path]:
    """Publish both formats atomically; existing customer reports are preserved."""
    payload = _dict(payload)
    if payload.get('schema_version') not in (None, 'bp-1'):
        raise ValueError('最佳实践结果格式不受支持。')
    if credential_reasons(json.dumps(payload, ensure_ascii=False)):
        raise ValueError('结果包含凭据，已阻止报告交付。')
    name = _text(_dict(payload.get('meta')).get('report_name'))
    if name == MISSING:
        name = 'VMware 最佳实践巡检报告'
    if any(char in name for char in '<>:"/\\|?*') or name.rstrip(' .') != name or any(ord(char) < 32 for char in name):
        raise ValueError('报告名称包含无效文件名字符。')
    blocks = _blocks(payload)
    with staged_report(Path(out_dir)) as (stage, destination):
        html, word = stage / 'index.html', stage / (name + '.docx')
        html.write_text(_html(blocks), 'utf-8')
        _word(blocks, word)
        ensure_artifacts_safe([html, word])
    return {'HTML': destination / html.name, 'Word': destination / word.name}
