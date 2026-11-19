"""Typst adapter for the shared, concise customer document."""
from __future__ import annotations

from copy import deepcopy
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

from vstacklens.reports.document_model import get_document
from vstacklens.reports.document_visual import format_reference
from vstacklens.resources import package_resource_path


def _license_blocks(table):
    """Summarize only license_details' projected cells, never asset scalars."""
    rows=table.get('rows') or []
    if not rows:return []
    columns={name:index for index,name in enumerate(table['headers'])}
    def value(row,name):return row['cells'][columns[name]]
    statuses={value(row,'状态') for row in rows}
    def paragraph(text,suffix='summary'):
        return {'id':'license-expiry-'+suffix,'kind':'paragraph','title':'','text':text}
    if len(statuses)==1:
        status=next(iter(statuses))
        if status=='正常':
            conclusion='均为永久授权' if all(value(row,'到期日期')=='永久授权' for row in rows) else '均正常'
        else:
            conclusion=status
        return [paragraph(f'授权到期：{len(rows)} 个对象{conclusion}。')]
    normal=[row for row in rows if value(row,'状态')=='正常']
    attention=[row for row in rows if value(row,'状态')!='正常']
    blocks=[]
    if normal:blocks.append(paragraph(f'授权到期：{len(normal)} 个对象正常。'))
    if attention:
        blocks.append({**table,'rows':attention[:5],'total':len(attention),'notes':[]})
    if len(attention)>5:
        blocks.append(paragraph(f'其余 {len(attention)-5} 个见 Word / HTML 报告“授权到期核验”表。','reference'))
    return blocks


def pdf_payload(document):
    """Keep the source document intact while selecting PDF sections and references."""
    data = deepcopy(document)
    data.pop('appendices', None)
    data.pop('full_navigation', None)
    for section in data.get('sections',[]):
        if section.get('kind')=='environment':
            certificates=[];licenses=[]
            for group in section.get('groups',[]):
                group['blocks']=[node for node in group['blocks'] if not node.get('omit_pdf')]
                if group.get('id') == 'licenses':
                    group['blocks'] = [replacement for node in group['blocks']
                                       for replacement in (_license_blocks(node) if node.get('id') == 'license-expiry' else [node])]
                    continue
                for node in group['blocks']:
                    if node.get('id')=='license-expiry':licenses.extend(_license_blocks(node))
                group['blocks']=[node for node in group['blocks'] if node.get('id')!='license-expiry']
                certificates.extend(node for node in group['blocks'] if node.get('role')=='certificate-evidence')
                group['blocks']=[node for node in group['blocks'] if node.get('role')!='certificate-evidence']
            section['groups']=[group for group in section.get('groups',[]) if group['blocks']]
            if certificates or licenses:section['groups'].append({'id':'certificate-evidence','title':'','blocks':certificates+licenses})
            if 'blocks' in section:
                section['blocks']=[node for node in section['blocks'] if node.get('id')!='license-expiry']+licenses
    seen=set()
    def visit(value):
        if isinstance(value, dict):
            if id(value) in seen:return
            seen.add(id(value))
            for field in ('reference','more'):
                if field in value and isinstance(value[field],str):value[field]=format_reference(value[field],'pdf')
            if isinstance(value.get('notes'),list):value['notes']=[format_reference(v,'pdf') for v in value['notes']]
            for key, item in value.items():
                if key not in {'rows','sorting_rules','decisions'}:
                    visit(item)
        elif isinstance(value,list):
            for item in value:
                visit(item)
    visit(data)
    return data


def render_document_pdf(engine, report, output_path: Path, *, context=None, secrets=()):
    from vstacklens.products.reporting import ensure_report_has_valid_data
    ensure_report_has_valid_data(report)
    vcenters=(report.asset_inventory.get('details') or {}).get('vCenter') or []
    if vcenters and (vcenters[0].get('properties') or {}).get('connected') is False:
        raise RuntimeError('vCenter 连接未成功，不生成基于空数据的客户 PDF。')
    output_path = Path(output_path)
    if output_path.exists():
        raise FileExistsError(f'拒绝覆盖已有 PDF 报告：{output_path}')
    from vstacklens.reports.document_output import add_collection_notice, prepare_customer_names
    prepare_customer_names()
    data = pdf_payload(add_collection_notice(get_document(report, context), report))
    typst = engine._typst_binary()
    output_path.parent.mkdir(parents=True, exist_ok=True)
    parent = engine._compilation_parent(output_path, typst)
    with tempfile.TemporaryDirectory(prefix='vsl-document-',dir=parent) as temporary:
        root=Path(temporary)
        shutil.copy2(package_resource_path('reports','templates','customer-document.typ'),root/'document.typ')
        shutil.copy2(package_resource_path('reports','templates','report-style.typ'),root/'report-style.typ')
        (root/'scope-level-donut.svg').write_text(data['visual']['scope_svg'],'utf-8')
        (root/'document.json').write_text(json.dumps(data,ensure_ascii=False,separators=(',',':')),'utf-8')
        command=[str(typst),'compile','--root',str(root)]
        fonts=Path(os.environ.get('VSTACKLENS_PDF_FONT_DIR',r'C:\Windows\Fonts'))
        if fonts.is_dir():
            command += ['--font-path',str(fonts)]
        command += [str(root/'document.typ'),str(root/'document.pdf')]
        result=subprocess.run(command,cwd=root,capture_output=True,text=True,encoding='utf-8',errors='replace',timeout=180,
                              creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))
        if result.returncode or not (root/'document.pdf').is_file():
            raise RuntimeError('PDF 生成失败：'+(result.stderr or result.stdout)[-3500:])
        engine._publish_pdf(root/'document.pdf',output_path,secrets=secrets)
    return output_path
