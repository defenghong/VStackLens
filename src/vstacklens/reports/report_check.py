"""Client wording audit. This never replaces or relaxes credential scanning."""
from __future__ import annotations

import json
from collections import Counter
import logging
import os
from pathlib import Path
import re

from .customer_format import INTERNAL_UUID


def customer_conclusion_counts(text):
    """Read the displayed class counts; never derive them from result objects."""
    compact = re.sub(r'\s+|\u200b', '', text)
    match = re.search(r'P1(\d+)类[、，；,;]*P2(\d+)类[、，；,;]*P3(\d+)类', compact)
    if not match:
        raise ValueError('客户结论未找到完整的三级问题类别数')
    return {level: int(value) for level, value in zip(('P1', 'P2', 'P3'), match.groups())}


def delivered_counts(path, medium):
    """Extract a generated artifact's conclusion, not a rendering payload's totals."""
    if medium == 'pdf':
        import pymupdf
        with pymupdf.open(path) as document:
            text = '\n'.join(page.get_text() for page in document)
    elif medium == 'html':
        from html.parser import HTMLParser

        class ReportDataParser(HTMLParser):
            active = False
            chunks = None

            def handle_starttag(self, tag, attrs):
                if tag == 'script' and dict(attrs).get('id') == 'report-data':
                    self.active, self.chunks = True, []

            def handle_endtag(self, tag):
                if tag == 'script':
                    self.active = False

            def handle_data(self, data):
                if self.active:
                    self.chunks.append(data)

        parser = ReportDataParser()
        parser.feed(Path(path).read_text('utf-8-sig'))
        payload = json.loads(''.join(parser.chunks or []))
        # renderProductSections inserts this exact saved sentence into the DOM.
        text = payload['productReport']['summary']
    else:
        raise ValueError('不支持的计数文件格式')
    return customer_conclusion_counts(text)


LOGGER = logging.getLogger(__name__)
PATTERNS = (
    ('internal_evidence_id', re.compile(r'\bE-[0-9A-Fa-f]{12}\b')),
    ('rule_id', re.compile(r'\bVSL-[\w-]+|\b[A-Z0-9]+-(?:DEEP|LOG)-\d+|\b(?:AVI|NSX)-[A-Z]\d+\b')),
    ('internal_value', re.compile(
        r'\b(?:result_status|risk_level|object_key|rule_id|report_visible|duplicates_standard|customer_caliber|'
        r'not_certified|poweredOn|poweredOff|guestTools\w+|NOT_EVALUATED|INSUFFICIENT_DATA|UNAVAILABLE|AMBIGUOUS_DEVICE)\b')),
    ('iso_time', re.compile(r'\b\d{4}-\d{2}-\d{2}T\d{2}:\d{2}(?::\d{2}(?:\.\d+)?)?(?:Z|[+-]\d{2}:?\d{2})?\b')),
    ('missing_wording', re.compile(r'未采集|不适用')),
    ('tools', re.compile(r'VMware\s*Tools|open-vm-tools|guesttools', re.I)),
    ('hash', re.compile(r'\b[0-9a-fA-F]{32,64}\b')),
    ('invalid_priority', re.compile(r'(?<![A-Za-z0-9])P4(?![A-Za-z0-9])')),
    ('internal_object_id', re.compile(r'(?<![A-Za-z0-9_.-])(?:host|vm|domain-[cs]|datastore|datacenter|network|dvportgroup|dvs)-\d+(?![A-Za-z0-9_.-])', re.I)),
    ('uuid', INTERNAL_UUID),
    ('invisible_character', re.compile(r'[\u200b-\u200d\u2060\ufeff]')),
    ('punctuation', re.compile(r'[。！？]\s*[；;]')),
    ('adjacent_phrase', re.compile(r'([\u3400-\u9fff]{2,18})[ \t\u3000]*\1|\b([A-Za-z][A-Za-z-]{2,24})[ \t]+\2\b')),
    ('repeated_parenthesis', re.compile(r'([^\s()（）·；，。！？]{1,32})[ \t]*[（(]\1[）)]')),
    ('legacy_mask', re.compile(r'敏感字段已隐藏')),
)
STORAGE_IDENTIFIERS = re.compile(
    r'(?i)(?<![\w.])(?:naa|eui|t10)\.[\w.+:-]+'
    r'|(?:/vmfs/volumes/|(?:数据存储|datastore)\s*(?:UUID|标识)?\s*[=:：]?\s*)'
    r'(?:[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}|[0-9a-f]{8}-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{12}|[0-9a-f]{32,64})(?![\da-f-])'
)
ENGLISH_SENTENCE = re.compile(r"\b[A-Za-z][A-Za-z'-]*(?:[ \t]+[A-Za-z][A-Za-z'-]*){2,}\b")
COMMAND_LINE = re.compile(r'(?m)^\s*(?:esxcli|vim-cmd|Get-[A-Za-z]+)\s+[^\n。！？]+')
FORBIDDEN_PHRASES = (
    '本报告仅呈现已完成评估并达到证据门槛的可信结论',
    '本次按明确记录的现行策略重新判断；不替代历史原始结论',
    '本报告反映保存资料中的检查时点；实际覆盖和缺口见',
    '核对本项对象、记录时间与相关证据', '只读核对不影响业务',
    '可能影响性能或可用性，需要针对性复核',
    '先只读复核；涉及变更或重启的部分须另行确认业务影响',
    '本次存在补充采集或旧记录限制，见检查范围说明',
    '现有证据尚不能确认该组合的支持条件；本项为核对事项，不将资料不足判为故障',
    '按具体服务器和设备标识核对认证条目，补齐对应读数；确认结论后再制定变更方案',
    '先打开对应认证条目并核对实物型号、设备标识与当前版本',
    '补齐缺失或冲突读数，重新生成兼容性复核结果',
    '涉及安装、固件更新或重启时另行确认业务窗口',
    '检查范围以本节适用性说明及工程证据为准', '格式交付以报告中心最终记录为准',
    '各产品分别保留状态与原始结论，不计算跨产品健康分数',
    '按产品展示状态、证据与限制，不计算跨产品健康分数',
    '本数值仅为该 vCenter 的原始评分，不代表跨产品总分',
    '完整配置、内部标识、原始状态、取数来源与精确采集时间保存在工程附件',
    '已有原生状态需复核；角色适用性、关键性及实际业务影响不据此推断',
    '管理或业务能力可能受影响；实际范围需结合该对象核实',
    '按该对象的已保存状态在管理页面复核，处理后重新巡检',
    '结合管理页面核实缺失字段与业务基线',
    '先在管理页面核对该对象和当前状态，此步骤只读，不改变业务',
    '按核实后的变更方案处理；涉及切换或重启时需先安排维护窗口，业务影响待确认',
    '处理后重新执行该项检查，复检为只读，不改变业务',
    '配置/记录已取得；运行详情见证据',
    '不据此', '据此认定', '原口径', '不同口径', '原任务证据', '工程证据为准',
)
BOILERPLATE_PATTERNS = (
    re.compile(r'已确认影响\s*\d+\s*项；其余业务影响资料不足，不能等同未发生中断'),
    re.compile(r'\d+\s*个资料范围存在缺口或部分覆盖'),
    re.compile(r'(?:采集来源读数冲突|采集来源提示需核实（不等同已确认冲突）|补充采集限制)：\s*\d+\s*条记录；具体原因保留在原采集数据中'),
)
PROPER_NAMES = (
    'Broadcom Compatibility Guide', 'VMware vCenter Server', 'VMware vSphere', 'VMware ESXi',
    'Intel Xeon Gold', 'Intel Xeon Silver', 'Intel Xeon Platinum', 'Intel Xeon CPU', 'Intel Xeon',
    'HPE Smart Array', 'Dell EMC', 'Red Hat Enterprise Linux', 'Microsoft Windows Server',
    'vSphere Lifecycle Manager', 'Storage vMotion', 'Service Engine Group', 'Virtual Service',
    'VMware Photon OS', 'VMware Photon CRX',
    'vSphere Enterprise Plus',
)
# Machine identifiers and translated enums are stored for rendering and linking,
# rather than presented verbatim as prose.
MACHINE_FIELDS = {
    'schema', 'id', 'key', 'kind', 'group', 'layer', 'level', 'impact', 'business', 'rank', 'no',
    'status', 'reason', 'category', 'part', 'face', 'recommended_basis', 'related', 'related_findings',
    'finding', 'rule_ids', 'standard_rule_ids', 'source_id', 'target_id', 'environment_id',
    'link', 'links', 'url', 'vcglink', 'quad', 'ref', 'raw_pointer', 'hash', 'sha256', 'anchor',
}
IDENTIFIER_FIELDS = {'name', 'model', 'model_label', 'cpu', 'driver', 'server', 'device', 'object', 'host', 'ip', 'lane', 'envName', 'customer'}


class ReportCheckError(ValueError):
    pass


def strict_checks() -> bool:
    return os.environ.get('VSTACKLENS_REPORT_CHECK_STRICT', '').lower() in {'1', 'true'} or 'PYTEST_CURRENT_TEST' in os.environ


def visible_strings(value, path='', *, technical=False):
    """Traverse view content; do not confuse data enums with their Chinese labels."""
    if isinstance(value, dict):
        raw_log = value.get('kind') == 'log'
        command = value.get('cmd') is True
        for key, item in value.items():
            human_text = key in {'impact', 'business', 'reason'} and isinstance(item, str) and re.search(r'[\u4e00-\u9fff]', item)
            if key in MACHINE_FIELDS and not human_text:
                continue
            yield from visible_strings(item, path + '.' + key, technical=technical or raw_log or command)
    elif isinstance(value, list):
        for index, item in enumerate(value):
            yield from visible_strings(item, f'{path}[{index}]', technical=technical)
    elif isinstance(value, str):
        yield path, value, technical


def repeated_sentences(text, *, path='text'):
    """A bounded literal sentence check, excluding headings and bare labels."""
    sentences = [re.sub(r'\s+', '', value).strip('。！？；， ')
                 for value in re.findall(r'[^。！？\n]+[。！？]', text)]
    counts = Counter(value for value in sentences if len(value) >= 15)
    return [{'code': 'repeated_sentence', 'path': path, 'text': sentence[:180], 'count': count}
            for sentence, count in counts.items() if count >= 3]


def inspect_text(text, *, path='text', technical=False, identifier=False, proper_names=(), check_repetition=True):
    issues = []
    hash_text = STORAGE_IDENTIFIERS.sub(lambda match: ' ' * len(match[0]), text)
    for code, pattern in PATTERNS:
        # D-05 explicitly retains original log times next to local display times.
        if technical and code == 'iso_time':
            continue
        if match := pattern.search(hash_text if code in {'hash', 'uuid'} else text):
            issues.append({'code': code, 'path': path, 'text': text[max(0, match.start() - 24):match.end() + 24][:180]})
    compact = re.sub(r'\s+', '', text)
    phrase = next((phrase for phrase in FORBIDDEN_PHRASES if re.sub(r'\s+', '', phrase) in compact), '')
    if phrase or any(pattern.search(text) for pattern in BOILERPLATE_PATTERNS):
        issues.append({'code': 'boilerplate', 'path': path, 'text': phrase or text[:180]})
    prose = COMMAND_LINE.sub('技术命令', text)
    for name in (*PROPER_NAMES, *proper_names):
        pattern = r'\s+'.join(map(re.escape, name.split()))
        if pattern:
            prose = re.sub(pattern, '专有名词', prose, flags=re.I)
    if not technical and not identifier and (match := ENGLISH_SENTENCE.search(prose)):
        issues.append({'code': 'english_sentence', 'path': path, 'text': match[0]})
    if check_repetition and not technical and not identifier:
        issues.extend(repeated_sentences(text, path=path))
    return issues


def audit_view(view, *, html_counts=None, pdf_counts=None):
    issues = []
    strings = list(visible_strings(view))
    prose = []
    names = sorted({text for path, text, _ in strings if text and ENGLISH_SENTENCE.search(text)
                    and (path.rsplit('.', 1)[-1].split('[')[0] in IDENTIFIER_FIELDS
                         or re.fullmatch(r'\.devices\[\d+\]\[2\]', path))}, key=len, reverse=True)
    for path, text, technical in strings:
        field = path.rsplit('.', 1)[-1].split('[')[0]
        compact_identifier = bool(re.fullmatch(r'\.devices\[\d+\]\[[2345]\]', path))
        identifier = field in IDENTIFIER_FIELDS or path == '.meta.title' or compact_identifier
        issues.extend(inspect_text(text, path=path, technical=technical, identifier=identifier,
                                   proper_names=names, check_repetition=False))
        headline_alias = path == '.summary.headline' and text == view.get('summary', {}).get('conclusion')
        if not technical and not identifier and not headline_alias:
            prose.append(text)
    issues.extend(repeated_sentences('\n'.join(prose), path='body'))
    if html_counts is not None and pdf_counts is not None and html_counts != pdf_counts:
        issues.append({'code': 'count_mismatch', 'path': 'counts', 'text': 'HTML 与 PDF 问题计数不一致'})
    return {'issues': issues, 'html_counts': html_counts, 'pdf_counts': pdf_counts}


def save_check(record, directory, *, strict=None):
    data = Path(directory) / 'data'
    data.mkdir(parents=True, exist_ok=True)
    (data / 'report_check.json').write_text(json.dumps(record, ensure_ascii=False, indent=2), encoding='utf-8')
    if record['issues']:
        enforce = strict if strict is not None else strict_checks()
        if enforce:
            raise ReportCheckError(f"客户报告文字检查未通过，共 {len(record['issues'])} 项")
        LOGGER.warning('客户报告文字检查有 %d 项提示；敏感信息检查仍独立执行', len(record['issues']))
    return record


def report_check_notice(directory):
    """Desktop delivery adapters can show wording warnings without changing grades."""
    path = Path(directory) / 'data/report_check.json'
    if not path.is_file():
        return ''
    try:
        issues = json.loads(path.read_text(encoding='utf-8'))['issues']
    except (OSError, ValueError, KeyError, TypeError):
        return '报告文字检查记录无法读取，请交付前复核'
    return f'报告文字检查有 {len(issues)} 项提示，请交付前复核' if issues else ''
