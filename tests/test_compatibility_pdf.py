from copy import deepcopy

import pymupdf
import pytest

from test_compatibility_report import compatibility_payload
from vstacklens.reports.compatibility import build_compatibility_view
from vstacklens.reports.specialist_pdf import compressed_addresses, host_groups, pdf_view, render_specialist_pdf


def test_complete_scope_is_compressed_without_a_five_host_cap():
    hosts = [{'ip': f'198.51.100.{n}', 'cluster': '离线集群'} for n in range(1, 73)]
    groups = host_groups(hosts)
    assert groups == [{'cluster': '离线集群', 'count': 72, 'addresses': '198.51.100.1–72'}]
    assert compressed_addresses(['esxi-long.invalid', '198.51.100.2', '198.51.100.1']) == '198.51.100.1–2、esxi-long.invalid'


def test_pdf_uses_the_same_counts_and_omits_engineer_sections_without_changing_the_view():
    view = build_compatibility_view(compatibility_payload())
    original = deepcopy(view)
    derived = pdf_view('compatibility', view)
    assert derived['statistics'] == view['statistics']
    assert 'devices' not in derived and all('evidence' not in item['presentation'] for item in derived['items'])
    assert view == original


def test_real_compilation_has_readable_chinese_title_counts_and_client_evidence_only(tmp_path):
    view = build_compatibility_view(compatibility_payload())
    path = render_specialist_pdf('compatibility', view, tmp_path / (view['meta']['title'] + '.pdf'))
    with pymupdf.open(stream=path.read_bytes(), filetype='pdf') as document:
        text = ''.join(page.get_text() for page in document)
        compact = ''.join(text.split())
        assert '升级清单' in document[0].get_text()
        assert document.metadata['title'] == view['meta']['title']
        assert 'CPU' not in compact or 'CPU不受目标版本支持' in compact
        assert '证据与复核' not in text and '复核指引' not in text
        assert '缺少已加载驱动模块版本' in text
        assert f"P2{view['statistics']['levels']['P2']}项" in compact
        assert '资料不足' in text and '处理步骤' in text
        assert '1.14.1.0' in text and '2.4.1.0' in text
        assert 'HBA350i' in text and '9500-16i' in text and '9560-8i' in text
        sizes = [span['size'] for page in document for block in page.get_text('dict')['blocks'] if 'lines' in block
                 for line in block['lines'] for span in line['spans']]
        assert min(sizes) >= 10
        assert all(page.rect.width > page.rect.height for page in document)
    before = path.read_bytes()
    with pytest.raises(FileExistsError):
        render_specialist_pdf('compatibility', view, path)
    assert path.read_bytes() == before


def test_empty_client_pdf_is_blocked_without_fabricating_data(tmp_path):
    view = build_compatibility_view({})
    with pytest.raises(ValueError, match='资料不足'):
        render_specialist_pdf('compatibility', view, tmp_path / 'empty.pdf')
    assert not (tmp_path / 'empty.pdf').exists()
