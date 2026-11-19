"""TOC page correction must preserve text, links, styles, and safe fallback."""
from pathlib import Path
import json
import shutil
import subprocess
from types import SimpleNamespace
from zipfile import ZipFile

from docx import Document
from docx.enum.style import WD_STYLE_TYPE
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.shared import Pt
from lxml import etree
import pytest

from vstacklens.reports import word_toc


def make_report(path, *, page='4', hint='eastAsia', title='Synthetic heading',
                target='_Toc123', body='Synthetic body', header='Synthetic header',
                change_style=False, change_style_definition=False, omit_rfonts=False):
    document = Document()
    style = document.styles.add_style('TOC 1', WD_STYLE_TYPE.PARAGRAPH)
    style._element.set(qn('w:styleId'), 'TOC1')
    if change_style_definition:
        style.font.size = Pt(11)
    document.sections[0].header.paragraphs[0].text = header
    toc = document.add_paragraph(style=style)
    ppr = toc._p.get_or_add_pPr()
    rpr = OxmlElement('w:rPr')
    fonts = OxmlElement('w:rFonts')
    if hint is not None:
        fonts.set(qn('w:hint'), hint)
    if not omit_rfonts:
        rpr.append(fonts)
    ppr.append(rpr)
    if change_style:
        spacing = OxmlElement('w:spacing')
        spacing.set(qn('w:after'), '123')
        ppr.append(spacing)
    field_run = OxmlElement('w:r')
    instruction = OxmlElement('w:instrText')
    instruction.text = f' HYPERLINK \\l "{target}" '
    field_run.append(instruction)
    toc._p.append(field_run)
    toc.add_run(title)
    toc.add_run(page)
    heading = document.add_heading(title, 1)
    begin = OxmlElement('w:bookmarkStart')
    begin.set(qn('w:id'), '0')
    begin.set(qn('w:name'), target)
    heading._p.insert(0, begin)
    end = OxmlElement('w:bookmarkEnd')
    end.set(qn('w:id'), '0')
    heading._p.append(end)
    document.add_paragraph(body)
    document.save(path)
    return path


def test_restore_toc_hint_keeps_updated_page_and_original_style(tmp_path):
    first = make_report(tmp_path / 'first.docx', page='4', hint='eastAsia')
    second = make_report(tmp_path / 'second.docx', page='3', hint=None)
    with ZipFile(first) as old, ZipFile(second) as new:
        xml = word_toc._preserve_toc_font_hints(old, new)
    root = etree.fromstring(xml)
    fonts = root.xpath('//w:p[w:pPr/w:pStyle[@w:val="TOC1"]]/w:pPr/w:rPr/w:rFonts',
                       namespaces={'w': word_toc._W[1:-1]})
    assert len(fonts) == 1 and fonts[0].get(qn('w:hint')) == 'eastAsia'
    text = ''.join(root.itertext())
    assert 'Synthetic heading' in text and '3' in text


def test_restore_toc_hint_can_remove_an_added_hint(tmp_path):
    first = make_report(tmp_path / 'first.docx', hint=None)
    second = make_report(tmp_path / 'second.docx', page='3', hint='eastAsia')
    with ZipFile(first) as old, ZipFile(second) as new:
        xml = word_toc._preserve_toc_font_hints(old, new)
    root = etree.fromstring(xml)
    fonts = root.xpath('//w:p[w:pPr/w:pStyle[@w:val="TOC1"]]/w:pPr/w:rPr/w:rFonts',
                       namespaces={'w': word_toc._W[1:-1]})
    assert len(fonts) == 1 and fonts[0].get(qn('w:hint')) is None


def test_restore_toc_hint_when_word_removed_entire_font_node(tmp_path):
    first = make_report(tmp_path / 'first.docx', hint='eastAsia')
    second = make_report(tmp_path / 'second.docx', page='3', omit_rfonts=True)
    with ZipFile(first) as old, ZipFile(second) as new:
        xml = word_toc._preserve_toc_font_hints(old, new)
    root = etree.fromstring(xml)
    fonts = root.xpath('//w:p[w:pPr/w:pStyle[@w:val="TOC1"]]/w:pPr/w:rPr/w:rFonts',
                       namespaces={'w': word_toc._W[1:-1]})
    assert len(fonts) == 1 and fonts[0].get(qn('w:hint')) == 'eastAsia'


@pytest.mark.parametrize('change', ('caption', 'target', 'body', 'header', 'paragraph_style', 'style_definition'))
def test_repagination_rejects_unexpected_text_link_or_style_changes(tmp_path, change):
    first = make_report(tmp_path / 'first.docx')
    kwargs = {'page': '3', 'hint': None}
    if change == 'caption':
        kwargs['title'] = 'Different heading'
    elif change == 'target':
        kwargs['target'] = '_Toc456'
    elif change == 'body':
        kwargs['body'] = 'Different body'
    elif change == 'header':
        kwargs['header'] = 'Different header'
    elif change == 'paragraph_style':
        kwargs['change_style'] = True
    else:
        kwargs['change_style_definition'] = True
    second = make_report(tmp_path / 'second.docx', **kwargs)
    with ZipFile(first) as old, ZipFile(second) as new, pytest.raises(ValueError):
        word_toc._preserve_toc_font_hints(old, new)


@pytest.mark.parametrize('changed_body', (False, True))
def test_native_worker_preserves_or_falls_back_atomically(tmp_path, monkeypatch, changed_body):
    first = make_report(tmp_path / 'first.docx', page='4', hint='eastAsia')
    second = make_report(tmp_path / 'second.docx', page='3', hint=None,
                         body='Different body' if changed_body else 'Synthetic body')
    output = tmp_path / 'original.docx'
    shutil.copyfile(first, output)
    original = output.read_bytes()
    monkeypatch.setenv('VSTACKLENS_WORD_TOC_MODE', 'auto')
    monkeypatch.setattr(word_toc, 'word_executable', lambda: Path('synthetic-WINWORD.EXE'))
    monkeypatch.setattr(word_toc, '_cleanup_owned', lambda state: True)
    def run(command, **kwargs):
        candidate = Path(command[command.index('-DocumentPath') + 1])
        first_path = Path(command[command.index('-FirstPassPath') + 1])
        state = Path(command[command.index('-StatePath') + 1])
        shutil.copyfile(first, first_path)
        shutil.copyfile(second, candidate)
        state.write_text(json.dumps({'owned': True, 'status': 'updated', 'has_toc': True}), encoding='utf-8')
        return SimpleNamespace(returncode=0)
    monkeypatch.setattr(word_toc.subprocess, 'run', run)
    result = word_toc.update_word_toc(output)
    if changed_body:
        assert result['mode'] == 'open_on_update'
        assert output.read_bytes() == original
    else:
        assert result['mode'] == 'native_word'
        with ZipFile(output) as archive:
            root = etree.fromstring(archive.read('word/document.xml'))
        fonts = root.xpath('//w:p[w:pPr/w:pStyle[@w:val="TOC1"]]/w:pPr/w:rPr/w:rFonts',
                           namespaces={'w': word_toc._W[1:-1]})
        assert fonts[0].get(qn('w:hint')) == 'eastAsia'


def test_missing_first_pass_falls_back_without_changing_original(tmp_path, monkeypatch):
    output = make_report(tmp_path / 'original.docx')
    original = output.read_bytes()
    monkeypatch.setenv('VSTACKLENS_WORD_TOC_MODE', 'auto')
    monkeypatch.setattr(word_toc, 'word_executable', lambda: Path('synthetic-WINWORD.EXE'))
    monkeypatch.setattr(word_toc, '_cleanup_owned', lambda state: True)
    def run(command, **kwargs):
        state = Path(command[command.index('-StatePath') + 1])
        state.write_text(json.dumps({'owned': True, 'status': 'updated', 'has_toc': True}), encoding='utf-8')
        return SimpleNamespace(returncode=0)
    monkeypatch.setattr(word_toc.subprocess, 'run', run)
    assert word_toc.update_word_toc(output)['mode'] == 'open_on_update'
    assert output.read_bytes() == original


def test_timeout_before_owner_is_known_never_claims_process_exit(tmp_path, monkeypatch):
    output = make_report(tmp_path / 'original.docx')
    original = output.read_bytes()
    monkeypatch.setenv('VSTACKLENS_WORD_TOC_MODE', 'auto')
    monkeypatch.setattr(word_toc, 'word_executable', lambda: Path('synthetic-WINWORD.EXE'))
    monkeypatch.setattr(word_toc, '_cleanup_owned', lambda state: pytest.fail('Unknown process must not be killed'))
    def run(command, **kwargs):
        raise subprocess.TimeoutExpired(command, kwargs['timeout'])
    monkeypatch.setattr(word_toc.subprocess, 'run', run)
    result = word_toc.update_word_toc(output, timeout=.1)
    assert result['mode'] == 'open_on_update'
    assert result['reason'] == 'word_update_timeout_ownership_unconfirmed'
    assert result['owned_process_exited'] is False
    assert output.read_bytes() == original


def test_timeout_with_corrupt_owner_state_never_claims_process_exit(tmp_path, monkeypatch):
    output = make_report(tmp_path / 'original.docx')
    original = output.read_bytes()
    monkeypatch.setenv('VSTACKLENS_WORD_TOC_MODE', 'auto')
    monkeypatch.setattr(word_toc, 'word_executable', lambda: Path('synthetic-WINWORD.EXE'))
    monkeypatch.setattr(word_toc, '_cleanup_owned', lambda state: pytest.fail('Unknown process must not be killed'))
    def run(command, **kwargs):
        state = Path(command[command.index('-StatePath') + 1])
        state.write_text('{', encoding='utf-8')
        raise subprocess.TimeoutExpired(command, kwargs['timeout'])
    monkeypatch.setattr(word_toc.subprocess, 'run', run)
    result = word_toc.update_word_toc(output, timeout=.1)
    assert result['mode'] == 'open_on_update'
    assert result['reason'] == 'word_update_timeout'
    assert result['owned_process_exited'] is False
    assert output.read_bytes() == original


def test_temporary_cleanup_failure_preserves_real_timeout_reason(tmp_path, monkeypatch):
    output = make_report(tmp_path / 'original.docx')
    original = output.read_bytes()
    temporary = tmp_path / 'private-worker'
    temporary.mkdir()
    class TempWithCleanupFailure:
        def __enter__(self):
            return str(temporary)
        def __exit__(self, *args):
            raise PermissionError('synthetic locked private file')
    monkeypatch.setenv('VSTACKLENS_WORD_TOC_MODE', 'auto')
    monkeypatch.setattr(word_toc, 'word_executable', lambda: Path('synthetic-WINWORD.EXE'))
    monkeypatch.setattr(word_toc, '_cleanup_owned', lambda state: True)
    monkeypatch.setattr(word_toc.tempfile, 'TemporaryDirectory', lambda **kwargs: TempWithCleanupFailure())
    def run(command, **kwargs):
        state = Path(command[command.index('-StatePath') + 1])
        state.write_text(json.dumps({'owned': True, 'pid': 123, 'status': 'owned'}), encoding='utf-8')
        raise subprocess.TimeoutExpired(command, kwargs['timeout'])
    monkeypatch.setattr(word_toc.subprocess, 'run', run)
    result = word_toc.update_word_toc(output, timeout=.1)
    assert result['mode'] == 'open_on_update'
    assert result['reason'] == 'word_update_timeout'
    assert result['cleanup_warning'] == 'PermissionError'
    assert result['owned_process_exited'] is True
    assert output.read_bytes() == original
