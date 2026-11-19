"""Audit the customer finding fields actually emitted by both Deep renderers."""
from __future__ import annotations

from bisect import bisect_right
from collections import defaultdict
from html import escape
from html.parser import HTMLParser
import json
from pathlib import Path
import re
from unicodedata import normalize

from vstacklens.deep.customer_text import INTERNAL_SERVICE_ACCOUNT
from vstacklens.reports.report_check import audit_view, save_check


FIELDS = (("symptom", "现象"), ("meaning", "含义"), ("advice", "建议"))
PLACEHOLDER = "__DEEP_FINDING_COPY__"
DETAIL_HEADERS = ("对象", "记录明细")
NUMBERED_NAME = re.compile(r"同名对象[0-9]+")
IPV4 = re.compile(r"(?<![0-9.])(?:[0-9]{1,3}\.){3}[0-9]{1,3}(?![0-9.])")


def _cards(view):
    for index, card in enumerate(view.get("findings", ()), 1):
        number = card.get("no", index)
        level = card.get("level")
        heading = f"{level} 发现 {number}" if level else f"趋势关注 {number}"
        yield str(card.get("id") or f"finding-{index}"), heading, card, bool(level)
    for index, card in enumerate(view.get("historical_attention", ()), 1):
        yield f"attention-{index}", f"历史关注 {index}", card, True


def public_html(view):
    blocks = []
    for key, heading, card, _ in _cards(view):
        fields = []
        for name, label in FIELDS:
            if value := card.get(name):
                wide = " wide" if name == "advice" else ""
                fields.append(f'<div class="fld{wide}" data-deep-field="{name}"><span class="fl">{label}</span><p>{escape(str(value))}</p></div>')
        title = escape(f"{heading}：{card.get('title', '')}")
        blocks.append(
            f'<article class="deep-copy-source"><h4>{title}</h4><div class="f-grid">'
            f'<div class="deep-copy" data-deep-copy="{escape(key)}">{"".join(fields)}</div></div>'
            f'{_records_html(key, card)}</article>'
        )
    return '<section id="deep-copy-source">' + "".join(blocks) + "</section>" if blocks else ""


def _compact(value):
    return re.sub(r"\s+|\u200b|\u00ad", "", normalize("NFKC", str(value or "")))


def _records_html(key, card):
    rows = card.get("object_records") or ()
    if not rows:
        return ""
    header = "".join(f"<th>{label}</th>" for label in DETAIL_HEADERS)
    cells = []
    for index, row in enumerate(rows, 1):
        contents = "".join(f"<td>{escape(str(value)) if value is not None else ''}</td>" for value in row)
        cells.append(f'<tr data-deep-row="{index}">{contents}</tr>')
    return (
        f'<div class="tw" data-deep-records="{escape(key)}"><table><thead><tr>{header}</tr></thead>'
        f'<tbody>{"".join(cells)}</tbody></table></div>'
    )


class _HTMLCopy(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.values = defaultdict(list)
        self.story = ""
        self.field = None
        self.record_key = ""
        self.record_row = None
        self.record_cell = None
        self.rows = defaultdict(dict)
        self.reading_payload = False
        self.payload = []

    def handle_starttag(self, tag, attrs):
        attributes = dict(attrs)
        if tag == "script" and attributes.get("id") == "report-data":
            self.reading_payload = True
        if "data-deep-copy" in attributes:
            self.story = attributes["data-deep-copy"]
        if self.story and "data-deep-field" in attributes:
            self.field = self.story, attributes["data-deep-field"]
        if "data-deep-records" in attributes:
            self.record_key = attributes["data-deep-records"]
        if self.record_key and tag == "tr" and str(attributes.get("data-deep-row", "")).isdigit():
            self.record_row = self.rows[self.record_key].setdefault(int(attributes["data-deep-row"]), [])
        if tag == "td" and self.record_row is not None:
            self.record_cell = []
            self.record_row.append(self.record_cell)

    def handle_endtag(self, tag):
        if tag == "div":
            self.field = None
        if tag == "td":
            self.record_cell = None
        if tag == "tr":
            self.record_row = None
        if tag == "script":
            self.reading_payload = False

    def handle_data(self, data):
        if self.field:
            self.values[self.field].append(data)
        if self.record_cell is not None:
            self.record_cell.append(data)
        if self.reading_payload:
            self.payload.append(data)


def _issue(medium, key, heading, card, name, label):
    return {
        "code": "missing_finding_field", "format": medium, "path": f"{key}.{name}",
        "finding": f"{heading}：{card.get('title', '')}", "field": label,
        "text": f"{heading}「{card.get('title', '')}」缺少{label}",
    }


def _detail_issue(medium, key, heading, card, code, message, *, row=None, field="明细"):
    finding = f"{heading}：{card.get('title', '')}"
    path = f"{key}.object_records[{row}]" if row is not None else f"{key}.object_records"
    issue = {"code": code, "format": medium, "path": path, "finding": finding, "field": field,
             "text": f"{finding} {field}{f'第 {row} 行' if row is not None else ''}{message}"}
    if row is not None:
        issue["row"] = row
    return issue


def _service_issue(medium, key, heading, card, path, label, value):
    if not INTERNAL_SERVICE_ACCOUNT.search(normalize("NFKC", str(value or ""))):
        return None
    title = INTERNAL_SERVICE_ACCOUNT.sub("vCenter 内部服务", str(card.get("title") or ""))
    return {
        "code": "internal_service_account", "format": medium, "path": f"{key}.{path}",
        "finding": f"{heading}：{title}", "field": label, "text": f"{heading}的{label}出现内部服务账号",
    }


def _card_service_issues(medium, key, heading, card):
    fields = [(name, label, card.get(name)) for name, label in (
        ("title", "标题"), ("objectsSummary", "标题下对象"), *FIELDS, ("recovery", "依据"), ("effect", "影响"),
    )]
    for name, label in (("object_records", "明细"), ("incident_rows", "随之发生"), ("evidence", "证据")):
        fields.extend((f"{name}[{index}]", f"{label}第 {index} 行", row) for index, row in enumerate(card.get(name) or (), 1))
    return [issue for path, label, value in fields if (issue := _service_issue(medium, key, heading, card, path, label, value))]


def _subject_names(card):
    names = set()
    for item in card.get("objects") or ():
        subject = item.get("subject") or {}
        names.update(_compact(value).casefold() for value in (subject.get("name"), subject.get("host"), item.get("host")) if value)
    return names


def _repeated_names(names, label, detail, faults):
    left, right = _compact(label).casefold(), _compact(detail).casefold()
    for fault in faults:
        right = right.replace(_compact(f"错误：{fault}").casefold(), "")
    subjects = names | set(IPV4.findall(f"{left} {right}"))
    # Detail prose can mention services sharing an object's name. Count
    # identities in the label and in structured values such as "主机：已配置".
    structured = [part.split(":", 1)[0] for part in re.split(r"[,、。;/()]", right)]
    repeated = []
    for name in sorted(subjects):
        if not name:
            continue
        boundary = r"A-Za-z0-9_.-" if name[0].isascii() and name[-1].isascii() else r"A-Za-z0-9_.\u3400-\u9fff-"
        matches = re.findall(rf"(?<![{boundary}]){re.escape(name)}(?![{boundary}])", left)
        if len(matches) + structured.count(name) > 1:
            repeated.append(name)
    return repeated


def _check_detail_rows(medium, key, heading, card, rows):
    issues = []
    expected = len(card.get("object_records") or ())
    if expected != len(rows):
        issues.append(_detail_issue(medium, key, heading, card, "detail_rows_unverified",
                                    f"预计 {expected} 行，成品定位到 {len(rows)} 行"))
    names = _subject_names(card)
    for index, row in enumerate(rows, 1):
        label, detail = (row + ["", ""])[:2]
        if NUMBERED_NAME.search(_compact(label) + _compact(detail)):
            issues.append(_detail_issue(medium, key, heading, card, "numbered_object_placeholder", "含同名对象数字占位", row=index))
        if repeated := _repeated_names(names, label, detail, card.get("task_faults", ())):
            issues.append(_detail_issue(medium, key, heading, card, "duplicate_detail_name", "重复出现 " + "、".join(repeated), row=index))
    return issues


def html_checks(view, artifact):
    parser = _HTMLCopy()
    parser.feed(artifact)
    try:
        delivered = {key: card for key, _, card, _ in _cards(json.loads("".join(parser.payload)))}
    except ValueError:
        delivered = {}
    issues = []
    count = checked_rows = 0
    for key, heading, card, required in _cards(view):
        if not required:
            continue
        count += 1
        actual_card = delivered.get(key, {})
        issues.extend(_card_service_issues("html", key, heading, actual_card))
        for name, label in FIELDS:
            expected = _compact(card.get(name))
            emitted = "".join(parser.values[key, name])
            actual = _compact(emitted)
            if not expected or actual != label + expected:
                issues.append(_issue("html", key, heading, card, name, label))
            if issue := _service_issue("html", key, heading, card, name, label, emitted):
                if not any(previous["code"] == issue["code"] and previous["path"] == issue["path"] for previous in issues):
                    issues.append(issue)
            if NUMBERED_NAME.search(actual):
                issues.append(_detail_issue("html", key, heading, card, "numbered_object_placeholder", "含同名对象数字占位", field=label))
        for field, label in (("title", "标题"), ("objectsSummary", "标题下对象"), ("recovery", "依据"), ("effect", "影响")):
            if NUMBERED_NAME.search(_compact(actual_card.get(field))):
                issues.append(_detail_issue("html", key, heading, card, "numbered_object_placeholder", "含同名对象数字占位", field=label))
        for index, cells in enumerate(actual_card.get("incident_rows") or (), 1):
            if NUMBERED_NAME.search("".join(_compact(cell) for cell in cells)):
                issues.append(_detail_issue("html", key, heading, card, "numbered_object_placeholder", "含同名对象数字占位",
                                            field="随之发生", row=index))
        rows = [["".join(cell) for cell in cells] for _, cells in sorted(parser.rows[key].items())]
        checked_rows += len(rows)
        issues.extend(_check_detail_rows("html", key, heading, card, rows))
        for index, row in enumerate(rows, 1):
            if issue := _service_issue("html", key, heading, card, f"rendered_rows[{index}]", f"成品明细第 {index} 行", row):
                issues.append(issue)
    return {"checked_findings": count, "checked_rows": checked_rows, "issues": issues}


def _pdf_content(document, view, text_flags):
    parts, offsets, locations, rows = [], [], [], []
    furniture = {_compact(view.get("meta", {}).get(key)) for key in ("title", "inspectedAt")}
    offset = 0
    for page in document:
        page_parts = []
        for block in page.get_text("dict", flags=text_flags)["blocks"]:
            for line in block.get("lines", ()):
                value = _compact("".join(span["text"] for span in line["spans"]))
                if not value or value in furniture or re.fullmatch(r"第\d+/\d+页", value):
                    continue
                page_parts.append(value)
                offsets.append(offset)
                locations.append((page.number, line["bbox"][1]))
                offset += len(value)
        parts.extend(page_parts)
        if "记录明细" not in "".join(page_parts):
            continue
        for table in page.find_tables().tables:
            if tuple(_compact(name) for name in table.header.names) != DETAIL_HEADERS:
                continue
            for row, cells in zip(table.rows, table.extract(), strict=True):
                if not any(cells) or tuple(_compact(cell) for cell in cells) == DETAIL_HEADERS:
                    continue
                rows.append(((page.number, row.bbox[1]), [cell or "" for cell in cells]))
    return "".join(parts), offsets, locations, rows


def pdf_checks(view, path):
    import pymupdf

    with pymupdf.open(path) as document:
        text, offsets, locations, details = _pdf_content(document, view, pymupdf.TEXTFLAGS_TEXT)
    # The summary lists titles too. Start only at the actual detail section.
    start = text.find("发现详情")
    if start < 0:
        start = text.find("历史关注1:")
    indexed, anchors = [], []
    cursor = max(start, 0)
    for key, heading, card, required in _cards(view):
        marker = _compact(heading)
        if marker.startswith(("P1", "P2", "P3")):
            marker = re.escape(marker[:2]) + r"[·]?" + re.escape(marker[2:])
        else:
            marker = re.escape(marker)
        pattern = marker + r"[:·]" + re.escape(_compact(card.get("title")))
        match = re.search(pattern, text[cursor:])
        position = cursor + match.start() if match else None
        if match:
            cursor += match.end()
            anchors.append((locations[bisect_right(offsets, position) - 1], key))
        indexed.append((key, heading, card, required, position))
    anchors.sort()
    coordinates = [location for location, _ in anchors]
    by_card = defaultdict(list)
    for location, row in sorted(details):
        index = bisect_right(coordinates, location) - 1
        if index >= 0:
            by_card[anchors[index][1]].append(row)
    issues = []
    count = checked_rows = 0
    if start > 0 and (issue := _service_issue("pdf", "summary", "报告摘要", {}, "text", "正文", text[:start])):
        issues.append(issue)
    for index, (key, heading, card, required, position) in enumerate(indexed):
        if not required:
            continue
        count += 1
        next_position = next((item[-1] for item in indexed[index + 1:] if item[-1] is not None), len(text))
        body = text[position:next_position] if position is not None else ""
        if issue := _service_issue("pdf", key, heading, card, "text", "正文", body):
            issues.append(issue)
        for name, label in FIELDS:
            expected = _compact(card.get(name))
            if not expected or (f"{label}:{expected}" not in body and f"{label}{expected}" not in body):
                issues.append(_issue("pdf", key, heading, card, name, label))
        rows = by_card[key]
        checked_rows += len(rows)
        row_issues = _check_detail_rows("pdf", key, heading, card, rows)
        issues.extend(row_issues)
        numbered_row = any(row["code"] == "numbered_object_placeholder" for row in row_issues)
        if NUMBERED_NAME.search(body.partition("对象记录明细")[0]) or (not numbered_row and NUMBERED_NAME.search(body)):
            issues.append(_detail_issue("pdf", key, heading, card, "numbered_object_placeholder", "含同名对象数字占位", field="正文"))
    if not any(item["code"] == "internal_service_account" for item in issues):
        if issue := _service_issue("pdf", "report", "报告", {}, "text", "正文", text):
            issues.append(issue)
    return {"checked_findings": count, "checked_rows": checked_rows, "issues": issues}


def _task_wording_input(view):
    def operation_label(value):
        if isinstance(value, str):
            return value.replace("挂载 VMware Tools 安装盘", "挂载客户机工具安装盘")
        if isinstance(value, list):
            return [operation_label(item) for item in value]
        if isinstance(value, dict):
            return {key: operation_label(item) for key, item in value.items()}
        return value

    output = dict(view)
    for name in ("findings", "historical_attention"):
        cards = []
        for card in view.get(name, ()):
            if card.get("key") != "TASK-DEEP-001":
                cards.append(card)
                continue
            item = operation_label(card)
            errors = item.pop("task_faults", ())
            for error in errors:
                for row in item.get("object_records", ()):
                    row[1] = row[1].replace(f"错误：{error}", "错误原文")
            item["task_faults"] = [{"kind": "log", "text": error} for error in errors]
            cards.append(item)
        output[name] = cards
    return output


def audit_deep_view(view, **counts):
    services = [issue for key, heading, card, _ in _cards(view) for issue in _card_service_issues("view", key, heading, card)]
    view = _task_wording_input(view)
    audit = audit_view(view, **counts)
    audit["issues"].extend(services)
    if not any(item["code"] == "repeated_sentence" for item in audit["issues"]):
        return audit
    # A rule has one approved explanation. Grade splits and distinct operation
    # windows each need it; repeated copy within one card group remains a warning.
    seen = defaultdict(set)
    comparison = dict(view)
    for collection in ("findings", "historical_attention"):
        cards = []
        for card in view.get(collection, ()):
            item = dict(card)
            bucket = item.get("level") or collection
            if item.get("group"):
                bucket = (bucket, item["group"], item.get("period") if item["group"] == "task_window" else item.get("title"))
            for field in ("meaning", "advice"):
                if item.get("key") and item.get(field):
                    key = item["key"], field, item[field]
                    if seen[key] and bucket not in seen[key]:
                        item[field] = ""
                    seen[key].add(bucket)
            cards.append(item)
        comparison[collection] = cards
    repeated = [item for item in audit_view(comparison, **counts)["issues"] if item["code"] == "repeated_sentence"]
    audit["issues"] = [item for item in audit["issues"] if item["code"] != "repeated_sentence"] + repeated
    return audit


def save_artifact_checks(view, destination, *, html=None, pdf=None, secrets=()):
    from vstacklens.application.artifact_safety import sanitize_text

    counts = view.get("statistics") if pdf is not None else None
    audit = audit_deep_view(view, html_counts=counts, pdf_counts=counts)
    formats = {}
    if html is not None:
        formats["html"] = html_checks(view, Path(html).read_text(encoding="utf-8"))
    if pdf is not None:
        formats["pdf"] = pdf_checks(view, pdf)
    audit["formats"] = formats
    for checked in formats.values():
        audit["issues"].extend(checked["issues"])
    for issue in audit["issues"]:
        for key in ("finding", "text"):
            if key in issue:
                issue[key] = sanitize_text(issue[key], *secrets)
    save_check(audit, destination, strict=False)
    return audit
