"""Customer Deep report outputs share one saved projection and no Word generator."""
from pathlib import Path

from vstacklens.application.report_names import report_filename
from vstacklens.reports.deep_report_check import save_artifact_checks
from vstacklens.reports.report_template import write_view_report
from vstacklens.reports.specialist_pdf import render_specialist_pdf


def render_deep_html(view, destination, *, source=None, secrets=()):
    return write_view_report('deep', view, destination, source=source, source_alias='deep_report_payload.json', secrets=secrets)


def render_deep_pdf(view, destination, *, secrets=()):
    destination = Path(destination)
    html = destination.parent / report_filename(view['meta']['title'], '.html')
    html = html if html.is_file() else None
    try:
        pdf = render_specialist_pdf('deep', view, destination, secrets=secrets)
    except Exception:
        if html:
            save_artifact_checks(view, destination.parent, html=html, secrets=secrets)
        raise
    save_artifact_checks(view, destination.parent, html=html, pdf=pdf, secrets=secrets)
    return pdf
