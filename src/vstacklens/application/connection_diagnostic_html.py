"""Shared content-identical HTML publication for connection failures."""
from html import escape
from vstacklens.application.artifact_publish import staged_report
from vstacklens.application.connection_probe import format_connection_diagnostic


def publish_connection_html(report_dir,diagnostic,*,secrets=()):
    from vstacklens.application.artifact_safety import ensure_artifacts_safe,sanitize_text
    with staged_report(report_dir) as (stage,target):
        text=escape(sanitize_text(format_connection_diagnostic(diagnostic),*secrets,max_chars=None))
        (stage/'index.html').write_text(
            '<!doctype html><html lang="zh-CN"><head><meta charset="utf-8">'
            '<meta name="viewport" content="width=device-width,initial-scale=1">'
            '<title>vCenter 连接诊断</title><style>body{font-family:Microsoft YaHei,sans-serif;'
            'max-width:960px;margin:40px auto;padding:0 24px;color:#24211c;line-height:1.7}'
            'pre{white-space:pre-wrap;overflow-wrap:anywhere;font:inherit;background:#f6f4ef;'
            'padding:20px;border-radius:8px}</style></head><body><h1>vCenter 连接诊断</h1>'
            '<p>连接未成功，未采集环境清单，也未形成健康评估结论。</p>'
            f'<pre>{text}</pre></body></html>',encoding='utf-8')
        ensure_artifacts_safe([stage/'index.html'],secrets=secrets)
    return target/'index.html'
