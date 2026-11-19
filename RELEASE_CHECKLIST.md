# VStackLens Release Checklist

Use this checklist before handing a Windows desktop build to a customer site.

## Scope Guard

- Keep the product described as a local offline VMware/vSphere inspection tool.
- Do not present SaaS login, online authorization, AI analysis, SMTP delivery, visual rule editing, or commercial PDF/PPT delivery as implemented.
- PDF report generation and its built-in viewer are supported; keep PPT and template export disabled or clearly marked for a later version until implemented.

## Engineering Gate

Run from the project root:

```powershell
python -m vstacklens.cli validate-rules --rulepack .\rulepacks\builtin-vsphere-v1
python -m pytest -q -p no:cacheprovider
python -m compileall src tests
```

Expected rulepack result:

```text
Validated rules: 64
```

## Desktop Package

Build the onedir bundle:

```powershell
.\packaging\build_desktop.ps1
```

Confirm the bundle contains:

- `dist\VStackLens\VStackLens.exe`
- `_internal\vstacklens\db\schema.sql`
- `_internal\vstacklens\defaults\desktop_config.template.json`
- `_internal\vstacklens\assets\icons\*`
- `_internal\vstacklens\reports\templates\*.j2`
- `_internal\rulepacks\builtin-vsphere-v1\**`

## Installer

Build the installer when Inno Setup 6 is available:

```powershell
.\packaging\build_installer.ps1
```

Expected installer:

```text
dist\installer\VStackLens-Setup-0.2.0.exe
```

Install scope must remain per-user:

- Install directory: `%LOCALAPPDATA%\Programs\VStackLens`
- Runtime data: `%LOCALAPPDATA%\VStackLens`
- Inno Setup: `DefaultDirName={localappdata}\Programs\VStackLens`
- Inno Setup: `PrivilegesRequired=lowest`

After install, verify Desktop and Start Menu shortcuts both target the installed `VStackLens.exe`, not a source checkout path.

## Offline Report

Generate a customer report package and confirm it contains only:

```text
index.html
assets/report.css
assets/report.js
data/customer_report_payload.json
```

Confirm the package opens offline and does not expose raw inspection results, rule catalog dumps, internal execution metadata, or external CDN/network references.
