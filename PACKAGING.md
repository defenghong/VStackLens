# VStackLens Packaging Notes

## Current Goal

M4 packaging preparation targets an offline Windows desktop delivery. Customer sites must not install Python packages manually. The package must include the Python runtime, third-party dependencies, the desktop app, rulepacks, report templates, and the SQLite schema.

The current product scope remains local and offline:

- Desktop entry point: `python -m vstacklens.cli desktop`
- CLI automation entry point: `python -m vstacklens.cli ...`
- Customer report package: `index.html`, `assets/`, `data/customer_report_payload.json`
- Desktop data defaults: `%LOCALAPPDATA%\VStackLens`
- Installer scope: per-user install under `%LOCALAPPDATA%\Programs\VStackLens`, without requiring administrator elevation
- Builtin rulepack: `rulepacks\builtin-vsphere-v1`

Do not present online licensing, SaaS login, PDF/PPT generation, SMTP delivery, AI analysis, or template editing as implemented capabilities until those features are actually built.

## Required Bundled Items

- `vstacklens` Python package
- Python dependencies from `pyproject.toml`
- Optional desktop dependency: `PySide6-Essentials`
- `src/vstacklens/db/schema.sql`
- `src/vstacklens/defaults/*.json`
- `src/vstacklens/reports/templates/*.j2`
- `rulepacks/builtin-vsphere-v1/**`

Runtime resource lookup is centralized in `vstacklens.resources` and must continue to work from:

- source checkout
- editable install
- PyInstaller onedir bundle
- PyInstaller onefile temporary extraction directory

## Build Scaffold

The first PyInstaller scaffold lives at:

```text
packaging/pyinstaller/vstacklens-desktop.spec
```

Build from the project root with the repeatable wrapper:

```powershell
.\packaging\build_desktop.ps1
```

The wrapper installs `.[package,test]`, runs the validation gate, builds the PyInstaller onedir bundle, and checks that the required runtime resources were bundled.

For the full delivery package, use the top-level wrapper:

```powershell
.\build-package.ps1
```

It builds `dist\VStackLens\VStackLens.exe` first and then compiles the Inno Setup installer when `ISCC.exe` is available. Use `-SkipInstaller` to produce only the portable onedir bundle.

For manual PyInstaller work, use:

```powershell
.\.python312\python.exe -m pip install -e ".[package]"
.\.python312\python.exe -m PyInstaller .\packaging\pyinstaller\vstacklens-desktop.spec --clean --noconfirm
```

Expected output:

```text
dist\VStackLens\VStackLens.exe
```

## Pre-Build Validation

Run the normal engineering gate before building an installer:

```powershell
.\.python312\python.exe -m pytest -q
.\.python312\python.exe -m vstacklens.cli validate-rules --rulepack .\rulepacks\builtin-vsphere-v1
.\.python312\python.exe -m compileall src tests
```

## Clean-VM Smoke Test

On a Windows VM without Python installed:

1. Launch `dist\VStackLens\VStackLens.exe`.
2. Confirm the local login screen opens.
3. Confirm default desktop paths point to `%LOCALAPPDATA%\VStackLens`.
4. Confirm the bundled rulepack validates from the rulepack page.
5. Initialize or run an inspection and confirm SQLite schema creation works.
6. Generate a customer report package and confirm it opens offline in a browser.
7. Confirm the report package does not expose raw inspection JSON, rule catalog dumps, or internal rule execution metadata.

## Installer Readiness Notes

The first Inno Setup scaffold lives at:

```text
packaging/inno/vstacklens.iss
```

After `dist\VStackLens\VStackLens.exe` exists, compile the installer with Inno Setup 6:

```powershell
.\packaging\build_installer.ps1
```

For manual Inno Setup work, use:

```powershell
iscc .\packaging\inno\vstacklens.iss
```

Expected output:

```text
dist\installer\VStackLens-Setup-0.2.0.exe
```

The installer wraps the PyInstaller output and adds:

- Start Menu shortcut
- Desktop shortcut
- uninstall entry
- per-user install directory under `%LOCALAPPDATA%\Programs\VStackLens`
- no automatic network calls
- no automatic service registration until background scheduling is implemented

Runtime data is initialized outside the install directory:

```text
%LOCALAPPDATA%\VStackLens\data
%LOCALAPPDATA%\VStackLens\reports
%LOCALAPPDATA%\VStackLens\logs
%LOCALAPPDATA%\VStackLens\config
```

The install directory contains the application bundle. Runtime data, logs, reports, and local configuration stay under `%LOCALAPPDATA%\VStackLens` so upgrades and uninstalls do not depend on writing into the application directory.

Keep rule scoring, collectors, and report semantics unchanged during packaging work unless a packaging issue proves a code change is required.
