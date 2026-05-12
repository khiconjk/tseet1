# V112 Extended API Audit

V112 is not a patch. It is a wider app-level proof tool after V109/V110.

It audits:

- Build / verified boot / rollback-like props
- `/proc/uptime`, `/proc/stat btime`, `/proc/self/stat`
- SettingsProvider wide scan
- DeviceConfig / Phenotype-like public API
- AccountManager account visibility
- MediaStore timestamps
- WebView / app profile file timestamps
- basic sandbox access to Chrome/Shopee/Trill data paths

## Build on GitHub Actions

Upload this folder to a repo root and run:

`.github/workflows/build-v112-api-audit.yml`

Download artifact:

`V112ExtendedApiAudit-debug.apk`

## Run on Windows

Copy APK to:

`D:\platform-tools\V112ExtendedApiAudit-debug.apk`

Copy runner:

`run_v112_extended_api_audit.bat`

Run:

```bat
cd /d D:\platform-tools
run_v112_extended_api_audit.bat
```

Send back:

```text
v112_extended_api_audit_YYYYMMDD_HHMMSS\v112_extended_api_audit_check.txt
v112_extended_api_audit_YYYYMMDD_HHMMSS\v112_api_audit_report.txt
v112_extended_api_audit_YYYYMMDD_HHMMSS\v112_possible_danger_lines.txt
```

## Interpretation

Good signs:

- Settings sensitive keys are `--` or `null`
- DeviceConfig timestamp-like keys are absent or neutral
- AccountManager does not expose unexpected old accounts
- MediaStore timestamps do not reveal unwanted old device history
- Other app private data dirs are not readable
- `/proc` values align with fake uptime baseline

If a leak appears, patch only that exact surface in V113+.
