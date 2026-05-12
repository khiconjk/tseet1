@echo off
setlocal EnableExtensions EnableDelayedExpansion

REM ============================================================
REM V112 EXTENDED API AUDIT RUNNER
REM - Installs/runs V112ExtendedApiAudit-debug.apk.
REM - Grants permissions/appops where possible.
REM - Pulls report from run-as and logcat tag.
REM ============================================================

cd /d "%~dp0"

set "ADB=%~dp0adb.exe"
if not exist "%ADB%" set "ADB=adb"

set "APK=%~1"
if "%APK%"=="" set "APK=%~dp0V112ExtendedApiAudit-debug.apk"
if not exist "%APK%" set "APK=%~dp0app-debug.apk"

for /f %%T in ('powershell -NoProfile -Command "Get-Date -Format yyyyMMdd_HHmmss"') do set "TS=%%T"
set "OUTDIR=%~dp0v112_extended_api_audit_%TS%"
mkdir "%OUTDIR%" >nul 2>&1

set "LOG=%OUTDIR%\v112_extended_api_audit_check.txt"
set "APPLOG=%OUTDIR%\v112_api_logcat.txt"
set "REPORT=%OUTDIR%\v112_api_audit_report.txt"
set "DANGER=%OUTDIR%\v112_possible_danger_lines.txt"
set "PKG=com.khiconjk.v112apiaudit"

> "%LOG%" echo ===== V112 EXTENDED API AUDIT RUNNER =====
>> "%LOG%" echo Generated: %DATE% %TIME%
>> "%LOG%" echo APK=%APK%
>> "%LOG%" echo.

"%ADB%" wait-for-device
"%ADB%" devices >> "%LOG%" 2>&1

if not exist "%APK%" (
  >> "%LOG%" echo APK_NOT_FOUND=%APK%
  type "%LOG%"
  pause
  exit /b 1
)

echo ===== INSTALL APK =====
"%ADB%" install -r -d "%APK%" >> "%LOG%" 2>&1

echo ===== GRANT PERMISSIONS / APPOPS =====
"%ADB%" shell "pm grant %PKG% android.permission.GET_ACCOUNTS 2>/dev/null || true; pm grant %PKG% android.permission.READ_CONTACTS 2>/dev/null || true; pm grant %PKG% android.permission.READ_EXTERNAL_STORAGE 2>/dev/null || true; pm grant %PKG% android.permission.READ_MEDIA_IMAGES 2>/dev/null || true; pm grant %PKG% android.permission.READ_MEDIA_VIDEO 2>/dev/null || true; pm grant %PKG% android.permission.READ_MEDIA_AUDIO 2>/dev/null || true; appops set %PKG% GET_USAGE_STATS allow 2>/dev/null || cmd appops set %PKG% GET_USAGE_STATS allow 2>/dev/null || true; appops set %PKG% READ_EXTERNAL_STORAGE allow 2>/dev/null || true; appops get %PKG% 2>/dev/null | grep -iE 'usage|storage|media|account|contact' || true" >> "%LOG%" 2>&1

echo ===== CLEAR LOGCAT AND LAUNCH =====
"%ADB%" logcat -c >> "%LOG%" 2>&1
"%ADB%" shell "am force-stop %PKG%; monkey -p %PKG% -c android.intent.category.LAUNCHER 1" >> "%LOG%" 2>&1

echo ===== WAIT APP =====
timeout /t 10 /nobreak >nul

echo ===== PULL REPORT VIA run-as =====
"%ADB%" shell "run-as %PKG% cat files/v112_api_audit_report.txt" > "%REPORT%" 2>> "%LOG%"

echo ===== COLLECT LOGCAT TAG =====
"%ADB%" logcat -d -s V112_API_AUDIT:I *:S > "%APPLOG%" 2>> "%LOG%"

powershell -NoProfile -ExecutionPolicy Bypass -Command ^
  "$report='%REPORT%'; $danger='%DANGER%';" ^
  "$pat='ERROR:|NO_READ|NOT_FOUND|settings\\..*=\\d{8,}|deviceconfig\\..*=\\d{8,}|minAdded=20|minModified=20|minTaken=20|chrome\\.dataDir\\.exists=true.*canRead=true|trill\\.webview\\.exists=true.*canRead=true|shopee\\.dataDir\\.exists=true.*canRead=true|verifiedbootstate=orange|vbmeta\\.device_state=unlocked|warranty_bit=1';" ^
  "if(Test-Path $report){ Select-String -Path $report -Pattern $pat | ForEach-Object {$_.Line} | Set-Content $danger } else { 'REPORT_NOT_FOUND' | Set-Content $danger }"

>> "%LOG%" echo.
>> "%LOG%" echo ===== REPORT =====
type "%REPORT%" >> "%LOG%" 2>&1

>> "%LOG%" echo.
>> "%LOG%" echo ===== POSSIBLE DANGER LINES =====
if exist "%DANGER%" (
  type "%DANGER%" >> "%LOG%" 2>&1
) else (
  >> "%LOG%" echo NONE
)

>> "%LOG%" echo.
>> "%LOG%" echo ===== LOGCAT TAG =====
type "%APPLOG%" >> "%LOG%" 2>&1

>> "%LOG%" echo.
>> "%LOG%" echo ===== DONE =====
>> "%LOG%" echo Send back:
>> "%LOG%" echo %LOG%
>> "%LOG%" echo %REPORT%
>> "%LOG%" echo %DANGER%

type "%LOG%"
echo.
pause
exit /b 0
