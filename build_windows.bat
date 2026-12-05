@echo off
setlocal EnableExtensions
title Artemis - Threat Hunter build

rem ------------------------------------------------------------------
rem  Builds Artemis.exe on Windows.
rem    build_windows.bat           single-file build  -> dist\Artemis.exe
rem    build_windows.bat onedir    folder build       -> dist\Artemis\Artemis.exe
rem                                (use when AppLocker/AV blocks the
rem                                 single file unpacking into %%TEMP%%)
rem    build_windows.bat noattack  skip the MITRE ATT&CK download (built-in technique list)
rem    build_windows.bat nosigma   skip the SigmaHQ download (curated only)
rem    build_windows.bat noyara    skip the YARA Forge download and YARA bundle
rem    Options can be combined: build_windows.bat onedir nosigma noyara
rem    Offline ATT&CK: put MITRE's enterprise-attack.json next to this script.
rem    Offline Sigma: put SigmaHQ's sigma-master.zip next to this script.
rem    Offline YARA: put YARA Forge's yara-forge-rules-core.zip next to this script.
rem  Needs: Python 3.10-3.13 and internet access (the MITRE ATT&CK catalog and
rem  the SigmaHQ and YARA Forge rules are downloaded at build time; if a download fails the
rem  build continues with the built-in catalog and without the Sigma or YARA bundle).
rem ------------------------------------------------------------------

cd /d "%~dp0"

set "MODE=--onefile"
set "OUT=dist\Artemis.exe"
set "NOSIGMA="
set "NOATTACK="
set "NOYARA="
for %%A in (%*) do (
    if /i "%%~A"=="onedir" set "MODE=--onedir"
    if /i "%%~A"=="onedir" set "OUT=dist\Artemis\Artemis.exe"
    if /i "%%~A"=="nosigma" set "NOSIGMA=1"
    if /i "%%~A"=="noattack" set "NOATTACK=1"
    if /i "%%~A"=="noyara" set "NOYARA=1"
)

echo.
echo [1/10] Looking for Python 3.10 - 3.13 ...
set "PY="
for %%V in (3.13 3.12 3.11 3.10) do (
    if not defined PY (
        py -%%V -c "import sys" >nul 2>&1 && set "PY=py -%%V"
    )
)
if not defined PY (
    echo   ERROR: No Python 3.10-3.13 found through the "py" launcher.
    echo   Install Python 3.12 from https://www.python.org/downloads/
    echo   and keep "py launcher" and "Add python.exe to PATH" ticked.
    goto :fail
)
for /f "delims=" %%i in ('%PY% -c "import sys; print(sys.version.split()[0])"') do set "PYVER=%%i"
echo   Using Python %PYVER%  (%PY%)

echo.
echo [2/10] Creating a clean build environment (.venv-build) ...
if not exist ".venv-build\Scripts\python.exe" (
    %PY% -m venv .venv-build || goto :fail
)
set "VPY=.venv-build\Scripts\python.exe"
if exist build rmdir /s /q build

echo.
echo [3/10] Installing dependencies ...
"%VPY%" -m pip install --upgrade pip --quiet || goto :fail
"%VPY%" -m pip install -r requirements.txt "pyinstaller>=6.0" --quiet || goto :fail

echo.
echo [4/10] Downloading MITRE ATT^&CK and building the technique catalog ...
rem  Remove generated files from an earlier build so a failed download
rem  really falls back instead of bundling stale data.
if exist "content\attack_catalog.json" del /q "content\attack_catalog.json"
if exist "content\sigma_bundle.json" del /q "content\sigma_bundle.json"
if exist "content\sigma_bundle_skipped.json" del /q "content\sigma_bundle_skipped.json"
if exist "content\yara_bundle.json" del /q "content\yara_bundle.json"
if exist "content\yara_bundle_dropped.json" del /q "content\yara_bundle_dropped.json"
if not exist "build\attack" mkdir "build\attack"
if defined NOATTACK goto :catalog_skip_requested
if exist "enterprise-attack.json" goto :catalog_local
echo   Downloading about 45 MB from GitHub. This can take a few minutes.
where curl.exe >nul 2>&1
if %errorlevel% neq 0 goto :catalog_ps_dl
curl.exe -L --fail --retry 3 --connect-timeout 30 --max-time 900 -o "build\attack\enterprise-attack.json" "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack.json"
if %errorlevel% neq 0 goto :catalog_ps_dl
goto :catalog_build
:catalog_ps_dl
echo   Retrying the download through PowerShell (uses the Windows proxy, no progress shown) ...
powershell -NoProfile -ExecutionPolicy Bypass -Command "$ProgressPreference = 'SilentlyContinue'; [Net.ServicePointManager]::SecurityProtocol = 'Tls12'; [Net.WebRequest]::DefaultWebProxy.Credentials = [Net.CredentialCache]::DefaultCredentials; try { Invoke-WebRequest -UseBasicParsing -TimeoutSec 900 -Uri 'https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack.json' -OutFile 'build\attack\enterprise-attack.json' } catch { Write-Host $_.Exception.Message; exit 1 }"
if %errorlevel% neq 0 goto :catalog_warn
goto :catalog_build
:catalog_local
echo   Using enterprise-attack.json found next to this script (no download).
copy /y "enterprise-attack.json" "build\attack\enterprise-attack.json" >nul
if %errorlevel% neq 0 goto :catalog_warn
:catalog_build
echo   Building the technique catalog (about 30 seconds) ...
"%VPY%" artemis_main.py --build-catalog "build\attack\enterprise-attack.json" "content\attack_catalog.json"
if %errorlevel% neq 0 goto :catalog_warn
goto :catalog_done
:catalog_skip_requested
echo   Skipped (noattack option). The built-in technique list will be used.
goto :catalog_done
:catalog_warn
if exist "content\attack_catalog.json" del /q "content\attack_catalog.json"
echo   WARNING: Could not download or convert the ATT^&CK catalog.
echo   To build offline, download enterprise-attack.json from the MITRE attack-stix-data
echo   repository and put it next to this script. The built-in technique list will be used instead.
:catalog_done

echo.
echo [5/10] Downloading the SigmaHQ rules ...
set "SIGMA_OK="
set "SG=build\sigma\sigma-master"
if defined NOSIGMA goto :sigma_skip_requested
if exist "sigma-master.zip" goto :sigma_local
echo   Downloading about 30-60 MB from GitHub. This can take a few minutes.
where curl.exe >nul 2>&1
if %errorlevel% neq 0 goto :sigma_ps_dl
curl.exe -L --fail --retry 3 --connect-timeout 30 --max-time 900 -o "build\sigma.zip" "https://github.com/SigmaHQ/sigma/archive/refs/heads/master.zip"
if %errorlevel% neq 0 goto :sigma_ps_dl
goto :sigma_unpack
:sigma_ps_dl
echo   Retrying the download through PowerShell (uses the Windows proxy) ...
powershell -NoProfile -ExecutionPolicy Bypass -Command "$ProgressPreference = 'SilentlyContinue'; [Net.ServicePointManager]::SecurityProtocol = 'Tls12'; [Net.WebRequest]::DefaultWebProxy.Credentials = [Net.CredentialCache]::DefaultCredentials; try { Invoke-WebRequest -UseBasicParsing -TimeoutSec 900 -Uri 'https://github.com/SigmaHQ/sigma/archive/refs/heads/master.zip' -OutFile 'build\sigma.zip' } catch { Write-Host $_.Exception.Message; exit 1 }"
if %errorlevel% neq 0 goto :sigma_dl_warn
goto :sigma_unpack
:sigma_local
echo   Using sigma-master.zip found next to this script (no download).
copy /y "sigma-master.zip" "build\sigma.zip" >nul
if %errorlevel% neq 0 goto :sigma_dl_warn
:sigma_unpack
echo   Unpacking only the Windows rule folders ...
if not exist "build\sigma" mkdir "build\sigma"
where tar.exe >nul 2>&1
if %errorlevel% neq 0 goto :sigma_ps_unpack
rem  tar reports an error for a folder missing from the archive; the check
rem  below decides success, so its exit code is not used here.
tar.exe -xf "build\sigma.zip" -C "build\sigma" "sigma-master/rules/windows" "sigma-master/rules-threat-hunting/windows" "sigma-master/rules-emerging-threats" 2>nul
goto :sigma_check
:sigma_ps_unpack
echo   tar.exe not found; unpacking with PowerShell. This can take 10+ minutes.
powershell -NoProfile -ExecutionPolicy Bypass -Command "$ProgressPreference = 'SilentlyContinue'; try { Expand-Archive -LiteralPath 'build\sigma.zip' -DestinationPath 'build\sigma' -Force } catch { Write-Host $_.Exception.Message; exit 1 }"
if %errorlevel% neq 0 goto :sigma_dl_warn
:sigma_check
if not exist "%SG%\rules\windows" goto :sigma_dl_warn
set "SIGMA_OK=1"
goto :sigma_dl_done
:sigma_skip_requested
echo   Skipped (nosigma option).
goto :sigma_dl_done
:sigma_dl_warn
echo   WARNING: Could not download or unpack the SigmaHQ rules.
echo   If the unpack failed, a very long project path may exceed the Windows path limit:
echo   move this folder to a short path such as C:\Tools\artemis and build again.
echo   To build offline, download sigma-master.zip from GitHub and put it next to this script.
echo   The app will be built without the bundled Sigma detections.
:sigma_dl_done

echo.
echo [6/10] Downloading YARA Forge core rules ...
set "YARA_OK="
set "YD=build\yara"
if defined NOYARA goto :yara_skip_requested
if exist "yara-forge-rules-core.zip" goto :yara_local
echo   Downloading a few MB from GitHub ...
where curl.exe >nul 2>&1
if %errorlevel% neq 0 goto :yara_ps_dl
curl.exe -L --fail --retry 3 --connect-timeout 30 --max-time 900 -o "build\yara-forge.zip" "https://github.com/YARAHQ/yara-forge/releases/latest/download/yara-forge-rules-core.zip"
if %errorlevel% neq 0 goto :yara_ps_dl
goto :yara_unpack
:yara_ps_dl
echo   Retrying the download through PowerShell (uses the Windows proxy) ...
powershell -NoProfile -ExecutionPolicy Bypass -Command "$ProgressPreference = 'SilentlyContinue'; [Net.ServicePointManager]::SecurityProtocol = 'Tls12'; [Net.WebRequest]::DefaultWebProxy.Credentials = [Net.CredentialCache]::DefaultCredentials; try { Invoke-WebRequest -UseBasicParsing -TimeoutSec 900 -Uri 'https://github.com/YARAHQ/yara-forge/releases/latest/download/yara-forge-rules-core.zip' -OutFile 'build\yara-forge.zip' } catch { Write-Host $_.Exception.Message; exit 1 }"
if %errorlevel% neq 0 goto :yara_dl_warn
goto :yara_unpack
:yara_local
echo   Using yara-forge-rules-core.zip found next to this script (no download).
copy /y "yara-forge-rules-core.zip" "build\yara-forge.zip" >nul
if %errorlevel% neq 0 goto :yara_dl_warn
:yara_unpack
if not exist "build\yara" mkdir "build\yara"
where tar.exe >nul 2>&1
if %errorlevel% neq 0 goto :yara_ps_unpack
tar.exe -xf "build\yara-forge.zip" -C "build\yara"
if %errorlevel% neq 0 goto :yara_dl_warn
goto :yara_check
:yara_ps_unpack
echo   tar.exe not found; unpacking with PowerShell.
powershell -NoProfile -ExecutionPolicy Bypass -Command "$ProgressPreference = 'SilentlyContinue'; try { Expand-Archive -LiteralPath 'build\yara-forge.zip' -DestinationPath 'build\yara' -Force } catch { Write-Host $_.Exception.Message; exit 1 }"
if %errorlevel% neq 0 goto :yara_dl_warn
:yara_check
dir /s /b "%YD%\*.yar" >nul 2>&1
if %errorlevel% neq 0 goto :yara_dl_warn
set "YARA_OK=1"
goto :yara_dl_done
:yara_skip_requested
echo   Skipped (noyara option).
goto :yara_dl_done
:yara_dl_warn
echo   WARNING: Could not download or unpack the YARA Forge rules.
echo   To build offline, download yara-forge-rules-core.zip from
echo   https://github.com/YARAHQ/yara-forge/releases and put it next to this script.
echo   The app will be built with the curated YARA rules only.
:yara_dl_done

echo.
echo [7/10] Building the YARA bundle ...
if defined NOYARA goto :ybundle_skip_requested
"%VPY%" -m pip install yara-python --quiet
if %errorlevel% neq 0 goto :yara_py_warn
"%VPY%" artemis_main.py --check-yara-curated
goto :ybundle_build
:yara_py_warn
echo   WARNING: yara-python could not be installed. YARA rule validation is skipped:
echo   the curated rules were not compiled, and the bundle uses Artemis's own structural checks.
:ybundle_build
if not defined YARA_OK goto :ybundle_skip
rem  The folder is passed as one argument (a list of .yar files could exceed cmd's line limit).
"%VPY%" artemis_main.py --build-yara-bundle "content\yara_bundle.json" "%YD%"
if %errorlevel% neq 0 goto :ybundle_warn
goto :ybundle_done
:ybundle_warn
if exist "content\yara_bundle.json" del /q "content\yara_bundle.json"
echo   WARNING: YARA conversion failed. The app will be built with the curated YARA rules only.
goto :ybundle_done
:ybundle_skip_requested
echo   Skipped (noyara option).
goto :ybundle_done
:ybundle_skip
echo   Skipped (no YARA Forge rules downloaded).
:ybundle_done
if exist "content\yara_bundle_dropped.json" move /y "content\yara_bundle_dropped.json" "build\yara_bundle_dropped.json" >nul 2>&1

echo.
echo [8/10] Converting the Sigma rules into the bundle ...
echo   Converting each rule to queries and keeping its rule text (for the Rules tab and downloads).
if not defined SIGMA_OK goto :bundle_skip
set RDIRS="%SG%\rules\windows"
if exist "%SG%\rules-threat-hunting\windows" set RDIRS=%RDIRS% "%SG%\rules-threat-hunting\windows"
if exist "%SG%\rules-emerging-threats" set RDIRS=%RDIRS% "%SG%\rules-emerging-threats"
"%VPY%" artemis_main.py --build-sigma-bundle "content\sigma_bundle.json" %RDIRS%
if %errorlevel% neq 0 goto :bundle_warn
goto :bundle_done
:bundle_warn
if exist "content\sigma_bundle.json" del /q "content\sigma_bundle.json"
echo   WARNING: Sigma conversion failed. The app will be built without the bundled Sigma detections.
goto :bundle_done
:bundle_skip
echo   Skipped (no Sigma rules downloaded).
:bundle_done
if exist "content\sigma_bundle_skipped.json" move /y "content\sigma_bundle_skipped.json" "build\sigma_bundle_skipped.json" >nul 2>&1

echo.
echo [9/10] Self-test: rendering the app offline ...
"%VPY%" artemis_main.py --export-html "%TEMP%\artemis-selftest.html" --with-sigma >nul
if %errorlevel% neq 0 goto :selftest_fail
echo   OK
goto :selftest_done
:selftest_fail
echo   ERROR: Self-test failed. Run this to see the error:
echo     %VPY% artemis_main.py --export-html test.html --with-sigma
goto :fail
:selftest_done

echo.
echo [10/10] Packaging with PyInstaller (%MODE%) ...
if exist dist rmdir /s /q dist
"%VPY%" -m PyInstaller %MODE% --windowed --noconfirm --clean ^
    --name Artemis ^
    --icon "artemis\ui\artemis.ico" ^
    --paths . ^
    --add-data "artemis\ui;artemis\ui" ^
    --add-data "content;content" ^
    --exclude-module yara ^
    --collect-submodules openpyxl ^
    --hidden-import et_xmlfile ^
    artemis_main.py
if %errorlevel% neq 0 goto :fail

if not exist "%OUT%" (
    echo   ERROR: PyInstaller finished but %OUT% was not created.
    goto :fail
)

rem Ship the licence files beside the exe (MIT licence and third-party notices).
for %%F in ("%OUT%") do set "OUTDIR=%%~dpF"
copy /y "LICENSE" "%OUTDIR%LICENSE.txt" >nul
copy /y "NOTICE" "%OUTDIR%NOTICE.txt" >nul
if not exist "%OUTDIR%licenses" mkdir "%OUTDIR%licenses"
copy /y "licenses\*" "%OUTDIR%licenses\" >nul

echo.
echo ==================================================================
echo   Build OK:  %CD%\%OUT%
echo   LICENSE.txt, NOTICE.txt and licenses\ are next to it; keep them with the exe.
echo   Copy it anywhere and double-click to run (no Python needed).
echo   Optional: put your own technique YAML files in
echo   content\techniques\ next to the exe to add or override detections,
echo   and content\versions\*.yaml to adjust a SIEM or KATA target.
echo ==================================================================
echo.
pause
exit /b 0

:fail
echo.
echo   Build FAILED. Scroll up for the first error message.
echo.
pause
exit /b 1
