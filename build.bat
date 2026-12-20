@echo off
rem Builds Release\LPersistScan-Win\LPersistScan-Win.exe in a clean venv (Python 3.11), then the release zip
cd /d "%~dp0"
rem Version: single source in the script (line VERSION = "x.y.z")
for /f "tokens=2 delims==# " %%v in ('findstr /b /c:"VERSION =" LPersistScan-Win.py') do set VERSION=%%~v

if not exist venv (
    py -3.11 -m venv venv
    if errorlevel 1 exit /b 1
)
venv\Scripts\python -m pip install -r requirements.txt
if errorlevel 1 exit /b 1

rem Inside an exe, dissect cannot discover its plugins by walking the .py files: it reads this pre-generated list
venv\Scripts\python -m dissect.target.tools.build_pluginlist > venv\Lib\site-packages\dissect\target\plugins\_pluginlist.py
if errorlevel 1 exit /b 1

venv\Scripts\pyinstaller --noconfirm --clean --onedir --name LPersistScan-Win ^
    --distpath Release --workpath build --specpath build ^
    --collect-submodules dissect --collect-data magika --collect-data mscerts --collect-data signify ^
    LPersistScan-Win.py
if errorlevel 1 exit /b 1

rem PyInstaller bundles an MSVC runtime 14.31 that is too old: onnxruntime (Magika) needs 14.40 or later,
rem otherwise access violation at startup. Bundle the Windows one, so the exe does not depend on the installed redist.
for %%f in (msvcp140.dll vcruntime140.dll vcruntime140_1.dll) do copy /Y "%SystemRoot%\System32\%%f" Release\LPersistScan-Win\_internal\ >nul

copy /Y lolbas.json Release\LPersistScan-Win\ >nul
copy /Y LReader.html Release\LPersistScan-Win\ >nul
if not exist Release\LPersistScan-Win\config.ini copy config.ini.example Release\LPersistScan-Win\config.ini >nul
echo Build OK : Release\LPersistScan-Win\LPersistScan-Win.exe

rem The folder was just recreated by PyInstaller: config.ini is the empty example, no Results, no VT cache
set ZIP=Release\LPersistScan-Win-v%VERSION%-win64.zip
powershell -NoProfile -Command "Compress-Archive -Path 'Release\LPersistScan-Win' -DestinationPath '%ZIP%' -Force"
if errorlevel 1 exit /b 1
echo Zip OK   : %ZIP%
