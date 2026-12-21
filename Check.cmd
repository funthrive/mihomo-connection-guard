@echo off
setlocal
cd /d "%~dp0"
if not defined MIHOMO_HOME set "MIHOMO_HOME=%APPDATA%\com.follow\clash"
if not "%~1"=="" set "MIHOMO_HOME=%~f1"
echo Config: "%MIHOMO_HOME%\config.yaml"
if not exist "connection_prompt.exe" (echo Extract the entire ZIP first. & goto fail)
if not exist "%MIHOMO_HOME%\config.yaml" (echo Drag the folder containing config.yaml onto Check.cmd. & goto fail)
powershell.exe -NoProfile -NonInteractive -Command "$ErrorActionPreference='Stop';foreach($k in 'config','route','core'){ $r=(& .\connection_prompt.exe ('--inspect-'+$k) | ConvertFrom-Json); if(!$r.reviewed){Write-Host $r.error; exit 1}; if($k -ne 'config' -and !$r.core_health.healthy){$r.core_health.checks | Format-List | Out-Host;exit 2}; if($k -eq 'route' -and !$r.core_health.route_preview.proxy_verified){Write-Host 'Warning: Select proxy unavailable. Direct only.'}; if($k -eq 'core' -and !$r.log_connected){Write-Host 'Log connection failed';exit 3}; Write-Host $k OK}"
if errorlevel 1 goto fail
echo Ready. This check did not change any rules.
if /i "%~2"=="--check-only" exit /b 0
choice /c YN /n /m "Open Connection Guard now? [Y/N] "
if errorlevel 2 exit /b 0
if errorlevel 1 start "" "%~dp0connection_prompt.exe" --show
exit /b 0
:fail
echo Check README.md for setup and troubleshooting.
if /i not "%~2"=="--check-only" pause
exit /b 1
