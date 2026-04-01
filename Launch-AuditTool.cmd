@echo off
:: CIS Security Audit Tool - Quick Launcher
:: Right-click this file and select "Run as administrator" for full results

:: Check for admin rights
net session >nul 2>&1
if %errorLevel% == 0 (
    echo Running as Administrator - OK
) else (
    echo WARNING: Not running as Administrator. Some checks will fail.
    echo Right-click this file and choose "Run as administrator" for full results.
    echo.
    pause
)

powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0CIS-Audit-Tool.ps1"
