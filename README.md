# CIS Security Audit Tool (PowerShell) 🛡️

[![PowerShell 5.1+](https://img.shields.io/badge/PowerShell-5.1%2B-blue)](https://learn.microsoft.com/powershell/)
[![Platform Windows](https://img.shields.io/badge/Platform-Windows-0078d4)](https://www.microsoft.com/windows)
[![Reports HTML/PDF](https://img.shields.io/badge/Reports-HTML%20%7C%20PDF-10b981)](#outputs)

Windows security audit tool with a GUI and command-line mode. Runs baseline checks, summarizes results, and exports reports to HTML or PDF.

## Features

- 🖥️ GUI mode for running audits, filtering results, and exporting reports
- ⚙️ Command-line mode for automation (`-NoGUI`)
- 📄 Report export:
  - HTML (always available)
  - PDF (uses installed Microsoft Edge or Google Chrome in headless mode)
- Modules:
  - 🪟 Windows checks (server + workstation baseline items)
  - 🧩 Active Directory checks (requires RSAT AD module)
- 🎨 Light-themed reports

## Requirements

- Windows PowerShell 5.1
- Recommended: Run PowerShell as Administrator (some checks require elevation)
- For PDF export: Microsoft Edge or Google Chrome installed
- For AD checks: Active Directory PowerShell module (RSAT)

## How to Run (GUI) 🖱️

From the repository folder:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\CIS-Audit-Tool.ps1
```

Or double-click:

- `Launch-AuditTool.cmd`

## How to Run (Command Line) ⌨️

Generate an HTML report:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\CIS-Audit-Tool.ps1 -NoGUI
```

Generate a PDF report:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\CIS-Audit-Tool.ps1 -NoGUI -Pdf
```

## Outputs

- Reports are saved as:
  - `CIS-Audit-<COMPUTERNAME>-<timestamp>.html`
  - `CIS-Audit-<COMPUTERNAME>-<timestamp>.pdf`
  - Default folder: `.\Reports` (auto-created)

## Workstation Support (Windows 10/11)

The Windows module includes workstation baseline items and detects whether the target is a workstation (Windows 10/11) vs server. On workstations, additional endpoint-focused checks are included (for example: UAC, SMBv1, BitLocker status).

## Troubleshooting

- 🚫 **Script is blocked / cannot run**
  - Run with a process-only bypass (does not change system policy):

    ```powershell
    powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\CIS-Audit-Tool.ps1
    ```

  - If Windows marked the file as downloaded (“blocked”), unblock it:

    ```powershell
    Unblock-File -Path .\CIS-Audit-Tool.ps1
    Unblock-File -Path .\Modules\*.psm1
    ```

  - If you see “running scripts is disabled on this system”, you can also set a less restrictive policy for your user:

    ```powershell
    Set-ExecutionPolicy -Scope CurrentUser -ExecutionPolicy RemoteSigned
    ```

- **Not running as Administrator**
  - Some checks may return incomplete results. Re-run PowerShell “Run as Administrator”.

- **AD checks show RSAT missing**
  - Install RSAT (Windows 10/11):
    - `Add-WindowsCapability -Online -Name Rsat.ActiveDirectory.DS-LDS.Tools~~~~0.0.1.0`

- **PDF export fails**
  - Ensure Microsoft Edge or Google Chrome is installed and can run headless.

## Project Structure

- `CIS-Audit-Tool.ps1` - Main entry point (GUI + CLI)
- `Modules/WindowsAudit.psm1` - Windows security checks
- `Modules/ADaudit.psm1` - Active Directory checks
- `Modules/ReportGenerator.psm1` - HTML/PDF report generation
