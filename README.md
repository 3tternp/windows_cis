# CIS Security Audit Tool (PowerShell) 🛡️

[![Version 2.1.1](https://img.shields.io/badge/Version-2.3.0-6366f1)](#patch-level-and-end-of-life-checks)
[![PowerShell 5.1+](https://img.shields.io/badge/PowerShell-5.1%2B-blue)](https://learn.microsoft.com/powershell/)
[![Platform Windows](https://img.shields.io/badge/Platform-Windows-0078d4)](https://www.microsoft.com/windows)
[![Reports HTML/PDF](https://img.shields.io/badge/Reports-HTML%20%7C%20PDF-10b981)](#outputs)

Windows security audit tool with a GUI and command-line mode. It runs Windows Server, workstation, and Active Directory baseline checks, summarizes results by status and severity, and exports detailed reports to HTML or PDF.

## Features

- 🖥️ GUI mode for running audits, filtering results, and exporting reports
- ⚙️ Command-line mode for automation using `-NoGUI`
- 📊 Compliance score, grade, severity summary, and category-level breakdown
- 🔎 Interactive HTML report filtering and searching
- 📋 Detailed findings with:
  - Current value
  - Expected value
  - Evidence
  - Business impact
  - Remediation guidance
- 📄 Report export (all findings, both formats in one step):
  - HTML
  - PDF using installed Microsoft Edge or Google Chrome in headless mode
  - The HTML report is always kept, even if PDF conversion fails
- 🧩 Modular audit architecture:
  - Windows Server and workstation checks
  - Active Directory checks
  - HTML and PDF report generation
- 🎨 Responsive light-themed reports
- 🔐 HTML-encoded report values to safely handle special characters
- 🪟 Windows Server 2025 report-export compatibility

## Exporting Findings to HTML and PDF

Version `2.3.0`: **Generate Report** (GUI) and command-line mode now write every finding to both an HTML and a PDF report in one step, using the same file name (`CIS-Audit-<host>-<timestamp>.html` / `.pdf`). If no Edge/Chrome is installed, the HTML report is still saved and the PDF error is shown.

```powershell
.\CIS-Audit-Tool.ps1 -NoGUI              # HTML + PDF (default)
.\CIS-Audit-Tool.ps1 -NoGUI -HtmlOnly    # HTML only
```

`-Pdf` is still accepted for compatibility and no longer changes behaviour. The same export is available to scripts as `Export-AuditReports`.

## Patch Level and End-of-Life Checks

Version `2.2.0` adds checks that use the installed Windows version, build and edition:

| Check | What it does |
|-------|--------------|
| `WS-LCM-01` | End-of-life check against the Microsoft lifecycle (`Data/WindowsLifecycle.json`). Handles Home/Pro, Enterprise/Education, LTSC and Server; flags EOL, ESU-only and support ending within 180 days. |
| `WS-PAT-01` | Compares installed build (`build.UBR`) with the latest published cumulative update (`Data/PatchBaseline.json`). |
| `WS-PAT-02` | Lists pending Critical/Important security updates from the Windows Update Agent. |

```powershell
# Download the latest cumulative-update table first (needs internet), then audit
.\CIS-Audit-Tool.ps1 -NoGUI -UpdatePatchData

# Skip the patch/EOL checks
.\CIS-Audit-Tool.ps1 -NoGUI -SkipPatchCheck
```

### Running the unit tests

The tests in `Tests/PatchLifecycle.Tests.ps1` use [Pester](https://pester.dev) 5 and cover the release-table parser, date and edition helpers, the end-of-life lookup and the bundled `Data/*.json` files. They need no admin rights and no internet access.

```powershell
# One-time: Windows PowerShell 5.1 ships Pester 3.x, so install Pester 5
Install-Module Pester -MinimumVersion 5.0 -Scope CurrentUser -Force -SkipPublisherCheck

# From the repository root
Invoke-Pester -Path .\Tests -Output Detailed
```

Check your version with `Get-Module Pester -ListAvailable`; the test file requires 5.0 or later. Run a single test with `Invoke-Pester -Path .\Tests -FullNameFilter '*Get-LifecycleStatus*'`. Run them after editing `Modules/PatchLifecycle.psm1` or either data file.

`Data/PatchBaseline.json` ships empty and `Data/WindowsLifecycle.json` is a bundled snapshot; re-verify dates at <https://learn.microsoft.com/lifecycle>. The baseline download parses Microsoft Learn release-health pages and may need adjusting if Microsoft changes their layout.

## Version 2.1.1

Version `2.1.1` fixes the report-generation error encountered on Windows Server 2025 and modern PowerShell/.NET environments:

```text
Failed to generate report:
Unable to find type [System.Web.HttpUtility].
```

The report generator no longer relies on the legacy `System.Web.HttpUtility` type. It now uses `System.Net.WebUtility` for HTML encoding.

Additional report-generation improvements include:

- Null-safe handling of report values
- Safe severity and status CSS class generation
- Automatic creation of report output directories
- Explicit UTF-8 HTML output
- Improved Microsoft Edge and Google Chrome detection
- Isolated temporary browser profiles for PDF export
- PDF timeout and empty-file validation
- More useful browser error messages
- Direct export of the `Convert-HTMLToPDF` function for troubleshooting

The Windows and Active Directory audit checks, severity assignments, compliance calculations, and pass/fail logic were not changed.

## Requirements

- Windows PowerShell 5.1
- Recommended: Run PowerShell as Administrator because some checks require elevation
- For PDF export:
  - Microsoft Edge, or
  - Google Chrome
- For Active Directory checks:
  - Active Directory PowerShell module from RSAT
- A writable output location for generated reports

### Compatibility

| Component | Support |
|---|---|
| Windows 10 | Supported |
| Windows 11 | Supported |
| Windows Server 2019 | Supported |
| Windows Server 2022 | Supported |
| Windows Server 2025 | Supported |
| Windows PowerShell 5.1 | Recommended |
| PowerShell 7.x | Report generator compatible |
| Microsoft Edge | Supported for PDF export |
| Google Chrome | Supported for PDF export |

> The provided launch commands use `powershell.exe`, which starts Windows PowerShell 5.1.

## How to Run (GUI) 🖱️

From the repository folder:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\CIS-Audit-Tool.ps1
```

Or double-click:

```text
Launch-AuditTool.cmd
```

For the most complete audit results, launch PowerShell or the command file using **Run as Administrator**.

## How to Run (Command Line) ⌨️

### Generate an HTML report

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass `
    -File .\CIS-Audit-Tool.ps1 `
    -NoGUI
```

### Generate a PDF report

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass `
    -File .\CIS-Audit-Tool.ps1 `
    -NoGUI `
    -Pdf
```

## Outputs

Reports are saved using names similar to:

```text
CIS-Audit-<COMPUTERNAME>-<timestamp>.html
CIS-Audit-<COMPUTERNAME>-<timestamp>.pdf
```

The default output folder is:

```text
.\Reports
```

The folder is created automatically when it does not already exist.

### HTML report

The HTML report contains:

- Compliance score and grade
- Passed, failed, warning, and error totals
- Critical, high, medium, and low issue counts
- Compliance breakdown by category
- Searchable and filterable findings table
- Expandable detailed findings
- Evidence and remediation information

### PDF report

PDF generation uses Microsoft Edge or Google Chrome in headless mode. The updated report generator creates an isolated temporary browser profile for each conversion and removes temporary files after completion.

## Workstation Support (Windows 10/11)

The Windows module detects whether the target is a Windows workstation or Windows Server.

On Windows 10 and Windows 11 systems, additional endpoint-focused checks may include:

- User Account Control configuration
- SMBv1 status
- BitLocker status
- Local security settings
- Windows Defender and firewall-related settings
- Account and password-policy checks

## Active Directory Support

Active Directory checks require the RSAT Active Directory PowerShell module.

To confirm that the module is available:

```powershell
Get-Module -ListAvailable ActiveDirectory
```

To import it manually:

```powershell
Import-Module ActiveDirectory
```

On Windows 10 or Windows 11, install the RSAT capability using:

```powershell
Add-WindowsCapability `
    -Online `
    -Name Rsat.ActiveDirectory.DS-LDS.Tools~~~~0.0.1.0
```

On Windows Server, install the AD PowerShell tools using:

```powershell
Install-WindowsFeature RSAT-AD-PowerShell
```

## Report Generator Validation

After updating `Modules\ReportGenerator.psm1`, validate that the module imports successfully:

```powershell
Remove-Module ReportGenerator -Force -ErrorAction SilentlyContinue

Import-Module ".\Modules\ReportGenerator.psm1" -Force

Get-Command `
    New-HTMLReport, `
    Convert-HTMLToPDF, `
    New-PDFReport
```

The following functions should be listed:

```text
New-HTMLReport
Convert-HTMLToPDF
New-PDFReport
```

## Troubleshooting

### 🚫 Script is blocked or cannot run

Run with a process-only execution-policy bypass:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass `
    -File .\CIS-Audit-Tool.ps1
```

This does not permanently change the system execution policy.

If Windows marked the downloaded files as blocked, run:

```powershell
Unblock-File -Path .\CIS-Audit-Tool.ps1
Unblock-File -Path .\Modules\*.psm1
```

To allow locally created scripts for the current user:

```powershell
Set-ExecutionPolicy `
    -Scope CurrentUser `
    -ExecutionPolicy RemoteSigned
```

### Not running as Administrator

Some checks may return incomplete results or access-denied errors.

Close the application and restart PowerShell using **Run as Administrator**.

### Active Directory checks show RSAT missing

Confirm whether the module is available:

```powershell
Get-Module -ListAvailable ActiveDirectory
```

Install RSAT on Windows 10 or Windows 11:

```powershell
Add-WindowsCapability `
    -Online `
    -Name Rsat.ActiveDirectory.DS-LDS.Tools~~~~0.0.1.0
```

Install the tools on Windows Server:

```powershell
Install-WindowsFeature RSAT-AD-PowerShell
```

### Report export shows `Unable to find type [System.Web.HttpUtility]`

This issue is fixed in version `2.1.1`.

Confirm that the updated report generator is being loaded:

```powershell
Select-String `
    -Path ".\Modules\ReportGenerator.psm1" `
    -Pattern "System.Web.HttpUtility"
```

The command should return no matches.

Confirm that the new encoder is present:

```powershell
Select-String `
    -Path ".\Modules\ReportGenerator.psm1" `
    -Pattern "System.Net.WebUtility"
```

Reload the module:

```powershell
Remove-Module ReportGenerator -Force -ErrorAction SilentlyContinue
Import-Module ".\Modules\ReportGenerator.psm1" -Force
```

Restart the audit tool after replacing the module.

### PDF export fails

Confirm that Microsoft Edge or Google Chrome is installed.

Common installation paths include:

```text
C:\Program Files\Microsoft\Edge\Application\msedge.exe
C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe
C:\Program Files\Google\Chrome\Application\chrome.exe
C:\Program Files (x86)\Google\Chrome\Application\chrome.exe
```

Check for the browser from PowerShell:

```powershell
Get-Command msedge.exe, chrome.exe -ErrorAction SilentlyContinue
```

Also confirm that:

- The browser starts normally
- The destination directory is writable
- Endpoint security software is not blocking headless execution
- Sufficient disk space is available
- The output PDF is not already open or locked by another process

### PDF conversion times out

The report generator allows up to 90 seconds for PDF conversion.

If conversion still times out:

- Close existing Edge or Chrome processes
- Confirm that no browser policy blocks headless execution
- Temporarily test with a local output directory
- Review endpoint-protection logs for blocked process activity
- Generate HTML only to confirm that report creation itself succeeds

### Report output is not created

Use a known writable path:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass `
    -File .\CIS-Audit-Tool.ps1 `
    -NoGUI
```

Or test the report generator directly with an output path under the current user's desktop.

### Imported module still uses the old file

List loaded and available module paths:

```powershell
Get-Module ReportGenerator |
    Select-Object Name, Path

Get-Module ReportGenerator -ListAvailable |
    Select-Object Name, Path
```

Remove the loaded module and import the repository copy explicitly:

```powershell
Remove-Module ReportGenerator -Force -ErrorAction SilentlyContinue
Import-Module "$PWD\Modules\ReportGenerator.psm1" -Force
```

## Security Considerations

Generated reports may contain sensitive information, including:

- Hostnames
- Domain names
- Account names
- Password and lockout policy settings
- Privileged-group membership information
- Security-control deficiencies
- Configuration evidence

Store reports in a protected location and share them only with authorized personnel.

Dynamic report values are HTML encoded before being inserted into the report. This protects the report structure when evidence contains characters such as:

```text
< > & " '
```

## Project Structure

```text
CIS-Audit-Tool.ps1
Launch-AuditTool.cmd
Modules/
├── WindowsAudit.psm1
├── PatchLifecycle.psm1
├── ADaudit.psm1
└── ReportGenerator.psm1
Data/
├── WindowsLifecycle.json
└── PatchBaseline.json
Tests/
└── PatchLifecycle.Tests.ps1
Reports/
README.md
CHANGELOG.md
```

### File descriptions

- `CIS-Audit-Tool.ps1`  
  Main entry point for GUI and command-line execution.

- `Launch-AuditTool.cmd`  
  Convenience launcher for GUI mode.

- `Modules/PatchLifecycle.psm1`  
  Patch-level, latest-update and end-of-life checks (`WS-LCM-01`, `WS-PAT-01`, `WS-PAT-02`) and the patch baseline updater.

- `Data/WindowsLifecycle.json` / `Data/PatchBaseline.json`  
  Bundled support-lifecycle dates and the latest-cumulative-update cache.

- `Tests/PatchLifecycle.Tests.ps1`  
  Pester 5 unit tests for the patch lifecycle module and data files.

- `Modules/WindowsAudit.psm1`  
  Windows Server and workstation security checks.

- `Modules/ADaudit.psm1`  
  Active Directory security checks.

- `Modules/ReportGenerator.psm1`  
  HTML and PDF report generation, HTML encoding, browser detection, and PDF conversion.

- `Reports/`  
  Default output folder for generated HTML and PDF reports.

- `CHANGELOG.md`  
  Release history and technical changes.
