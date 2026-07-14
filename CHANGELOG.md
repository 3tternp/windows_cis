# Changelog

All notable changes to Astra report generation are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and version numbers follow semantic-versioning principles.

## [2.1.1] - 2026-07-14

### Fixed

- Resolved report-generation failure on Windows Server 2025:

```text
Unable to find type [System.Web.HttpUtility].
```

- Removed all runtime dependencies on `System.Web.HttpUtility` from `ReportGenerator.psm1`.
- Replaced legacy HTML encoding with `System.Net.WebUtility`.
- Fixed possible failures when severity or status values are null or empty.
- Fixed report-export failures when the destination directory does not already exist.
- Fixed inconsistent HTML output encoding between Windows PowerShell 5.1 and PowerShell 7.x.
- Fixed PDF export failures caused by browser-profile conflicts.
- Fixed false-success conditions where the browser exited without creating a PDF.
- Fixed PDF conversion returning an empty output file without a clear error.
- Improved handling of paths containing spaces during headless browser execution.
- Improved Edge and Chrome detection across system-wide and per-user installation paths.

### Added

- Added `ConvertTo-AstraHtmlEncoded` for cross-version and null-safe HTML encoding.
- Added `Get-AstraSafeCssToken` for safe severity and status CSS classes.
- Added automatic creation of HTML and PDF output directories.
- Added explicit UTF-8 report writing.
- Added an isolated temporary browser profile for each PDF conversion.
- Added a 90-second PDF conversion timeout.
- Added PDF output-size validation.
- Added browser standard-error capture for more useful troubleshooting.
- Exported `Convert-HTMLToPDF` as a public module function.
- Added clearer error messages for missing browsers, conversion timeouts, and missing output files.

### Security

- Added HTML encoding for dynamic finding values.
- Added HTML encoding for system name, auditor name, and operating-system information.
- Reduced the risk of report markup injection through assessment-result data.
- Added temporary browser-profile cleanup after PDF generation.

### Compatibility

- Confirmed compatibility with Windows Server 2025.
- Supports Windows PowerShell 5.1.
- Supports PowerShell 7.x.
- Supports Microsoft Edge and Google Chrome for headless PDF generation.

### Unchanged

- Active Directory assessment logic.
- CIS benchmark control checks.
- Severity assignments.
- Pass, fail, warning, and error calculations.
- Compliance score calculation.
- Assessment evidence collection.

## [2.1.0] - 2026-07-14

### Fixed

- Added initial compatibility handling for the legacy `System.Web.HttpUtility` dependency.
- Prevented fatal `System.Web` assembly-loading behavior on modern PowerShell/.NET runtimes.

### Added

- Windows Server 2025-oriented compatibility upgrade scripts.
- PowerShell 5.1 and PowerShell 7.x report-runtime checks.
- HTML encoding and CSV export self-tests.
- Upgrade manifest and transcript logging.
- Full-directory backup and rollback support.
- Optional visible version-label update.
- Compatibility support for uncommon legacy `HttpUtility` methods.

### Unchanged

- Active Directory assessment checks.
- CIS control evaluation.
- Severity assignments.
- Pass/fail/warning calculation.

## [2.0.0]

### Added

- Initial Astra v2 graphical security assessment interface.
- Windows Server and Active Directory assessment checks.
- Severity and status summaries.
- HTML report generation.
- PDF export through a Chromium-based browser.
