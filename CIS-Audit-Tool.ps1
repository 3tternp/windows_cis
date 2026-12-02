#Requires -Version 5.1
<#
.SYNOPSIS
    CIS Benchmark Security Audit & Assessment Tool for Windows Server and Active Directory
.DESCRIPTION
    GUI-based security audit tool that evaluates system configuration against CIS Microsoft
    Windows Server and Active Directory benchmarks. Generates detailed HTML reports with
    findings, severity ratings, business impact, and remediation guidance.
.NOTES
    Version    : 2.2.0
    Framework  : CIS Microsoft Windows Server Benchmark v2.0 / CIS AD Benchmark
    Requires   : PowerShell 5.1+, Run as Administrator
    Optional   : RSAT Active Directory module for AD checks
    Platform   : Windows Server 2016/2019/2022, Windows 10/11
#>

param(
    [switch]$NoGUI,
    [switch]$Pdf,
    [switch]$SkipPatchCheck,
    [switch]$UpdatePatchData,
    [string]$ReportPath
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'SilentlyContinue'

$script:AuthorName = 'Astra v2'
$script:ToolVersion = '2.2.0'

if ([string]::IsNullOrWhiteSpace($ReportPath)) {
    $ReportPath = Join-Path $PSScriptRoot 'Reports'
}
try {
    $ReportPath = [System.IO.Path]::GetFullPath($ReportPath)
} catch {
}
if (-not (Test-Path -LiteralPath $ReportPath)) {
    [void](New-Item -ItemType Directory -Path $ReportPath -Force)
}

function Write-ToolBanner {
    param(
        [switch]$NoColor
    )

    $lines = @(
        '==============================================================',
        " CIS Security Audit Tool v$script:ToolVersion",
        " Author: $script:AuthorName",
        '=============================================================='
    )

    if ($NoColor) {
        $lines | ForEach-Object { Write-Host $_ }
        return
    }

    Write-Host $lines[0] -ForegroundColor DarkGray
    Write-Host $lines[1] -ForegroundColor Cyan
    Write-Host $lines[2] -ForegroundColor Gray
    Write-Host $lines[3] -ForegroundColor DarkGray
}

# -----------------------------------------------------------------------------
#  Module Loading
# -----------------------------------------------------------------------------
$script:ModuleDir = Join-Path $PSScriptRoot 'Modules'

function Import-AuditModules {
    $modules = @('WindowsAudit.psm1', 'PatchLifecycle.psm1', 'ADaudit.psm1', 'ReportGenerator.psm1')
    foreach ($m in $modules) {
        $path = Join-Path $script:ModuleDir $m
        if (Test-Path $path) {
            Import-Module $path -Force -Global
        } else {
            Write-Warning "Module not found: $path"
        }
    }
}

# -----------------------------------------------------------------------------
#  Privilege Check
# -----------------------------------------------------------------------------
function Test-Administrator {
    $identity  = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = [Security.Principal.WindowsPrincipal]$identity
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

# -----------------------------------------------------------------------------
#  Audit Orchestrator
# -----------------------------------------------------------------------------
function Invoke-FullAudit {
    param(
        [bool]$RunWindowsChecks = $true,
        [bool]$RunADChecks = $true,
        [bool]$RunPatchChecks = $true,
        [bool]$RefreshPatchData = $false,
        [scriptblock]$ProgressCallback = {}
    )

    $allResults = [System.Collections.Generic.List[object]]::new()

    if ($RunWindowsChecks) {
        & $ProgressCallback -Message "Running Windows checks..." -Percent 10
        try {
            $wsResults = Invoke-WindowsServerAudit
            foreach ($r in $wsResults) { $allResults.Add($r) }
        } catch {
            Write-Warning "Windows audit error: $($_.Exception.Message)"
        }
    }

    if ($RunPatchChecks) {
        & $ProgressCallback -Message "Checking patch level and end-of-life status..." -Percent 40
        try {
            $patchResults = Invoke-PatchLifecycleCheck -RefreshBaseline:$RefreshPatchData
            foreach ($r in $patchResults) { $allResults.Add($r) }
        } catch {
            Write-Warning "Patch/EOL check error: $($_.Exception.Message)"
        }
    }

    if ($RunADChecks) {
        & $ProgressCallback -Message "Running Active Directory checks..." -Percent 55
        try {
            $adResults = Invoke-ActiveDirectoryAudit
            foreach ($r in $adResults) { $allResults.Add($r) }
        } catch {
            Write-Warning "AD audit error: $($_.Exception.Message)"
        }
    }

    & $ProgressCallback -Message "Finalizing results..." -Percent 90
    return $allResults.ToArray()
}

# -----------------------------------------------------------------------------
#  GUI
# -----------------------------------------------------------------------------
function Show-AuditGUI {
    Add-Type -AssemblyName System.Windows.Forms
    Add-Type -AssemblyName System.Drawing

    [System.Windows.Forms.Application]::EnableVisualStyles()

    # -- Color Palette --------------------------------------------------------
    $clrBg        = [System.Drawing.Color]::FromArgb(15,  23,  42)   # #0f172a
    $clrBg2       = [System.Drawing.Color]::FromArgb(30,  41,  59)   # #1e293b
    $clrBg3       = [System.Drawing.Color]::FromArgb(51,  65,  85)   # #334155
    $clrAccent    = [System.Drawing.Color]::FromArgb(99, 102, 241)   # #6366f1
    $clrText      = [System.Drawing.Color]::FromArgb(226,232,240)
    $clrText2     = [System.Drawing.Color]::FromArgb(148,163,184)
    $clrCritical  = [System.Drawing.Color]::FromArgb(255, 71, 87)
    $clrHigh      = [System.Drawing.Color]::FromArgb(255,107, 53)
    $clrMedium    = [System.Drawing.Color]::FromArgb(255,165,  2)
    $clrLow       = [System.Drawing.Color]::FromArgb(46, 213,115)
    $clrPass      = [System.Drawing.Color]::FromArgb(46, 213,115)
    $clrFail      = [System.Drawing.Color]::FromArgb(255, 71, 87)
    $clrWarn      = [System.Drawing.Color]::FromArgb(255,165,  2)

    # -- Main Form ------------------------------------------------------------
    $form = New-Object System.Windows.Forms.Form
    $form.Text            = "CIS Security Audit Tool v$script:ToolVersion  |  $script:AuthorName  |  Windows Server & Active Directory"
    $form.Size            = New-Object System.Drawing.Size(1300, 860)
    $form.StartPosition   = 'CenterScreen'
    $form.BackColor       = $clrBg
    $form.ForeColor       = $clrText
    $form.MinimumSize     = New-Object System.Drawing.Size(1000, 700)
    $form.Font            = New-Object System.Drawing.Font('Segoe UI', 9)

    # -- Header Panel ---------------------------------------------------------
    $pnlHeader = New-Object System.Windows.Forms.Panel
    $pnlHeader.Dock       = 'Top'
    $pnlHeader.Height     = 80
    $pnlHeader.BackColor  = [System.Drawing.Color]::FromArgb(30, 27, 75)
    $form.Controls.Add($pnlHeader)

    $lblTitle = New-Object System.Windows.Forms.Label
    $lblTitle.Text      = "CIS Security Audit & Assessment Tool"
    $lblTitle.Font      = New-Object System.Drawing.Font('Segoe UI', 18, [System.Drawing.FontStyle]::Bold)
    $lblTitle.ForeColor = $clrText
    $lblTitle.AutoSize  = $true
    $lblTitle.Location  = New-Object System.Drawing.Point(20, 12)
    $pnlHeader.Controls.Add($lblTitle)

    $lblSubtitle = New-Object System.Windows.Forms.Label
    $lblSubtitle.Text      = "Windows Server & Active Directory  |  CIS Benchmark v2.0  |  $(Get-Date -Format 'yyyy-MM-dd')"
    $lblSubtitle.Font      = New-Object System.Drawing.Font('Segoe UI', 9)
    $lblSubtitle.ForeColor = [System.Drawing.Color]::FromArgb(148,163,184)
    $lblSubtitle.AutoSize  = $true
    $lblSubtitle.Location  = New-Object System.Drawing.Point(22, 48)
    $pnlHeader.Controls.Add($lblSubtitle)

    $lblAuthor = New-Object System.Windows.Forms.Label
    $lblAuthor.Text      = $script:AuthorName
    $lblAuthor.Font      = New-Object System.Drawing.Font('Segoe UI', 10, [System.Drawing.FontStyle]::Bold)
    $lblAuthor.ForeColor = [System.Drawing.Color]::FromArgb(226,232,240)
    $lblAuthor.AutoSize  = $true
    $pnlHeader.Controls.Add($lblAuthor)

    $lblAuthorMeta = New-Object System.Windows.Forms.Label
    $lblAuthorMeta.Text      = "v$script:ToolVersion"
    $lblAuthorMeta.Font      = New-Object System.Drawing.Font('Segoe UI', 8)
    $lblAuthorMeta.ForeColor = [System.Drawing.Color]::FromArgb(148,163,184)
    $lblAuthorMeta.AutoSize  = $true
    $pnlHeader.Controls.Add($lblAuthorMeta)

    $positionAuthor = {
        $lblAuthor.Location = New-Object System.Drawing.Point(($pnlHeader.ClientSize.Width - $lblAuthor.Width - 20), 14)
        $lblAuthorMeta.Location = New-Object System.Drawing.Point(($pnlHeader.ClientSize.Width - $lblAuthorMeta.Width - 20), 44)
    }
    $pnlHeader.Add_Resize($positionAuthor)
    & $positionAuthor

    # Admin warning badge
    if (-not (Test-Administrator)) {
        $lblAdmin = New-Object System.Windows.Forms.Label
        $lblAdmin.Text      = " [!] NOT RUNNING AS ADMINISTRATOR - Some checks may fail "
        $lblAdmin.Font      = New-Object System.Drawing.Font('Segoe UI', 9, [System.Drawing.FontStyle]::Bold)
        $lblAdmin.ForeColor = [System.Drawing.Color]::Black
        $lblAdmin.BackColor = $clrMedium
        $lblAdmin.AutoSize  = $true
        $lblAdmin.Location  = New-Object System.Drawing.Point(20, 55)
        $pnlHeader.Controls.Add($lblAdmin)
    }

    # -- Control Panel --------------------------------------------------------
    $pnlControls = New-Object System.Windows.Forms.Panel
    $pnlControls.Dock      = 'Top'
    $pnlControls.Height    = 130
    $pnlControls.BackColor = $clrBg2
    $pnlControls.Padding   = New-Object System.Windows.Forms.Padding(16, 12, 16, 12)
    $form.Controls.Add($pnlControls)

    # System info
    function New-InfoLabel($text, $x, $y, $bold=$false) {
        $lbl = New-Object System.Windows.Forms.Label
        $lbl.Text      = $text
        $lbl.AutoSize  = $true
        $lbl.Location  = New-Object System.Drawing.Point($x, $y)
        $lbl.ForeColor = if ($bold) { $clrText } else { $clrText2 }
        $lbl.Font      = New-Object System.Drawing.Font('Segoe UI', $(if ($bold) {9} else {8}), $(if ($bold) {[System.Drawing.FontStyle]::Bold} else {[System.Drawing.FontStyle]::Regular}))
        return $lbl
    }

    $osCaption = try { (Get-CimInstance Win32_OperatingSystem).Caption } catch { 'Windows Server' }
    $pnlControls.Controls.Add((New-InfoLabel "Target:" 16 14 $false))
    $pnlControls.Controls.Add((New-InfoLabel $env:COMPUTERNAME 70 14 $true))
    $pnlControls.Controls.Add((New-InfoLabel "OS:" 180 14 $false))
    $pnlControls.Controls.Add((New-InfoLabel $osCaption 210 14 $true))
    $pnlControls.Controls.Add((New-InfoLabel "User:" 480 14 $false))
    $pnlControls.Controls.Add((New-InfoLabel $env:USERNAME 520 14 $true))

    # Checkboxes
    $chkWindows = New-Object System.Windows.Forms.CheckBox
    $chkWindows.Text      = "Windows Checks (Server/Workstation CIS Baseline)"
    $chkWindows.Checked   = $true
    $chkWindows.Location  = New-Object System.Drawing.Point(16, 42)
    $chkWindows.AutoSize  = $true
    $chkWindows.ForeColor = $clrText
    $pnlControls.Controls.Add($chkWindows)

    $chkAD = New-Object System.Windows.Forms.CheckBox
    $chkAD.Text      = "Active Directory Checks (CIS AD Benchmark)"
    $chkAD.Checked   = $true
    $chkAD.Location  = New-Object System.Drawing.Point(16, 66)
    $chkAD.AutoSize  = $true
    $chkAD.ForeColor = $clrText
    $pnlControls.Controls.Add($chkAD)

    $chkPatch = New-Object System.Windows.Forms.CheckBox
    $chkPatch.Text      = "Patch Level && End-of-Life Checks"
    $chkPatch.Checked   = $true
    $chkPatch.Location  = New-Object System.Drawing.Point(430, 42)
    $chkPatch.AutoSize  = $true
    $chkPatch.ForeColor = $clrText
    $pnlControls.Controls.Add($chkPatch)

    $chkRefresh = New-Object System.Windows.Forms.CheckBox
    $chkRefresh.Text      = "Refresh latest-patch data online"
    $chkRefresh.Checked   = $false
    $chkRefresh.Location  = New-Object System.Drawing.Point(430, 66)
    $chkRefresh.AutoSize  = $true
    $chkRefresh.ForeColor = $clrText
    $pnlControls.Controls.Add($chkRefresh)

    # Buttons
    function New-StyledButton($text, $x, $y, $w, $h, $bg, $fg) {
        $btn = New-Object System.Windows.Forms.Button
        $btn.Text      = $text
        $btn.Location  = New-Object System.Drawing.Point($x, $y)
        $btn.Size      = New-Object System.Drawing.Size($w, $h)
        $btn.BackColor = $bg
        $btn.ForeColor = $fg
        $btn.FlatStyle = 'Flat'
        $btn.FlatAppearance.BorderSize = 0
        $btn.Font      = New-Object System.Drawing.Font('Segoe UI', 9, [System.Drawing.FontStyle]::Bold)
        $btn.Cursor    = 'Hand'
        return $btn
    }

    $btnRun = New-StyledButton "Run Audit" 16 92 140 32 $clrAccent $clrText
    $pnlControls.Controls.Add($btnRun)

    $btnReport = New-StyledButton "Generate Report" 168 92 160 32 ([System.Drawing.Color]::FromArgb(34,197,94)) ([System.Drawing.Color]::Black)
    $btnReport.Enabled = $false
    $pnlControls.Controls.Add($btnReport)

    $btnClear = New-StyledButton "Clear" 340 92 90 32 $clrBg3 $clrText2
    $pnlControls.Controls.Add($btnClear)

    $btnExportCSV = New-StyledButton "Export CSV" 442 92 120 32 $clrBg3 $clrText2
    $btnExportCSV.Enabled = $false
    $pnlControls.Controls.Add($btnExportCSV)

    # Progress bar
    $prgBar = New-Object System.Windows.Forms.ProgressBar
    $prgBar.Location = New-Object System.Drawing.Point(580, 95)
    $prgBar.Size     = New-Object System.Drawing.Size(400, 14)
    $prgBar.Minimum  = 0
    $prgBar.Maximum  = 100
    $prgBar.Value    = 0
    $prgBar.Style    = 'Continuous'
    $pnlControls.Controls.Add($prgBar)

    $lblProgress = New-Object System.Windows.Forms.Label
    $lblProgress.Text      = ""
    $lblProgress.Location  = New-Object System.Drawing.Point(580, 113)
    $lblProgress.Size      = New-Object System.Drawing.Size(400, 18)
    $lblProgress.ForeColor = $clrText2
    $lblProgress.Font      = New-Object System.Drawing.Font('Segoe UI', 8)
    $pnlControls.Controls.Add($lblProgress)

    # -- Stats Strip ----------------------------------------------------------
    $pnlStats = New-Object System.Windows.Forms.Panel
    $pnlStats.Dock      = 'Top'
    $pnlStats.Height    = 52
    $pnlStats.BackColor = $clrBg3
    $form.Controls.Add($pnlStats)

    $script:statLabels = @{}
    $statDefs = @(
        @{Key='Total';   Color=$clrText;     X=16},
        @{Key='Pass';    Color=$clrPass;     X=120},
        @{Key='Fail';    Color=$clrFail;     X=220},
        @{Key='Warning'; Color=$clrWarn;     X=330},
        @{Key='Critical';Color=$clrCritical; X=460},
        @{Key='High';    Color=$clrHigh;     X=580},
        @{Key='Medium';  Color=$clrMedium;   X=700},
        @{Key='Low';     Color=$clrLow;      X=820}
    )
    foreach ($sd in $statDefs) {
        $lk = New-Object System.Windows.Forms.Label
        $lk.Text      = $sd.Key + ":"
        $lk.ForeColor = $clrText2
        $lk.Font      = New-Object System.Drawing.Font('Segoe UI', 8)
        $lk.AutoSize  = $true
        $lk.Location  = New-Object System.Drawing.Point($sd.X, 8)
        $pnlStats.Controls.Add($lk)

        $lv = New-Object System.Windows.Forms.Label
        $lv.Text      = "0"
        $lv.ForeColor = $sd.Color
        $lv.Font      = New-Object System.Drawing.Font('Segoe UI', 18, [System.Drawing.FontStyle]::Bold)
        $lv.AutoSize  = $true
        $lv.Location  = New-Object System.Drawing.Point($sd.X, 20)
        $pnlStats.Controls.Add($lv)
        $script:statLabels[$sd.Key] = $lv
    }

    # -- Filter Bar -----------------------------------------------------------
    $pnlFilter = New-Object System.Windows.Forms.Panel
    $pnlFilter.Dock      = 'Top'
    $pnlFilter.Height    = 38
    $pnlFilter.BackColor = $clrBg2
    $form.Controls.Add($pnlFilter)

    $lblFilt1 = New-Object System.Windows.Forms.Label
    $lblFilt1.Text = "Filter:"; $lblFilt1.AutoSize = $true
    $lblFilt1.ForeColor = $clrText2; $lblFilt1.Font = New-Object System.Drawing.Font('Segoe UI', 8)
    $lblFilt1.Location = New-Object System.Drawing.Point(12, 11)
    $pnlFilter.Controls.Add($lblFilt1)

    $cmbSeverity = New-Object System.Windows.Forms.ComboBox
    $cmbSeverity.Items.AddRange(@('All Severities','Critical','High','Medium','Low','Info'))
    $cmbSeverity.SelectedIndex = 0
    $cmbSeverity.DropDownStyle = 'DropDownList'
    $cmbSeverity.Location = New-Object System.Drawing.Point(65, 7)
    $cmbSeverity.Size     = New-Object System.Drawing.Size(130, 24)
    $cmbSeverity.BackColor = $clrBg3; $cmbSeverity.ForeColor = $clrText
    $pnlFilter.Controls.Add($cmbSeverity)

    $cmbStatus = New-Object System.Windows.Forms.ComboBox
    $cmbStatus.Items.AddRange(@('All Statuses','Fail','Warning','Pass','Error'))
    $cmbStatus.SelectedIndex = 0
    $cmbStatus.DropDownStyle = 'DropDownList'
    $cmbStatus.Location = New-Object System.Drawing.Point(210, 7)
    $cmbStatus.Size     = New-Object System.Drawing.Size(130, 24)
    $cmbStatus.BackColor = $clrBg3; $cmbStatus.ForeColor = $clrText
    $pnlFilter.Controls.Add($cmbStatus)

    $cmbCategory = New-Object System.Windows.Forms.ComboBox
    $cmbCategory.Items.Add('All Categories') | Out-Null
    $cmbCategory.SelectedIndex = 0
    $cmbCategory.DropDownStyle = 'DropDownList'
    $cmbCategory.Location = New-Object System.Drawing.Point(355, 7)
    $cmbCategory.Size     = New-Object System.Drawing.Size(200, 24)
    $cmbCategory.BackColor = $clrBg3; $cmbCategory.ForeColor = $clrText
    $pnlFilter.Controls.Add($cmbCategory)

    $txtSearch = New-Object System.Windows.Forms.TextBox
    if ($txtSearch.PSObject.Properties.Name -contains 'PlaceholderText') {
        $txtSearch.PlaceholderText = "Search..."
    }
    $txtSearch.Location = New-Object System.Drawing.Point(570, 7)
    $txtSearch.Size     = New-Object System.Drawing.Size(200, 24)
    $txtSearch.BackColor = $clrBg3; $txtSearch.ForeColor = $clrText
    $pnlFilter.Controls.Add($txtSearch)

    # -- Splitter: List + Detail ---------------------------------------------
    $splitContainer = New-Object System.Windows.Forms.SplitContainer
    $splitContainer.Dock            = 'Fill'
    $splitContainer.Orientation     = 'Horizontal'
    $splitContainer.SplitterDistance = 360
    $splitContainer.BackColor       = $clrBg
    $splitContainer.Panel1.BackColor = $clrBg
    $splitContainer.Panel2.BackColor = $clrBg2
    $form.Controls.Add($splitContainer)

    # Ensure fill comes after docked controls (add in reverse order of desired render)
    $form.Controls.SetChildIndex($splitContainer, 0)

    # -- Results ListView -----------------------------------------------------
    $lstResults = New-Object System.Windows.Forms.ListView
    $lstResults.Dock         = 'Fill'
    $lstResults.View         = 'Details'
    $lstResults.FullRowSelect = $true
    $lstResults.GridLines    = $true
    $lstResults.BackColor    = $clrBg2
    $lstResults.ForeColor    = $clrText
    $lstResults.Font         = New-Object System.Drawing.Font('Consolas', 9)
    $lstResults.BorderStyle  = 'None'
    $lstResults.MultiSelect  = $false
    $lstResults.HideSelection= $false

    $cols = @(
        @{H='Check ID';  W=95},
        @{H='Finding Name'; W=310},
        @{H='Category';  W=180},
        @{H='Severity';  W=85},
        @{H='Status';    W=80},
        @{H='Current Value'; W=280}
    )
    foreach ($c in $cols) {
        $col = New-Object System.Windows.Forms.ColumnHeader
        $col.Text  = $c.H
        $col.Width = $c.W
        $lstResults.Columns.Add($col) | Out-Null
    }
    $splitContainer.Panel1.Controls.Add($lstResults)

    # -- Detail Panel ---------------------------------------------------------
    $rtbDetail = New-Object System.Windows.Forms.RichTextBox
    $rtbDetail.Dock       = 'Fill'
    $rtbDetail.BackColor  = $clrBg2
    $rtbDetail.ForeColor  = $clrText
    $rtbDetail.Font       = New-Object System.Drawing.Font('Segoe UI', 10)
    $rtbDetail.ReadOnly   = $true
    $rtbDetail.BorderStyle = 'None'
    $rtbDetail.ScrollBars = 'Vertical'
    $rtbDetail.Text       = "Select a finding from the list above to view details."
    $splitContainer.Panel2.Controls.Add($rtbDetail)

    # -- State ----------------------------------------------------------------
    $script:allResults = @()
    $script:filteredResults = @()
    $script:suspendFiltering = $false

    # -- Helper: Update Stats -------------------------------------------------
    function Update-Stats {
        param([array]$data)
        $safe = @($data)
        $script:statLabels['Total'].Text    = $safe.Count
        $script:statLabels['Pass'].Text     = @($safe | Where-Object Status -eq 'Pass').Count
        $script:statLabels['Fail'].Text     = @($safe | Where-Object Status -eq 'Fail').Count
        $script:statLabels['Warning'].Text  = @($safe | Where-Object Status -eq 'Warning').Count
        $script:statLabels['Critical'].Text = @($safe | Where-Object { $_.Status -ne 'Pass' -and $_.Severity -eq 'Critical' }).Count
        $script:statLabels['High'].Text     = @($safe | Where-Object { $_.Status -ne 'Pass' -and $_.Severity -eq 'High' }).Count
        $script:statLabels['Medium'].Text   = @($safe | Where-Object { $_.Status -ne 'Pass' -and $_.Severity -eq 'Medium' }).Count
        $script:statLabels['Low'].Text      = @($safe | Where-Object { $_.Status -ne 'Pass' -and $_.Severity -eq 'Low' }).Count
    }

    # -- Helper: Populate ListView -------------------------------------------
    function Populate-ListView {
        param([array]$data)
        $lstResults.BeginUpdate()
        $lstResults.Items.Clear()

        foreach ($r in $data) {
            $item = New-Object System.Windows.Forms.ListViewItem($r.CheckID)
            $item.SubItems.Add($r.Name)             | Out-Null
            $item.SubItems.Add($r.Category)         | Out-Null
            $item.SubItems.Add($r.Severity)         | Out-Null
            $item.SubItems.Add($r.Status)           | Out-Null
            $item.SubItems.Add($r.CurrentValue)     | Out-Null
            $item.Tag = $r

            # Row color by status/severity
            $item.ForeColor = switch ($r.Status) {
                'Pass'    { $clrPass }
                'Fail'    { switch ($r.Severity) {
                    'Critical' { $clrCritical }
                    'High'     { $clrHigh }
                    'Medium'   { $clrMedium }
                    default    { $clrFail }
                }}
                'Warning' { $clrWarn }
                default   { $clrText2 }
            }
            $item.BackColor = switch ($r.Status) {
                'Fail'    { [System.Drawing.Color]::FromArgb(40,30,20) }
                'Pass'    { [System.Drawing.Color]::FromArgb(10,30,20) }
                'Warning' { [System.Drawing.Color]::FromArgb(40,35,10) }
                default   { $clrBg2 }
            }

            $lstResults.Items.Add($item) | Out-Null
        }
        $lstResults.EndUpdate()
        Update-Stats -data $data
    }

    # -- Helper: Apply Filters ------------------------------------------------
    function Apply-Filters {
        if ($script:suspendFiltering) { return }
        $sevFilt  = $cmbSeverity.SelectedItem
        $statFilt = $cmbStatus.SelectedItem
        $catFilt  = $cmbCategory.SelectedItem
        $search   = $txtSearch.Text.ToLower()

        $filtered = @($script:allResults) | Where-Object {
            ($sevFilt  -eq 'All Severities' -or $_.Severity  -eq $sevFilt)  -and
            ($statFilt -eq 'All Statuses'   -or $_.Status    -eq $statFilt) -and
            ($catFilt  -eq 'All Categories' -or $_.Category  -eq $catFilt)  -and
            ($search   -eq '' -or "$($_.CheckID) $($_.Name) $($_.Category) $($_.CurrentValue) $($_.Description)".ToLower().Contains($search))
        }
        $script:filteredResults = @($filtered)
        Populate-ListView -data $script:filteredResults
    }

    # -- Helper: Show Detail --------------------------------------------------
    function Show-Detail {
        param([PSCustomObject]$r)
        $rtbDetail.Clear()

        $sevColor = switch ($r.Severity) {
            'Critical' { $clrCritical }
            'High'     { $clrHigh }
            'Medium'   { $clrMedium }
            'Low'      { $clrLow }
            default    { $clrText2 }
        }
        $statColor = switch ($r.Status) {
            'Pass'    { $clrPass }
            'Fail'    { $clrFail }
            'Warning' { $clrWarn }
            default   { $clrText2 }
        }

        function Append($text, $color, $bold=$false, $size=10) {
            $start = $rtbDetail.TextLength
            $rtbDetail.AppendText($text)
            $rtbDetail.Select($start, $text.Length)
            $rtbDetail.SelectionColor = $color
            $rtbDetail.SelectionFont  = New-Object System.Drawing.Font('Segoe UI', $size, $(if ($bold) {[System.Drawing.FontStyle]::Bold} else {[System.Drawing.FontStyle]::Regular}))
            $rtbDetail.SelectionStart = $rtbDetail.TextLength
        }
        function AppendMono($text, $color) {
            $start = $rtbDetail.TextLength
            $rtbDetail.AppendText($text)
            $rtbDetail.Select($start, $text.Length)
            $rtbDetail.SelectionColor = $color
            $rtbDetail.SelectionFont  = New-Object System.Drawing.Font('Consolas', 9)
            $rtbDetail.SelectionStart = $rtbDetail.TextLength
        }
        function Section($title) {
            $rtbDetail.AppendText("`n")
            Append "  $title`n" ([System.Drawing.Color]::FromArgb(148,163,184)) $true 8
        }
        function Divider {
            Append ("-" * 80 + "`n") ([System.Drawing.Color]::FromArgb(51,65,85)) $false 8
        }

        # Title row
        Append "  [$($r.CheckID)]  " ([System.Drawing.Color]::FromArgb(148,163,184)) $false 9
        Append "$($r.Name)`n" $clrText $true 13

        # Badges
        Append "  SEVERITY: " $clrText2 $false 9
        Append "[$($r.Severity)]" $sevColor $true 9
        Append "    STATUS: " $clrText2 $false 9
        Append "[$($r.Status)]" $statColor $true 9
        Append "    CATEGORY: $($r.Category)`n" $clrText2 $false 9

        Append "  Checked: $($r.Timestamp)`n" $clrText2 $false 8
        Divider

        Section "DESCRIPTION"
        Append "  $($r.Description)`n" $clrText $false 10

        Section "BUSINESS IMPACT"
        Append "  $($r.BusinessImpact)`n" ([System.Drawing.Color]::FromArgb(252,165,165)) $false 10

        Divider
        Section "CURRENT VALUE"
        AppendMono "  $($r.CurrentValue)`n" ([System.Drawing.Color]::FromArgb(125,211,252))

        Section "EXPECTED VALUE"
        AppendMono "  $($r.ExpectedValue)`n" ([System.Drawing.Color]::FromArgb(167,243,208))

        Section "EVIDENCE"
        AppendMono "  $($r.Evidence)`n" ([System.Drawing.Color]::FromArgb(196,181,253))

        Divider
        Section "REMEDIATION"
        Append "  $($r.Remediation)`n" ([System.Drawing.Color]::FromArgb(134,239,172)) $false 10

        $rtbDetail.SelectionStart = 0
        $rtbDetail.ScrollToCaret()
    }

    # -- Events ---------------------------------------------------------------
    $lstResults.Add_SelectedIndexChanged({
        if ($lstResults.SelectedItems.Count -gt 0) {
            $selected = $lstResults.SelectedItems[0].Tag
            if ($selected) { Show-Detail -r $selected }
        }
    })

    $cmbSeverity.Add_SelectedIndexChanged({ Apply-Filters })
    $cmbStatus.Add_SelectedIndexChanged({ Apply-Filters })
    $cmbCategory.Add_SelectedIndexChanged({ Apply-Filters })
    $txtSearch.Add_TextChanged({ Apply-Filters })

    $btnClear.Add_Click({
        $script:allResults = @()
        $lstResults.Items.Clear()
        $rtbDetail.Text = "Run an audit to see results."
        Update-Stats -data @()
        $btnReport.Enabled   = $false
        $btnExportCSV.Enabled = $false
        $prgBar.Value        = 0
        $lblProgress.Text    = ""
        $script:suspendFiltering = $true
        try {
            $cmbCategory.Items.Clear()
            $cmbCategory.Items.Add('All Categories') | Out-Null
            $cmbCategory.SelectedIndex = 0
        } finally {
            $script:suspendFiltering = $false
        }
    })

    $btnRun.Add_Click({
        if (-not $chkWindows.Checked -and -not $chkAD.Checked -and -not $chkPatch.Checked) {
            [System.Windows.Forms.MessageBox]::Show("Please select at least one audit type.", "No Audit Selected",
                [System.Windows.Forms.MessageBoxButtons]::OK, [System.Windows.Forms.MessageBoxIcon]::Warning)
            return
        }

        $btnRun.Enabled     = $false
        $btnReport.Enabled  = $false
        $btnExportCSV.Enabled = $false
        $prgBar.Value       = 0
        $lblProgress.Text   = "Initializing..."
        $lstResults.Items.Clear()
        $rtbDetail.Text     = "Audit running, please wait..."
        $form.Refresh()

        $runWin = $chkWindows.Checked
        $runAD  = $chkAD.Checked
        $runPatch = $chkPatch.Checked
        $refreshPatch = $chkRefresh.Checked

        $progressCb = {
            param($Message, $Percent)
            $prgBar.Value     = [math]::Min($Percent, 100)
            $lblProgress.Text = $Message
            $form.Refresh()
        }

        try {
            $script:allResults = @(Invoke-FullAudit `
                -RunWindowsChecks $runWin `
                -RunADChecks $runAD `
                -RunPatchChecks $runPatch `
                -RefreshPatchData $refreshPatch `
                -ProgressCallback $progressCb)

            $script:allResults = @($script:allResults | Where-Object {
                $_ -and
                $_.PSObject.Properties['CheckID'] -and
                $_.PSObject.Properties['Name'] -and
                $_.PSObject.Properties['Category'] -and
                $_.PSObject.Properties['Severity'] -and
                $_.PSObject.Properties['Status']
            })

            # Populate category dropdown
            $script:suspendFiltering = $true
            try {
                $cmbCategory.Items.Clear()
                $cmbCategory.Items.Add('All Categories') | Out-Null
                $script:allResults | Select-Object -ExpandProperty Category -Unique | Where-Object { $_ } | Sort-Object | ForEach-Object {
                    $cmbCategory.Items.Add($_) | Out-Null
                }
                $cmbCategory.SelectedIndex = 0
            } finally {
                $script:suspendFiltering = $false
            }

            Apply-Filters

            $prgBar.Value     = 100
            $lblProgress.Text = "Audit complete. $(@($script:allResults).Count) checks performed."
            $btnReport.Enabled   = $true
            $btnExportCSV.Enabled = $true

            $fails = @($script:allResults | Where-Object Status -eq 'Fail').Count
            $crit  = @($script:allResults | Where-Object { $_.Status -ne 'Pass' -and $_.Severity -eq 'Critical' }).Count
            [System.Windows.Forms.MessageBox]::Show(
                "Audit complete!`n`nTotal Checks : $(@($script:allResults).Count)`nFailed       : $fails`nCritical     : $crit`n`nClick 'Generate Report' to export the report (HTML or PDF).",
                "Audit Complete", [System.Windows.Forms.MessageBoxButtons]::OK,
                $(if ($crit -gt 0) { [System.Windows.Forms.MessageBoxIcon]::Warning } else { [System.Windows.Forms.MessageBoxIcon]::Information })
            )
        } catch {
            $lblProgress.Text = "Audit error: $($_.Exception.Message)"
            [System.Windows.Forms.MessageBox]::Show("Audit failed: $($_.Exception.Message)", "Error",
                [System.Windows.Forms.MessageBoxButtons]::OK, [System.Windows.Forms.MessageBoxIcon]::Error)
        }
        $btnRun.Enabled = $true
    })

    $btnReport.Add_Click({
        if (@($script:allResults).Count -eq 0) { return }

        try {
            if (-not (Test-Path -LiteralPath $ReportPath)) {
                [void](New-Item -ItemType Directory -Path $ReportPath -Force)
            }

            $baseName = "CIS-Audit-$env:COMPUTERNAME-$(Get-Date -Format 'yyyyMMdd-HHmmss')"
            $pdfPath = Join-Path $ReportPath "$baseName.pdf"
            $htmlPath = Join-Path $ReportPath "$baseName.html"

            $outPath = $null
            try {
                $outPath = New-PDFReport -Results $script:allResults -OutputPath $pdfPath `
                    -SystemName $env:COMPUTERNAME -AuditorName $env:USERNAME
            } catch {
                $outPath = New-HTMLReport -Results $script:allResults -OutputPath $htmlPath `
                    -SystemName $env:COMPUTERNAME -AuditorName $env:USERNAME
            }

            $result = [System.Windows.Forms.MessageBox]::Show(
                "Report exported to:`n$outPath`n`nOpen report now?",
                "Report Generated", [System.Windows.Forms.MessageBoxButtons]::YesNo,
                [System.Windows.Forms.MessageBoxIcon]::Information)

            if ($result -eq 'Yes') { Start-Process $outPath }
        } catch {
            [System.Windows.Forms.MessageBox]::Show("Failed to generate report: $($_.Exception.Message)", "Error",
                [System.Windows.Forms.MessageBoxButtons]::OK, [System.Windows.Forms.MessageBoxIcon]::Error)
        }
    })

    $btnExportCSV.Add_Click({
        if (@($script:allResults).Count -eq 0) { return }

        $dlg = New-Object System.Windows.Forms.SaveFileDialog
        $dlg.Filter   = "CSV File (*.csv)|*.csv"
        $dlg.FileName = "CIS-Audit-$env:COMPUTERNAME-$(Get-Date -Format 'yyyyMMdd-HHmmss').csv"
        $dlg.InitialDirectory = $ReportPath

        if ($dlg.ShowDialog() -eq 'OK') {
            try {
                $script:allResults | Select-Object CheckID, Name, Category, Severity, Status, CurrentValue, ExpectedValue, Evidence, Remediation |
                    Export-Csv -Path $dlg.FileName -NoTypeInformation -Encoding UTF8
                [System.Windows.Forms.MessageBox]::Show("CSV exported to:`n$($dlg.FileName)", "Export Complete",
                    [System.Windows.Forms.MessageBoxButtons]::OK, [System.Windows.Forms.MessageBoxIcon]::Information)
            } catch {
                [System.Windows.Forms.MessageBox]::Show("Export failed: $($_.Exception.Message)", "Error",
                    [System.Windows.Forms.MessageBoxButtons]::OK, [System.Windows.Forms.MessageBoxIcon]::Error)
            }
        }
    })

    # Keyboard shortcuts
    $form.Add_KeyDown({
        if ($_.Control -and $_.KeyCode -eq 'R') { $btnRun.PerformClick() }
        if ($_.Control -and $_.KeyCode -eq 'G') { if ($btnReport.Enabled) { $btnReport.PerformClick() } }
        if ($_.Control -and $_.KeyCode -eq 'F') { $txtSearch.Focus(); $txtSearch.SelectAll() }
    })
    $form.KeyPreview = $true

    [void]$form.ShowDialog()
}

# -----------------------------------------------------------------------------
#  Entry Point
# -----------------------------------------------------------------------------
Import-AuditModules

if ($NoGUI) {
    # Command-line mode
    Write-ToolBanner
    Write-Host "`nCIS Security Audit Tool - Command Line Mode" -ForegroundColor Cyan
    Write-Host "Target: $env:COMPUTERNAME | User: $env:USERNAME" -ForegroundColor Gray

    if (-not (Test-Administrator)) {
        Write-Warning "Not running as Administrator. Some checks may fail or return incomplete results."
    }

    $results = Invoke-FullAudit -RunWindowsChecks $true -RunADChecks $true `
        -RunPatchChecks (-not $SkipPatchCheck) -RefreshPatchData ([bool]$UpdatePatchData) -ProgressCallback {
        param($Message, $Percent)
        Write-Progress -Activity "CIS Audit" -Status $Message -PercentComplete $Percent
    }

    $baseName = "CIS-Audit-$env:COMPUTERNAME-$(Get-Date -Format 'yyyyMMdd-HHmmss')"
    if ($Pdf) {
        $outFile = Join-Path $ReportPath "$baseName.pdf"
        try {
            $reportPath = New-PDFReport -Results $results -OutputPath $outFile
        } catch {
            Write-Warning "PDF generation failed: $($_.Exception.Message)"
            $outFile = Join-Path $ReportPath "$baseName.html"
            $reportPath = New-HTMLReport -Results $results -OutputPath $outFile
        }
    } else {
        $outFile = Join-Path $ReportPath "$baseName.html"
        $reportPath = New-HTMLReport -Results $results -OutputPath $outFile
    }

    Write-Host "`nAudit Complete!" -ForegroundColor Green
    Write-Host "Total Checks : $(@($results).Count)"
    Write-Host "Passed       : $(@($results | Where-Object Status -eq 'Pass').Count)" -ForegroundColor Green
    Write-Host "Failed       : $(@($results | Where-Object Status -eq 'Fail').Count)" -ForegroundColor Red
    Write-Host "Warnings     : $(@($results | Where-Object Status -eq 'Warning').Count)" -ForegroundColor Yellow
    Write-Host "Critical     : $(@($results | Where-Object { $_.Status -ne 'Pass' -and $_.Severity -eq 'Critical' }).Count)" -ForegroundColor Red
    Write-Host "`nReport saved to: $reportPath" -ForegroundColor Cyan
    Start-Process $reportPath
} else {
    Show-AuditGUI
}
