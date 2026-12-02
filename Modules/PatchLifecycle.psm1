#Requires -Version 5.1
# Patch-level and end-of-life (EOL) checks.
#   * Detects the installed Windows version/build/UBR/edition
#   * Compares it with the Microsoft support lifecycle (Data\WindowsLifecycle.json)
#   * Compares it with the latest released cumulative update (Data\PatchBaseline.json,
#     refreshed from Microsoft Learn with Update-PatchBaseline)
#   * Asks the Windows Update Agent which security updates are still pending

$script:DataDir          = Join-Path (Split-Path -Parent $PSScriptRoot) 'Data'
$script:LifecyclePath    = Join-Path $script:DataDir 'WindowsLifecycle.json'
$script:BaselinePath     = Join-Path $script:DataDir 'PatchBaseline.json'
$script:Invariant        = [System.Globalization.CultureInfo]::InvariantCulture

function ConvertTo-PatchDate {
    param($Value)
    if ($null -eq $Value -or [string]::IsNullOrWhiteSpace([string]$Value)) { return $null }
    $d = [datetime]::MinValue
    if ([datetime]::TryParse([string]$Value, $script:Invariant, [System.Globalization.DateTimeStyles]::AssumeLocal, [ref]$d)) { return $d }
    return $null
}

function Get-JsonFile {
    param([string]$Path)
    if (-not (Test-Path -LiteralPath $Path)) { return $null }
    try { return (Get-Content -LiteralPath $Path -Raw -Encoding UTF8 | ConvertFrom-Json) } catch { return $null }
}

function Get-OptionalProperty {
    param($Object, [string]$Name)
    if ($null -eq $Object) { return $null }
    $p = $Object.PSObject.Properties[$Name]
    if ($p) { return $p.Value }
    return $null
}

function Get-WindowsBuildInfo {
    <# Returns version, build, UBR, edition and client/server kind of the local OS. #>
    $cv = Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -ErrorAction SilentlyContinue
    $os = $null
    try { $os = Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Stop } catch { }

    $build = 0
    $buildText = Get-OptionalProperty $cv 'CurrentBuildNumber'
    if (-not $buildText -and $os) { $buildText = $os.BuildNumber }
    [void][int]::TryParse([string]$buildText, [ref]$build)

    $ubr = 0
    [void][int]::TryParse([string](Get-OptionalProperty $cv 'UBR'), [ref]$ubr)

    $display = Get-OptionalProperty $cv 'DisplayVersion'
    if (-not $display) { $display = Get-OptionalProperty $cv 'ReleaseId' }

    $productType = 1
    if ($os -and $os.ProductType) { $productType = [int]$os.ProductType }
    $kind = if ($productType -eq 1) { 'client' } else { 'server' }

    $edition = [string](Get-OptionalProperty $cv 'EditionID')
    $caption = if ($os) { [string]$os.Caption } else { [string](Get-OptionalProperty $cv 'ProductName') }

    [PSCustomObject]@{
        Caption        = $caption
        Kind           = $kind
        Build          = $build
        UBR            = $ubr
        FullBuild      = "$build.$ubr"
        DisplayVersion = [string]$display
        EditionID      = $edition
        Architecture   = $env:PROCESSOR_ARCHITECTURE
    }
}

function Get-EditionClass {
    param([string]$EditionID, [string]$Kind)
    if ($Kind -eq 'server') { return 'server' }
    if ($EditionID -match 'EnterpriseS') { return 'ltsc' }          # EnterpriseS, IoTEnterpriseS (LTSB/LTSC)
    if ($EditionID -match 'Enterprise|Education') { return 'enterprise' }
    return 'homepro'
}

function Get-LifecycleStatus {
    <# Looks up the support end date for the given build info. #>
    param($Info, $Data)

    $result = [ordered]@{
        Known = $false; Product = $null; Version = $null; EditionClass = $null
        EndDate = $null; EndLabel = $null; EsuEnd = $null; Mainstream = $null; DataAsOf = $null
    }
    if (-not $Data) { return [PSCustomObject]$result }
    $result.DataAsOf = Get-OptionalProperty $Data 'dataAsOf'

    $entry = @($Data.entries | Where-Object { $_.kind -eq $Info.Kind -and [int]$_.build -eq $Info.Build }) | Select-Object -First 1
    if (-not $entry) { return [PSCustomObject]$result }

    $class = Get-EditionClass -EditionID $Info.EditionID -Kind $Info.Kind
    $result.Known        = $true
    $result.Product      = $entry.product
    $result.Version      = $entry.version
    $result.EditionClass = $class
    $result.EsuEnd       = ConvertTo-PatchDate (Get-OptionalProperty $entry 'esuEnd')

    if ($Info.Kind -eq 'server') {
        $result.Mainstream = ConvertTo-PatchDate (Get-OptionalProperty $entry 'mainstreamEnd')
        $result.EndDate    = ConvertTo-PatchDate (Get-OptionalProperty $entry 'extendedEnd')
        $result.EndLabel   = 'Extended support end'
    } else {
        $raw = Get-OptionalProperty $entry $class
        if (-not $raw -and $class -eq 'ltsc') { $raw = Get-OptionalProperty $entry 'enterprise'; $class = 'enterprise' }
        if (-not $raw) { $raw = Get-OptionalProperty $entry 'homepro' }
        $result.EndDate  = ConvertTo-PatchDate $raw
        $result.EndLabel = "Servicing end ($class)"
    }
    return [PSCustomObject]$result
}

# ---------------------------------------------------------------------------
#  Latest-patch baseline (Microsoft Learn release-health tables)
# ---------------------------------------------------------------------------
function ConvertFrom-ReleaseHealthHtml {
    <# Parses a Microsoft Learn release-information page; returns the highest
       security-update UBR (with KB and date) found per build number. #>
    param([string]$Html, [string]$Kind)

    $best = @{}
    $rows = [regex]::Matches($Html, '(?is)<tr[^>]*>(.*?)</tr>')
    foreach ($row in $rows) {
        $cells = @([regex]::Matches($row.Groups[1].Value, '(?is)<t[dh][^>]*>(.*?)</t[dh]>') | ForEach-Object {
            [System.Net.WebUtility]::HtmlDecode(([regex]::Replace($_.Groups[1].Value, '<[^>]+>', ' '))).Trim() -replace '\s+', ' '
        })
        if ($cells.Count -lt 3) { continue }

        $build = $null; $ubr = 0; $kb = $null; $date = $null; $skip = $false
        foreach ($c in $cells) {
            if ($c -match '^(\d{5})\.(\d{1,5})$')              { $build = $Matches[1]; $ubr = [int]$Matches[2] }
            elseif ($c -match '^KB\d{6,8}$')                   { $kb = $c }
            elseif ($c -match '^\d{4}-\d{2}-\d{2}$')           { $date = ConvertTo-PatchDate $c }
            # "2025-07 D" / "C" = optional non-security preview releases; "B" = security release
            if ($c -match '^\d{4}-\d{2}\s+(C|D)$' -or $c -match 'Preview') { $skip = $true }
        }
        if ($skip -or -not $build -or -not $kb) { continue }
        if (-not $best.ContainsKey($build) -or $ubr -gt $best[$build].UBR) {
            $best[$build] = [PSCustomObject]@{
                Kind = $Kind; Build = [int]$build; UBR = $ubr; KB = $kb
                Date = if ($date) { $date.ToString('yyyy-MM-dd') } else { $null }
            }
        }
    }
    return $best.Values
}

function Update-PatchBaseline {
    <# Downloads the latest cumulative-update table from Microsoft Learn and caches it. #>
    param([int]$TimeoutSec = 60)

    $sources = @(
        @{ Kind = 'client'; Url = 'https://learn.microsoft.com/en-us/windows/release-health/windows11-release-information' },
        @{ Kind = 'client'; Url = 'https://learn.microsoft.com/en-us/windows/release-health/release-information' },
        @{ Kind = 'server'; Url = 'https://learn.microsoft.com/en-us/windows/release-health/windows-server-release-info' }
    )
    try { [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12 } catch { }

    $builds = [ordered]@{}
    $errors = @()
    foreach ($s in $sources) {
        try {
            $resp = Invoke-WebRequest -Uri $s.Url -UseBasicParsing -TimeoutSec $TimeoutSec -ErrorAction Stop
            foreach ($b in (ConvertFrom-ReleaseHealthHtml -Html $resp.Content -Kind $s.Kind)) {
                $builds["$($b.Kind):$($b.Build)"] = $b
            }
        } catch {
            $errors += "$($s.Url): $($_.Exception.Message)"
        }
    }

    if ($builds.Count -eq 0) {
        throw "Could not build patch baseline. $($errors -join ' | ')"
    }
    if (-not (Test-Path -LiteralPath $script:DataDir)) { [void](New-Item -ItemType Directory -Path $script:DataDir -Force) }
    $doc = [ordered]@{
        schema    = 1
        generated = (Get-Date).ToString('yyyy-MM-dd')
        source    = 'Microsoft Learn Windows release health'
        builds    = $builds
    }
    $doc | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $script:BaselinePath -Encoding UTF8
    if ($errors) { Write-Warning "Some baseline sources failed: $($errors -join ' | ')" }
    return $builds.Count
}

# ---------------------------------------------------------------------------
#  Pending security updates via Windows Update Agent
# ---------------------------------------------------------------------------
function Get-PendingSecurityUpdate {
    param([int]$TimeoutSec = 180)

    $job = Start-Job -ScriptBlock {
        try {
            $session  = New-Object -ComObject Microsoft.Update.Session
            $searcher = $session.CreateUpdateSearcher()
            $found    = $searcher.Search("IsInstalled=0 and IsHidden=0 and Type='Software'")
            $list = foreach ($u in $found.Updates) {
                $cats = @(); foreach ($c in $u.Categories) { $cats += $c.Name }
                $kbs  = @(); foreach ($k in $u.KBArticleIDs) { $kbs += "KB$k" }
                [PSCustomObject]@{ Title = $u.Title; Severity = [string]$u.MsrcSeverity; Categories = ($cats -join ', '); KB = ($kbs -join ',') }
            }
            [PSCustomObject]@{ Ok = $true; Updates = @($list); Error = $null }
        } catch {
            [PSCustomObject]@{ Ok = $false; Updates = @(); Error = $_.Exception.Message }
        }
    }
    if (-not (Wait-Job -Job $job -Timeout $TimeoutSec)) {
        Stop-Job -Job $job; Remove-Job -Job $job -Force
        return [PSCustomObject]@{ Ok = $false; Updates = @(); Error = "Windows Update search timed out after $TimeoutSec s" }
    }
    $out = Receive-Job -Job $job
    Remove-Job -Job $job -Force
    if (-not $out) { return [PSCustomObject]@{ Ok = $false; Updates = @(); Error = 'No response from Windows Update Agent' } }
    return $out
}

# ---------------------------------------------------------------------------
#  Audit entry point
# ---------------------------------------------------------------------------
function Invoke-PatchLifecycleCheck {
    param(
        [switch]$RefreshBaseline,
        [switch]$SkipPendingUpdateSearch
    )

    $results = @()
    $today   = (Get-Date).Date
    $info    = Get-WindowsBuildInfo
    $osLabel = "$($info.Caption) ($($info.Kind)) version $($info.DisplayVersion), build $($info.FullBuild), edition $($info.EditionID)"

    # ---- WS-LCM-01: End of life ------------------------------------------------
    $lc = Get-LifecycleStatus -Info $info -Data (Get-JsonFile $script:LifecyclePath)
    $lcRemediation = 'Upgrade to a supported Windows release (for servers: in-place upgrade or migrate workloads to a supported Windows Server). Until then, isolate the host, and enrol in Extended Security Updates where Microsoft offers them.'

    if (-not $lc.Known) {
        $results += New-AuditResult -CheckID 'WS-LCM-01' -Name 'Operating System Support Lifecycle (End of Life)' -Category 'Patch Management' `
            -Severity 'Medium' -Status 'Warning' `
            -CurrentValue "Build $($info.FullBuild) not found in lifecycle data" -ExpectedValue 'Supported Windows release' `
            -Description 'Checks the installed Windows version and build against the Microsoft support lifecycle so unsupported (end-of-life) systems are identified.' `
            -BusinessImpact 'If this build is no longer serviced it receives no security fixes and is exposed to every vulnerability disclosed after its end of support.' `
            -Remediation 'Confirm the release on https://learn.microsoft.com/lifecycle. If the build is new, refresh Data\WindowsLifecycle.json; if it is old, upgrade.' `
            -Evidence "$osLabel. Lifecycle data as of: $($lc.DataAsOf)"
    } else {
        $daysLeft = [int]($lc.EndDate - $today).TotalDays
        $evid = "$($lc.Product) $($lc.Version) [$($lc.EditionClass)] - $($lc.EndLabel): $($lc.EndDate.ToString('yyyy-MM-dd')). $osLabel."
        if ($lc.Mainstream) { $evid += " Mainstream support end: $($lc.Mainstream.ToString('yyyy-MM-dd'))." }
        if ($lc.EsuEnd)     { $evid += " ESU available until: $($lc.EsuEnd.ToString('yyyy-MM-dd'))." }
        $evid += " Lifecycle data as of $($lc.DataAsOf)."

        if ($daysLeft -lt 0) {
            $inEsu = ($lc.EsuEnd -and $lc.EsuEnd -ge $today)
            if ($inEsu) {
                $status = 'Warning'; $sev = 'High'
                $cur = "Past end of support ($([math]::Abs($daysLeft)) days ago); only paid ESU patches until $($lc.EsuEnd.ToString('yyyy-MM-dd')) - receives updates only if ESU is enrolled"
            } else {
                $status = 'Fail'; $sev = 'Critical'
                $cur = "END OF LIFE - support ended $($lc.EndDate.ToString('yyyy-MM-dd')) ($([math]::Abs($daysLeft)) days ago)"
            }
        } elseif ($daysLeft -le 180) {
            $status = 'Warning'; $sev = 'Medium'
            $cur = "Support ends in $daysLeft days ($($lc.EndDate.ToString('yyyy-MM-dd')))"
        } else {
            $status = 'Pass'; $sev = 'Low'
            $cur = "Supported until $($lc.EndDate.ToString('yyyy-MM-dd')) ($daysLeft days remaining)"
        }

        $results += New-AuditResult -CheckID 'WS-LCM-01' -Name 'Operating System Support Lifecycle (End of Life)' -Category 'Patch Management' `
            -Severity $sev -Status $status -CurrentValue $cur -ExpectedValue 'Supported, with more than 180 days of servicing remaining' `
            -Description 'Checks the installed Windows version, build and edition against the Microsoft support lifecycle so unsupported (end-of-life) systems are identified.' `
            -BusinessImpact 'End-of-life systems receive no security patches. Newly disclosed vulnerabilities stay exploitable permanently, and compliance frameworks (PCI-DSS, ISO 27001, CIS) treat unsupported operating systems as a finding.' `
            -Remediation $lcRemediation -Evidence $evid
    }

    # ---- WS-PAT-01: Installed build vs latest released cumulative update --------
    if ($RefreshBaseline) {
        try { [void](Update-PatchBaseline) } catch { Write-Warning "Patch baseline refresh failed: $($_.Exception.Message)" }
    }
    $baseline = Get-JsonFile $script:BaselinePath
    $latest = $null
    if ($baseline -and $baseline.builds) {
        $latest = Get-OptionalProperty $baseline.builds "$($info.Kind):$($info.Build)"
    }
    $baseAge = $null
    $gen = ConvertTo-PatchDate (Get-OptionalProperty $baseline 'generated')
    if ($gen) { $baseAge = [int]($today - $gen.Date).TotalDays }

    $patchDesc = 'Compares the installed build revision (UBR) with the newest cumulative update Microsoft has published for this Windows build.'
    $patchImpact = 'Each missing monthly cumulative update leaves publicly documented vulnerabilities (including remote code execution and privilege escalation flaws) unfixed on this host.'
    $patchFix = 'Install the latest cumulative update via Windows Update, WSUS/SCCM or Intune (or download from the Microsoft Update Catalog). Reboot and re-run the audit.'

    if (-not $latest) {
        $results += New-AuditResult -CheckID 'WS-PAT-01' -Name 'Latest Cumulative Security Update Installed' -Category 'Patch Management' `
            -Severity 'Info' -Status 'Warning' `
            -CurrentValue "Installed build $($info.FullBuild); latest build unknown" -ExpectedValue 'Installed UBR equals latest published UBR' `
            -Description $patchDesc -BusinessImpact $patchImpact `
            -Remediation 'Run CIS-Audit-Tool.ps1 -UpdatePatchData (requires internet access to learn.microsoft.com) to download the current patch baseline, then re-run the audit.' `
            -Evidence "No baseline entry for $($info.Kind) build $($info.Build) in Data\PatchBaseline.json (generated: $(if ($gen) { $gen.ToString('yyyy-MM-dd') } else { 'never' }))."
    } else {
        $latestUbr  = [int]$latest.UBR
        $latestDate = ConvertTo-PatchDate (Get-OptionalProperty $latest 'Date')
        $behind     = $latestUbr - $info.UBR
        $relAge     = if ($latestDate) { [int]($today - $latestDate.Date).TotalDays } else { 0 }
        $staleNote  = if ($baseAge -ne $null -and $baseAge -gt 35) { " Baseline is $baseAge days old - run -UpdatePatchData to be sure nothing newer exists." } else { '' }

        if ($behind -le 0) {
            $status = 'Pass'; $sev = 'Low'
            $cur = "Up to date: $($info.FullBuild) ($($latest.KB))"
        } elseif ($relAge -gt 30) {
            $status = 'Fail'; $sev = if ($relAge -gt 90) { 'Critical' } else { 'High' }
            $cur = "Behind: installed $($info.FullBuild), latest $($info.Build).$latestUbr ($($latest.KB), released $($latest.Date))"
        } else {
            $status = 'Warning'; $sev = 'Medium'
            $cur = "Update available: installed $($info.FullBuild), latest $($info.Build).$latestUbr ($($latest.KB), released $($latest.Date))"
        }
        $results += New-AuditResult -CheckID 'WS-PAT-01' -Name 'Latest Cumulative Security Update Installed' -Category 'Patch Management' `
            -Severity $sev -Status $status -CurrentValue $cur -ExpectedValue "Build $($info.Build).$latestUbr or later" `
            -Description $patchDesc -BusinessImpact $patchImpact -Remediation $patchFix `
            -Evidence "$osLabel. Latest published: $($info.Build).$latestUbr $($latest.KB) on $($latest.Date). Baseline generated: $(if ($gen) { $gen.ToString('yyyy-MM-dd') } else { 'unknown' }).$staleNote"
    }

    # ---- WS-PAT-02: Pending security updates (Windows Update Agent) -------------
    if (-not $SkipPendingUpdateSearch) {
        $pending = Get-PendingSecurityUpdate
        $pDesc = 'Queries the Windows Update Agent (Microsoft Update, WSUS or the configured source) for security updates that are applicable to this system but not yet installed.'
        $pImpact = 'Pending Critical and Important security updates are known, patchable vulnerabilities that attackers actively scan for.'
        $pFix = 'Install the listed updates (Settings > Windows Update, wuauclt/UsoClient, WSUS approval or Intune update rings) and reboot.'

        if (-not $pending.Ok) {
            $results += New-AuditResult -CheckID 'WS-PAT-02' -Name 'Pending Security Updates' -Category 'Patch Management' `
                -Severity 'Info' -Status 'Warning' -CurrentValue 'Could not query Windows Update' -ExpectedValue 'No pending security updates' `
                -Description $pDesc -BusinessImpact $pImpact -Remediation 'Verify the Windows Update service, network/WSUS connectivity and run the audit as Administrator.' `
                -Evidence "Windows Update Agent error: $($pending.Error)"
        } else {
            $sec = @($pending.Updates | Where-Object { $_.Severity -or $_.Categories -match 'Security|Critical Updates' })
            $crit = @($sec | Where-Object { $_.Severity -eq 'Critical' }).Count
            $imp  = @($sec | Where-Object { $_.Severity -eq 'Important' }).Count
            if ($sec.Count -eq 0) {
                $status = 'Pass'; $sev = 'Low'; $cur = 'No pending security updates'
            } else {
                $status = if ($crit -gt 0 -or $imp -gt 0) { 'Fail' } else { 'Warning' }
                $sev = if ($crit -gt 0) { 'Critical' } elseif ($imp -gt 0) { 'High' } else { 'Medium' }
                $cur = "$($sec.Count) pending security update(s): $crit Critical, $imp Important"
            }
            $list = ($sec | Select-Object -First 15 | ForEach-Object { "[$($_.Severity)] $($_.Title)" }) -join '; '
            if ($sec.Count -gt 15) { $list += "; ... and $($sec.Count - 15) more" }
            $results += New-AuditResult -CheckID 'WS-PAT-02' -Name 'Pending Security Updates' -Category 'Patch Management' `
                -Severity $sev -Status $status -CurrentValue $cur -ExpectedValue 'No pending security updates' `
                -Description $pDesc -BusinessImpact $pImpact -Remediation $pFix `
                -Evidence $(if ($list) { $list } else { "Searched $(@($pending.Updates).Count) applicable updates; none are security-related." })
        }
    }

    return $results
}

Export-ModuleMember -Function Invoke-PatchLifecycleCheck, Update-PatchBaseline, Get-WindowsBuildInfo, ConvertFrom-ReleaseHealthHtml
