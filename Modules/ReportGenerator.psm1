function ConvertTo-AstraHtmlEncoded {
    [CmdletBinding()]
    param(
        [Parameter(ValueFromPipeline = $true)]
        [AllowNull()]
        [object]$Value
    )

    process {
        if ($null -eq $Value) {
            return ''
        }

        return [System.Net.WebUtility]::HtmlEncode([string]$Value)
    }
}

function Get-AstraSafeCssToken {
    [CmdletBinding()]
    param(
        [AllowNull()]
        [object]$Value,

        [string]$Default = 'info'
    )

    $token = [string]$Value
    if ([string]::IsNullOrWhiteSpace($token)) {
        $token = $Default
    }

    $token = $token.ToLowerInvariant() -replace '[^a-z0-9_-]', '-'
    $token = $token.Trim('-')

    if ([string]::IsNullOrWhiteSpace($token)) {
        return $Default
    }

    return $token
}

function New-HTMLReport {
    param(
        [Parameter(Mandatory)]
        [array]$Results,
        [string]$OutputPath = "$env:USERPROFILE\Desktop\CIS-Audit-Report-$(Get-Date -Format 'yyyyMMdd-HHmmss').html",
        [string]$SystemName = $env:COMPUTERNAME,
        [string]$AuditorName = $env:USERNAME
    )

    $totalChecks = @($Results).Count
    $passed  = @($Results | Where-Object Status -eq 'Pass').Count
    $failed  = @($Results | Where-Object Status -eq 'Fail').Count
    $warnings= @($Results | Where-Object Status -eq 'Warning').Count
    $errors  = @($Results | Where-Object Status -eq 'Error').Count

    $critical= @($Results | Where-Object { $_.Status -ne 'Pass' -and $_.Severity -eq 'Critical' }).Count
    $high    = @($Results | Where-Object { $_.Status -ne 'Pass' -and $_.Severity -eq 'High' }).Count
    $medium  = @($Results | Where-Object { $_.Status -ne 'Pass' -and $_.Severity -eq 'Medium' }).Count
    $low     = @($Results | Where-Object { $_.Status -ne 'Pass' -and $_.Severity -eq 'Low' }).Count

    $score = if ($totalChecks -gt 0) { [math]::Round(($passed / $totalChecks) * 100, 1) } else { 0 }
    $scoreColor = if ($score -ge 80) { '#22c55e' } elseif ($score -ge 60) { '#f59e0b' } else { '#ef4444' }
    $scoreGrade = if ($score -ge 90) {'A'} elseif ($score -ge 80) {'B'} elseif ($score -ge 70) {'C'} elseif ($score -ge 60) {'D'} else {'F'}

    $safeSystemName = ConvertTo-AstraHtmlEncoded $SystemName
    $safeAuditorName = ConvertTo-AstraHtmlEncoded $AuditorName

    # Build findings rows
    $findingsHTML = ''
    $detailsHTML  = ''
    $findingIndex = 0

    $sortedResults = $Results | Sort-Object @{
        Expression = {
            switch ($_.Severity) { 'Critical'{0} 'High'{1} 'Medium'{2} 'Low'{3} default{4} }
        }
    }, @{ Expression = { switch ($_.Status) { 'Fail'{0} 'Error'{1} 'Warning'{2} default{3} } } }

    foreach ($r in $sortedResults) {
        $findingIndex++

        $severityValue = if ([string]::IsNullOrWhiteSpace([string]$r.Severity)) {
            'Info'
        } else {
            [string]$r.Severity
        }

        $statusValue = if ([string]::IsNullOrWhiteSpace([string]$r.Status)) {
            'Unknown'
        } else {
            [string]$r.Status
        }

        $sevClass  = "sev-$(Get-AstraSafeCssToken -Value $severityValue -Default 'info')"
        $statClass = "stat-$(Get-AstraSafeCssToken -Value $statusValue -Default 'unknown')"
        $sevBadge  = "<span class='badge $sevClass'>$(ConvertTo-AstraHtmlEncoded $severityValue)</span>"
        $statBadge = "<span class='badge $statClass'>$(ConvertTo-AstraHtmlEncoded $statusValue)</span>"

        $rowClass = if ($statusValue -eq 'Pass') {
            'row-pass'
        } elseif ($statusValue -eq 'Fail') {
            'row-fail'
        } elseif ($statusValue -eq 'Warning') {
            'row-warn'
        } else {
            ''
        }

        $findingsHTML += @"
        <tr class='$rowClass clickable-row' data-target='detail-$findingIndex'>
            <td><code>$(ConvertTo-AstraHtmlEncoded $r.CheckID)</code></td>
            <td>$(ConvertTo-AstraHtmlEncoded $r.Name)</td>
            <td><span class='cat-tag'>$(ConvertTo-AstraHtmlEncoded $r.Category)</span></td>
            <td>$sevBadge</td>
            <td>$statBadge</td>
            <td class='mono-small'>$(ConvertTo-AstraHtmlEncoded $r.CurrentValue)</td>
        </tr>
"@

        $detailsHTML += @"
        <div class='detail-card $rowClass' id='detail-$findingIndex'>
            <div class='detail-header'>
                <div class='detail-title-row'>
                    <span class='detail-id'>$(ConvertTo-AstraHtmlEncoded $r.CheckID)</span>
                    <h3 class='detail-name'>$(ConvertTo-AstraHtmlEncoded $r.Name)</h3>
                    $sevBadge $statBadge
                </div>
                <div class='detail-meta'>
                    <span>Category: <strong>$(ConvertTo-AstraHtmlEncoded $r.Category)</strong></span>
                    <span>Expected: <code>$(ConvertTo-AstraHtmlEncoded $r.ExpectedValue)</code></span>
                    <span>Checked: <em>$(ConvertTo-AstraHtmlEncoded $r.Timestamp)</em></span>
                </div>
            </div>
            <div class='detail-body'>
                <div class='detail-section'>
                    <div class='detail-section-title'>Description</div>
                    <p>$(ConvertTo-AstraHtmlEncoded $r.Description)</p>
                </div>
                <div class='detail-section impact-section'>
                    <div class='detail-section-title'>Business Impact</div>
                    <p>$(ConvertTo-AstraHtmlEncoded $r.BusinessImpact)</p>
                </div>
                <div class='detail-section'>
                    <div class='detail-section-title'>Current Value</div>
                    <code class='evidence-block'>$(ConvertTo-AstraHtmlEncoded $r.CurrentValue)</code>
                </div>
                <div class='detail-section'>
                    <div class='detail-section-title'>Evidence</div>
                    <code class='evidence-block'>$(ConvertTo-AstraHtmlEncoded $r.Evidence)</code>
                </div>
                <div class='detail-section remediation-section'>
                    <div class='detail-section-title'>Remediation</div>
                    <p>$(ConvertTo-AstraHtmlEncoded $r.Remediation)</p>
                </div>
            </div>
        </div>
"@
    }

    # Category breakdown
    $categoryStats = $Results | Group-Object Category | Sort-Object Name | ForEach-Object {
        $cat = $_.Group
        $catTotal = $cat.Count
        $catPass  = @($cat | Where-Object Status -eq 'Pass').Count
        $catPct   = if ($catTotal -gt 0) { [math]::Round(($catPass/$catTotal)*100) } else { 0 }
        $barColor = if ($catPct -ge 80) { '#22c55e' } elseif ($catPct -ge 60) { '#f59e0b' } else { '#ef4444' }
        @"
        <div class='cat-row'>
            <span class='cat-label'>$(ConvertTo-AstraHtmlEncoded $_.Name)</span>
            <div class='cat-bar-wrap'>
                <div class='cat-bar' style='width:${catPct}%;background:$barColor'></div>
            </div>
            <span class='cat-pct'>$catPass/$catTotal ($catPct%)</span>
        </div>
"@
    }

    $osInfo = try {
        $os = Get-CimInstance Win32_OperatingSystem -ErrorAction Stop
        "$($os.Caption) - Build $($os.BuildNumber)"
    } catch {
        'Unknown'
    }

    $safeOsInfo = ConvertTo-AstraHtmlEncoded $osInfo

    $html = @"
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>CIS Security Audit Report - $safeSystemName</title>
<style>
  :root {
    --bg: #f8fafc; --bg2: #ffffff; --bg3: #f1f5f9; --border: #e2e8f0;
    --text: #0f172a; --text2: #334155; --text3: #64748b;
    --critical: #ef4444; --high: #f97316; --medium: #f59e0b; --low: #22c55e;
    --info: #3b82f6; --pass: #16a34a; --fail: #ef4444; --warn: #f59e0b;
    --accent: #4f46e5;
  }
  * { box-sizing: border-box; margin: 0; padding: 0; }
  body { background: var(--bg); color: var(--text); font-family: 'Segoe UI', system-ui, sans-serif; font-size: 14px; line-height: 1.6; }
  a { color: var(--accent); }

  /* Header */
  .report-header { background: linear-gradient(135deg, #eef2ff 0%, #e0e7ff 50%, #f8fafc 100%); padding: 40px; border-bottom: 1px solid var(--border); }
  .report-header h1 { font-size: 28px; font-weight: 700; color: var(--text); margin-bottom: 8px; }
  .report-header .subtitle { color: var(--text3); font-size: 14px; }
  .meta-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap: 16px; margin-top: 24px; }
  .meta-item { background: var(--bg2); border: 1px solid var(--border); border-radius: 8px; padding: 12px 16px; }
  .meta-item .label { font-size: 11px; text-transform: uppercase; letter-spacing: 1px; color: var(--text3); margin-bottom: 4px; }
  .meta-item .value { font-size: 15px; font-weight: 600; color: var(--text); }

  /* Score */
  .score-section { display: flex; align-items: center; gap: 32px; margin-top: 28px; }
  .score-circle { width: 90px; height: 90px; border-radius: 50%; border: 4px solid $scoreColor; display: flex; flex-direction: column; align-items: center; justify-content: center; background: var(--bg2); }
  .score-circle .score-num { font-size: 22px; font-weight: 800; color: $scoreColor; line-height: 1; }
  .score-circle .score-pct { font-size: 11px; color: var(--text3); }
  .score-label { font-size: 13px; color: var(--text2); }
  .score-grade { font-size: 48px; font-weight: 900; color: $scoreColor; line-height: 1; }

  /* Summary cards */
  .summary-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(140px, 1fr)); gap: 16px; padding: 32px; }
  .summary-card { background: var(--bg2); border: 1px solid var(--border); border-radius: 12px; padding: 20px; text-align: center; }
  .summary-card .card-num { font-size: 36px; font-weight: 800; line-height: 1; margin-bottom: 4px; }
  .summary-card .card-label { font-size: 12px; color: var(--text2); text-transform: uppercase; letter-spacing: 0.5px; }
  .card-critical .card-num { color: var(--critical); }
  .card-high .card-num { color: var(--high); }
  .card-medium .card-num { color: var(--medium); }
  .card-low .card-num { color: var(--low); }
  .card-pass .card-num { color: var(--pass); }
  .card-fail .card-num { color: var(--fail); }
  .card-warn .card-num { color: var(--warn); }

  /* Layout */
  .content { max-width: 1400px; margin: 0 auto; padding: 0 24px 48px; }
  .section { margin-bottom: 40px; }
  .section-title { font-size: 18px; font-weight: 700; color: var(--text); margin-bottom: 16px; padding-bottom: 8px; border-bottom: 1px solid var(--border); display: flex; align-items: center; gap: 8px; }
  .section-title::before { content: ''; display: inline-block; width: 4px; height: 20px; background: var(--accent); border-radius: 2px; }

  /* Filters */
  .filter-bar { display: flex; flex-wrap: wrap; gap: 8px; margin-bottom: 16px; align-items: center; }
  .filter-btn { padding: 6px 14px; border-radius: 20px; border: 1px solid var(--border); background: var(--bg2); color: var(--text2); cursor: pointer; font-size: 12px; transition: all .2s; }
  .filter-btn:hover, .filter-btn.active { background: var(--accent); color: #fff; border-color: var(--accent); }
  .search-input { padding: 7px 14px; border-radius: 8px; border: 1px solid var(--border); background: var(--bg2); color: var(--text); font-size: 13px; width: 260px; }
  .search-input::placeholder { color: var(--text3); }
  .filter-label { font-size: 12px; color: var(--text3); margin-right: 4px; }

  /* Table */
  .audit-table { width: 100%; border-collapse: collapse; background: var(--bg2); border-radius: 12px; overflow: hidden; border: 1px solid var(--border); }
  .audit-table th { background: var(--bg3); padding: 12px 14px; text-align: left; font-size: 11px; text-transform: uppercase; letter-spacing: 0.8px; color: var(--text2); border-bottom: 1px solid var(--border); }
  .audit-table td { padding: 11px 14px; border-bottom: 1px solid rgba(71,85,105,0.3); vertical-align: middle; }
  .audit-table tr:last-child td { border-bottom: none; }
  .audit-table tr.clickable-row { cursor: pointer; transition: background .15s; }
  .audit-table tr.clickable-row:hover { background: rgba(99,102,241,0.08); }
  .row-fail { border-left: 3px solid var(--fail); }
  .row-warn { border-left: 3px solid var(--warn); }
  .row-pass { border-left: 3px solid var(--pass); }
  .mono-small { font-family: 'Consolas', monospace; font-size: 12px; color: var(--text2); max-width: 250px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  code { font-family: 'Consolas', monospace; font-size: 12px; color: #0369a1; }

  /* Badges */
  .badge { display: inline-flex; align-items: center; padding: 3px 10px; border-radius: 20px; font-size: 11px; font-weight: 700; letter-spacing: 0.5px; text-transform: uppercase; }
  .sev-critical { background: rgba(255,71,87,0.15); color: var(--critical); border: 1px solid rgba(255,71,87,0.4); }
  .sev-high { background: rgba(255,107,53,0.15); color: var(--high); border: 1px solid rgba(255,107,53,0.4); }
  .sev-medium { background: rgba(255,165,2,0.15); color: var(--medium); border: 1px solid rgba(255,165,2,0.4); }
  .sev-low { background: rgba(46,213,115,0.15); color: var(--low); border: 1px solid rgba(46,213,115,0.4); }
  .sev-info { background: rgba(84,160,255,0.15); color: var(--info); border: 1px solid rgba(84,160,255,0.4); }
  .stat-pass { background: rgba(46,213,115,0.15); color: var(--pass); border: 1px solid rgba(46,213,115,0.4); }
  .stat-fail { background: rgba(255,71,87,0.15); color: var(--fail); border: 1px solid rgba(255,71,87,0.4); }
  .stat-warning { background: rgba(255,165,2,0.15); color: var(--warn); border: 1px solid rgba(255,165,2,0.4); }
  .stat-error { background: rgba(84,160,255,0.15); color: var(--info); border: 1px solid rgba(84,160,255,0.4); }
  .cat-tag { background: rgba(99,102,241,0.15); color: #a5b4fc; border: 1px solid rgba(99,102,241,0.3); padding: 2px 8px; border-radius: 4px; font-size: 11px; white-space: nowrap; }

  /* Detail cards */
  .detail-card { background: var(--bg2); border: 1px solid var(--border); border-radius: 12px; margin-bottom: 20px; overflow: hidden; display: none; }
  .detail-card.visible { display: block; }
  .detail-header { padding: 20px 24px 16px; border-bottom: 1px solid var(--border); }
  .detail-title-row { display: flex; align-items: center; flex-wrap: wrap; gap: 10px; margin-bottom: 10px; }
  .detail-id { font-family: monospace; background: var(--bg3); padding: 3px 8px; border-radius: 4px; font-size: 12px; color: var(--text2); }
  .detail-name { font-size: 17px; font-weight: 700; flex: 1; }
  .detail-meta { display: flex; flex-wrap: wrap; gap: 20px; font-size: 12px; color: var(--text3); }
  .detail-meta span { display: flex; align-items: center; gap: 4px; }
  .detail-body { padding: 20px 24px; display: grid; grid-template-columns: 1fr 1fr; gap: 16px; }
  @media (max-width: 900px) { .detail-body { grid-template-columns: 1fr; } }
  .detail-section { background: var(--bg3); border-radius: 8px; padding: 14px 16px; }
  .impact-section { border-left: 3px solid var(--high); }
  .remediation-section { border-left: 3px solid var(--pass); grid-column: 1 / -1; }
  .detail-section-title { font-size: 11px; text-transform: uppercase; letter-spacing: 1px; color: var(--text3); margin-bottom: 8px; font-weight: 700; }
  .evidence-block { display: block; background: #f8fafc; padding: 8px 12px; border-radius: 6px; font-size: 12px; color: #0f172a; word-break: break-all; white-space: pre-wrap; margin-top: 4px; border: 1px solid var(--border); }

  /* Category bars */
  .cat-row { display: flex; align-items: center; gap: 12px; margin-bottom: 10px; }
  .cat-label { width: 240px; font-size: 12px; color: var(--text2); flex-shrink: 0; text-align: right; }
  .cat-bar-wrap { flex: 1; background: var(--bg3); border-radius: 4px; height: 16px; overflow: hidden; }
  .cat-bar { height: 100%; border-radius: 4px; min-width: 2px; transition: width 0.3s ease; }
  .cat-pct { width: 90px; font-size: 12px; color: var(--text2); flex-shrink: 0; }

  /* Print */
  @media print {
    body { background: white; color: black; }
    .filter-bar, .search-input { display: none; }
    .detail-card { display: block !important; }
    .audit-table tr.clickable-row { cursor: default; }
  }

  /* Misc */
  .footer { text-align: center; padding: 24px; color: var(--text3); font-size: 12px; border-top: 1px solid var(--border); margin-top: 40px; }
  .hidden { display: none !important; }
  .toc-btn { padding: 8px 18px; background: var(--accent); color: white; border: none; border-radius: 8px; cursor: pointer; font-size: 13px; font-weight: 600; }
  .toc-btn:hover { background: #4f46e5; }
  .no-results { text-align: center; padding: 40px; color: var(--text3); }
</style>
</head>
<body>

<!-- Header -->
<div class="report-header">
  <div style="max-width:1400px;margin:0 auto">
    <div style="display:flex;align-items:flex-start;justify-content:space-between;flex-wrap:wrap;gap:16px">
      <div>
        <h1>CIS Security Audit Report</h1>
        <p class="subtitle">Windows Server &amp; Active Directory Security Assessment</p>
      </div>
      <div class="score-section">
        <div>
          <div style="font-size:12px;color:var(--text3);margin-bottom:4px;text-align:center">COMPLIANCE GRADE</div>
          <div class="score-grade">$scoreGrade</div>
        </div>
        <div class="score-circle">
          <div class="score-num">$score%</div>
          <div class="score-pct">Score</div>
        </div>
        <div>
          <div class="score-label">$passed passed of $totalChecks checks</div>
          <div class="score-label">$failed failed &bull; $warnings warnings</div>
        </div>
      </div>
    </div>
    <div class="meta-grid">
      <div class="meta-item"><div class="label">Target System</div><div class="value">$safeSystemName</div></div>
      <div class="meta-item"><div class="label">OS Version</div><div class="value">$safeOsInfo</div></div>
      <div class="meta-item"><div class="label">Audit Date</div><div class="value">$(Get-Date -Format 'yyyy-MM-dd HH:mm')</div></div>
      <div class="meta-item"><div class="label">Auditor</div><div class="value">$safeAuditorName</div></div>
      <div class="meta-item"><div class="label">Framework</div><div class="value">CIS Benchmark v2.0</div></div>
      <div class="meta-item"><div class="label">Total Checks</div><div class="value">$totalChecks</div></div>
    </div>
  </div>
</div>

<!-- Summary Cards -->
<div class="content">
<div class="summary-grid" style="padding:32px 0">
  <div class="summary-card card-fail"><div class="card-num">$failed</div><div class="card-label">Failed</div></div>
  <div class="summary-card card-warn"><div class="card-num">$warnings</div><div class="card-label">Warnings</div></div>
  <div class="summary-card card-pass"><div class="card-num">$passed</div><div class="card-label">Passed</div></div>
  <div class="summary-card card-critical"><div class="card-num">$critical</div><div class="card-label">Critical Issues</div></div>
  <div class="summary-card card-high"><div class="card-num">$high</div><div class="card-label">High Issues</div></div>
  <div class="summary-card card-medium"><div class="card-num">$medium</div><div class="card-label">Medium Issues</div></div>
  <div class="summary-card card-low"><div class="card-num">$low</div><div class="card-label">Low Issues</div></div>
</div>

<!-- Category Breakdown -->
<div class="section">
  <div class="section-title">Compliance by Category</div>
  $($categoryStats -join "`n")
</div>

<!-- Findings Table -->
<div class="section">
  <div class="section-title">All Findings</div>
  <div class="filter-bar">
    <span class="filter-label">Severity:</span>
    <button class="filter-btn active" onclick="filterTable(this,'sev','all')">All</button>
    <button class="filter-btn" onclick="filterTable(this,'sev','Critical')">Critical</button>
    <button class="filter-btn" onclick="filterTable(this,'sev','High')">High</button>
    <button class="filter-btn" onclick="filterTable(this,'sev','Medium')">Medium</button>
    <button class="filter-btn" onclick="filterTable(this,'sev','Low')">Low</button>
    &nbsp;
    <span class="filter-label">Status:</span>
    <button class="filter-btn active" onclick="filterTable(this,'stat','all')">All</button>
    <button class="filter-btn" onclick="filterTable(this,'stat','Fail')">Fail</button>
    <button class="filter-btn" onclick="filterTable(this,'stat','Warning')">Warning</button>
    <button class="filter-btn" onclick="filterTable(this,'stat','Pass')">Pass</button>
    &nbsp;
    <input type="text" class="search-input" id="searchInput" placeholder="Search checks..." oninput="searchTable()">
  </div>
  <div style="overflow-x:auto">
    <table class="audit-table" id="findingsTable">
      <thead>
        <tr>
          <th>Check ID</th>
          <th>Finding Name</th>
          <th>Category</th>
          <th>Severity</th>
          <th>Status</th>
          <th>Current Value</th>
        </tr>
      </thead>
      <tbody id="findingsBody">
        $findingsHTML
      </tbody>
    </table>
    <div class="no-results hidden" id="noResults">No findings match the current filters.</div>
  </div>
</div>

<!-- Detailed Findings -->
<div class="section">
  <div class="section-title">
    Detailed Findings
    <button class="toc-btn" onclick="toggleAllDetails()" style="margin-left:auto;font-size:12px">Expand All</button>
  </div>
  <div id="detailsContainer">
    $detailsHTML
  </div>
</div>

</div><!-- /content -->

<div class="footer">
  Generated by CIS Security Audit Tool &bull; $safeSystemName &bull; $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss') &bull; CIS Microsoft Windows Server Benchmark
</div>

<script>
var sevFilter = 'all', statFilter = 'all';
var allExpanded = false;

function filterTable(btn, type, val) {
    if (type === 'sev') {
        sevFilter = val;
        document.querySelectorAll('.filter-btn').forEach(function(b) {
            if (b.getAttribute('onclick') && b.getAttribute('onclick').includes("'sev'")) b.classList.remove('active');
        });
    } else {
        statFilter = val;
        document.querySelectorAll('.filter-btn').forEach(function(b) {
            if (b.getAttribute('onclick') && b.getAttribute('onclick').includes("'stat'")) b.classList.remove('active');
        });
    }
    btn.classList.add('active');
    applyFilters();
}

function searchTable() { applyFilters(); }

function applyFilters() {
    var search = document.getElementById('searchInput').value.toLowerCase();
    var rows = document.querySelectorAll('#findingsBody tr');
    var visible = 0;
    rows.forEach(function(row) {
        var cells = row.querySelectorAll('td');
        if (!cells.length) return;
        var sev = cells[3] ? cells[3].textContent.trim() : '';
        var stat = cells[4] ? cells[4].textContent.trim() : '';
        var text = row.textContent.toLowerCase();
        var sevOk = sevFilter === 'all' || sev.indexOf(sevFilter) >= 0;
        var statOk = statFilter === 'all' || stat.indexOf(statFilter) >= 0;
        var searchOk = !search || text.indexOf(search) >= 0;
        var show = sevOk && statOk && searchOk;
        row.classList.toggle('hidden', !show);
        if (show) visible++;
    });
    document.getElementById('noResults').classList.toggle('hidden', visible > 0);
}

document.querySelectorAll('.clickable-row').forEach(function(row) {
    row.addEventListener('click', function() {
        var targetId = this.getAttribute('data-target');
        var detail = document.getElementById(targetId);
        if (detail) {
            detail.classList.toggle('visible');
            detail.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
        }
    });
});

function toggleAllDetails() {
    allExpanded = !allExpanded;
    document.querySelectorAll('.detail-card').forEach(function(card) {
        card.classList.toggle('visible', allExpanded);
    });
    document.querySelector('.toc-btn').textContent = allExpanded ? 'Collapse All' : 'Expand All';
}
</script>
</body>
</html>
"@

    $outputFull = [System.IO.Path]::GetFullPath(
        [Environment]::ExpandEnvironmentVariables($OutputPath)
    )

    $outputDirectory = [System.IO.Path]::GetDirectoryName($outputFull)
    if ($outputDirectory -and -not (Test-Path -LiteralPath $outputDirectory)) {
        [void](New-Item -ItemType Directory -Path $outputDirectory -Force)
    }

    $utf8Encoding = New-Object System.Text.UTF8Encoding($true)
    [System.IO.File]::WriteAllText($outputFull, $html, $utf8Encoding)

    if (-not (Test-Path -LiteralPath $outputFull)) {
        throw "HTML report generation did not produce an output file: $outputFull"
    }

    return $outputFull
}

function Convert-HTMLToPDF {
    param(
        [Parameter(Mandatory)]
        [string]$HtmlPath,
        [Parameter(Mandatory)]
        [string]$PdfPath
    )

    $htmlFull = (Resolve-Path -LiteralPath $HtmlPath).Path
    $pdfFull = [System.IO.Path]::GetFullPath($PdfPath)

    $pdfDir = [System.IO.Path]::GetDirectoryName($pdfFull)
    if ($pdfDir -and -not (Test-Path -LiteralPath $pdfDir)) {
        [void](New-Item -ItemType Directory -Path $pdfDir -Force)
    }

    $browserCandidates = New-Object System.Collections.Generic.List[string]

    foreach ($root in @($env:ProgramFiles, ${env:ProgramFiles(x86)}, $env:LocalAppData)) {
        if ([string]::IsNullOrWhiteSpace($root)) {
            continue
        }

        $browserCandidates.Add(
            (Join-Path $root 'Microsoft\Edge\Application\msedge.exe')
        )
        $browserCandidates.Add(
            (Join-Path $root 'Google\Chrome\Application\chrome.exe')
        )
    }

    foreach ($commandName in @('msedge.exe', 'chrome.exe')) {
        $command = Get-Command $commandName -ErrorAction SilentlyContinue |
            Select-Object -First 1

        if ($command -and $command.Source) {
            $browserCandidates.Add($command.Source)
        }
    }

    $browser = $browserCandidates |
        Where-Object { $_ -and (Test-Path -LiteralPath $_ -PathType Leaf) } |
        Select-Object -Unique |
        Select-Object -First 1

    if (-not $browser) {
        throw "No supported browser was found for PDF generation. Install Microsoft Edge or Google Chrome."
    }

    $htmlUrl = ([System.Uri]::new($htmlFull)).AbsoluteUri

    if (Test-Path -LiteralPath $pdfFull) {
        Remove-Item -LiteralPath $pdfFull -Force -ErrorAction SilentlyContinue
    }

    $runId = [guid]::NewGuid().ToString('N')
    $stdoutPath = Join-Path $env:TEMP "cis-audit-pdf-$runId.out"
    $stderrPath = Join-Path $env:TEMP "cis-audit-pdf-$runId.err"
    $profilePath = Join-Path $env:TEMP "cis-audit-browser-$runId"

    [void](New-Item -ItemType Directory -Path $profilePath -Force)

    $quotedPdfPath = '"' + $pdfFull + '"'
    $quotedProfilePath = '"' + $profilePath + '"'
    $quotedHtmlUrl = '"' + $htmlUrl + '"'

    $arguments = @(
        '--headless'
        '--disable-gpu'
        '--no-first-run'
        '--no-default-browser-check'
        '--disable-extensions'
        '--disable-dev-shm-usage'
        '--allow-file-access-from-files'
        '--no-pdf-header-footer'
        '--print-to-pdf-no-header'
        "--user-data-dir=$quotedProfilePath"
        "--print-to-pdf=$quotedPdfPath"
        $quotedHtmlUrl
    )

    try {
        $process = Start-Process `
            -FilePath $browser `
            -ArgumentList $arguments `
            -PassThru `
            -RedirectStandardOutput $stdoutPath `
            -RedirectStandardError $stderrPath

        if (-not $process.WaitForExit(90000)) {
            try {
                $process.Kill()
            } catch {
            }

            throw "PDF conversion timed out after 90 seconds."
        }

        # Ensure redirected output streams are fully flushed.
        $process.WaitForExit()

        if (-not (Test-Path -LiteralPath $pdfFull)) {
            $browserError = ''
            if (Test-Path -LiteralPath $stderrPath) {
                $browserError = (Get-Content -LiteralPath $stderrPath -Raw -ErrorAction SilentlyContinue).Trim()
            }

            if ([string]::IsNullOrWhiteSpace($browserError)) {
                $browserError = "Browser exit code: $($process.ExitCode)"
            }

            throw "PDF conversion failed. $browserError"
        }

        $pdfInfo = Get-Item -LiteralPath $pdfFull
        if ($pdfInfo.Length -le 0) {
            throw "PDF conversion produced an empty output file: $pdfFull"
        }
    } finally {
        foreach ($cleanupPath in @($stdoutPath, $stderrPath, $profilePath)) {
            if (Test-Path -LiteralPath $cleanupPath) {
                Remove-Item -LiteralPath $cleanupPath -Recurse -Force -ErrorAction SilentlyContinue
            }
        }
    }

    return $pdfFull
}

function New-PDFReport {
    param(
        [Parameter(Mandatory)]
        [array]$Results,
        [string]$OutputPath = "$env:USERPROFILE\Desktop\CIS-Audit-Report-$(Get-Date -Format 'yyyyMMdd-HHmmss').pdf",
        [string]$SystemName = $env:COMPUTERNAME,
        [string]$AuditorName = $env:USERNAME
    )

    $tempHtml = Join-Path $env:TEMP "CIS-Audit-Report-$([guid]::NewGuid().ToString('N')).html"
    try {
        [void](New-HTMLReport -Results $Results -OutputPath $tempHtml -SystemName $SystemName -AuditorName $AuditorName)
        return (Convert-HTMLToPDF -HtmlPath $tempHtml -PdfPath $OutputPath)
    } finally {
        if (Test-Path -LiteralPath $tempHtml) {
            Remove-Item -LiteralPath $tempHtml -Force -ErrorAction SilentlyContinue
        }
    }
}

function Export-AuditReports {
    <# Writes every finding to BOTH an HTML and a PDF report in OutputDirectory.
       The HTML report is always kept; if PDF conversion fails (no Edge/Chrome), the
       error is returned in PdfError instead of aborting. #>
    param(
        [Parameter(Mandatory)]
        [array]$Results,
        [Parameter(Mandatory)]
        [string]$OutputDirectory,
        [string]$BaseName = "CIS-Audit-$env:COMPUTERNAME-$(Get-Date -Format 'yyyyMMdd-HHmmss')",
        [string]$SystemName = $env:COMPUTERNAME,
        [string]$AuditorName = $env:USERNAME
    )

    if (-not (Test-Path -LiteralPath $OutputDirectory)) {
        [void](New-Item -ItemType Directory -Path $OutputDirectory -Force)
    }
    $htmlPath = Join-Path $OutputDirectory "$BaseName.html"
    $pdfPath  = Join-Path $OutputDirectory "$BaseName.pdf"

    $html = New-HTMLReport -Results $Results -OutputPath $htmlPath -SystemName $SystemName -AuditorName $AuditorName

    $pdf = $null
    $pdfError = $null
    try {
        $pdf = Convert-HTMLToPDF -HtmlPath $htmlPath -PdfPath $pdfPath
    } catch {
        $pdfError = $_.Exception.Message
    }

    [PSCustomObject]@{
        Html     = $html
        Pdf      = $pdf
        PdfError = $pdfError
        Findings = @($Results).Count
    }
}

Export-ModuleMember -Function New-HTMLReport, Convert-HTMLToPDF, New-PDFReport, Export-AuditReports
