#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.0.0' }
# Run with:  Invoke-Pester -Path .\Tests -Output Detailed

BeforeAll {
    $script:RepoRoot   = Split-Path -Parent $PSScriptRoot
    $script:ModulePath = Join-Path $script:RepoRoot 'Modules\PatchLifecycle.psm1'
    Import-Module $script:ModulePath -Force
}

AfterAll {
    Remove-Module PatchLifecycle -Force -ErrorAction SilentlyContinue
}

Describe 'ConvertFrom-ReleaseHealthHtml' {
    BeforeAll {
        $script:Html = @'
<table>
<tr><th>Servicing option</th><th>Update type</th><th>Availability date</th><th>Build</th><th>KB article</th></tr>
<tr><td>General Availability Channel</td><td>2025-06 B</td><td>2025-06-10</td><td>26100.4349</td><td><a href="x">KB5060842</a></td></tr>
<tr><td>General Availability Channel</td><td>2025-07 B</td><td>2025-07-08</td><td>26100.4652</td><td><a href="x">KB5062553</a></td></tr>
<tr><td>General Availability Channel</td><td>2025-07 D</td><td>2025-07-22</td><td>26100.4770</td><td><a href="x">KB5062660</a></td></tr>
<tr><td>General Availability Channel</td><td>2025-06 B</td><td>2025-06-10</td><td>22631.5472</td><td>KB5060999</td></tr>
<tr><td>Note</td><td>Preview</td><td>2025-08-01</td><td>22631.9999</td><td>KB5099999</td></tr>
<tr><td>too</td><td>few</td></tr>
<tr><td>no kb</td><td>2025-06 B</td><td>2025-06-10</td><td>19045.5000</td></tr>
</table>
'@
        $script:Parsed = @(ConvertFrom-ReleaseHealthHtml -Html $script:Html -Kind 'client')
        function Get-Build($b) { $script:Parsed | Where-Object { $_.Build -eq $b } }
    }

    It 'keeps the highest security UBR per build' {
        (Get-Build 26100).UBR | Should -Be 4652
        (Get-Build 26100).KB  | Should -Be 'KB5062553'
        (Get-Build 26100).Date | Should -Be '2025-07-08'
    }

    It 'ignores optional preview (C/D) releases' {
        $script:Parsed | Where-Object { $_.UBR -eq 4770 } | Should -BeNullOrEmpty
    }

    It 'ignores rows marked Preview' {
        (Get-Build 22631).UBR | Should -Be 5472
    }

    It 'skips rows without a KB, short rows and header rows' {
        Get-Build 19045 | Should -BeNullOrEmpty
        $script:Parsed.Count | Should -Be 2
    }

    It 'tags every entry with the supplied kind' {
        $script:Parsed | ForEach-Object { $_.Kind | Should -Be 'client' }
    }

    It 'decodes HTML entities and strips nested tags' {
        $h = '<tr><td><b>x</b></td><td>2025-07&nbsp;B</td><td>2025-07-08</td><td><span>20348.3807</span></td><td><a>KB5062572</a></td></tr>'
        $r = @(ConvertFrom-ReleaseHealthHtml -Html $h -Kind 'server')
        $r.Count | Should -Be 1
        $r[0].Build | Should -Be 20348
        $r[0].Kind  | Should -Be 'server'
    }

    It 'returns nothing for empty or unrelated HTML' {
        @(ConvertFrom-ReleaseHealthHtml -Html '' -Kind 'client').Count | Should -Be 0
        @(ConvertFrom-ReleaseHealthHtml -Html '<p>hello</p>' -Kind 'client').Count | Should -Be 0
    }
}

Describe 'Internal helpers' {
    Context 'ConvertTo-PatchDate' {
        It 'parses ISO dates' {
            InModuleScope PatchLifecycle {
                (ConvertTo-PatchDate '2025-07-08').ToString('yyyy-MM-dd') | Should -Be '2025-07-08'
            }
        }
        It 'returns null for empty, null or invalid input' {
            InModuleScope PatchLifecycle {
                ConvertTo-PatchDate $null | Should -BeNullOrEmpty
                ConvertTo-PatchDate '  ' | Should -BeNullOrEmpty
                ConvertTo-PatchDate 'not a date' | Should -BeNullOrEmpty
            }
        }
    }

    Context 'Get-EditionClass' {
        It 'maps <Edition> (<Kind>) to <Expected>' -ForEach @(
            @{ Edition = 'Professional';   Kind = 'client'; Expected = 'homepro' }
            @{ Edition = 'Core';           Kind = 'client'; Expected = 'homepro' }
            @{ Edition = 'Enterprise';     Kind = 'client'; Expected = 'enterprise' }
            @{ Edition = 'Education';      Kind = 'client'; Expected = 'enterprise' }
            @{ Edition = 'IoTEnterprise';  Kind = 'client'; Expected = 'enterprise' }
            @{ Edition = 'EnterpriseS';    Kind = 'client'; Expected = 'ltsc' }
            @{ Edition = 'IoTEnterpriseS'; Kind = 'client'; Expected = 'ltsc' }
            @{ Edition = 'ServerStandard'; Kind = 'server'; Expected = 'server' }
            @{ Edition = '';               Kind = 'client'; Expected = 'homepro' }
        ) {
            InModuleScope PatchLifecycle -Parameters $_ {
                Get-EditionClass -EditionID $Edition -Kind $Kind | Should -Be $Expected
            }
        }
    }
}

Describe 'Get-LifecycleStatus' {
    BeforeAll {
        $script:Data = Get-Content -LiteralPath (Join-Path $script:RepoRoot 'Data\WindowsLifecycle.json') -Raw | ConvertFrom-Json
    }

    It 'uses the Home/Pro date for a Pro client' {
        InModuleScope PatchLifecycle -Parameters @{ Data = $script:Data } {
            $info = [PSCustomObject]@{ Kind = 'client'; Build = 22621; EditionID = 'Professional' }
            $r = Get-LifecycleStatus -Info $info -Data $Data
            $r.Known | Should -BeTrue
            $r.EditionClass | Should -Be 'homepro'
            $r.EndDate.ToString('yyyy-MM-dd') | Should -Be '2024-10-08'
        }
    }

    It 'uses the Enterprise date for an Enterprise client' {
        InModuleScope PatchLifecycle -Parameters @{ Data = $script:Data } {
            $info = [PSCustomObject]@{ Kind = 'client'; Build = 22621; EditionID = 'Enterprise' }
            (Get-LifecycleStatus -Info $info -Data $Data).EndDate.ToString('yyyy-MM-dd') | Should -Be '2025-10-14'
        }
    }

    It 'uses the LTSC date when the build has one' {
        InModuleScope PatchLifecycle -Parameters @{ Data = $script:Data } {
            $info = [PSCustomObject]@{ Kind = 'client'; Build = 17763; EditionID = 'EnterpriseS' }
            (Get-LifecycleStatus -Info $info -Data $Data).EndDate.ToString('yyyy-MM-dd') | Should -Be '2029-01-09'
        }
    }

    It 'falls back to the Enterprise date for an LTSC edition on a build without LTSC dates' {
        InModuleScope PatchLifecycle -Parameters @{ Data = $script:Data } {
            $info = [PSCustomObject]@{ Kind = 'client'; Build = 22621; EditionID = 'EnterpriseS' }
            (Get-LifecycleStatus -Info $info -Data $Data).EndDate.ToString('yyyy-MM-dd') | Should -Be '2025-10-14'
        }
    }

    It 'returns extended-support end and mainstream end for servers' {
        InModuleScope PatchLifecycle -Parameters @{ Data = $script:Data } {
            $info = [PSCustomObject]@{ Kind = 'server'; Build = 20348; EditionID = 'ServerStandard' }
            $r = Get-LifecycleStatus -Info $info -Data $Data
            $r.Product | Should -Be 'Windows Server 2022'
            $r.EndDate.ToString('yyyy-MM-dd')    | Should -Be '2031-10-14'
            $r.Mainstream.ToString('yyyy-MM-dd') | Should -Be '2026-10-13'
        }
    }

    It 'separates client and server entries that share a build number' {
        InModuleScope PatchLifecycle -Parameters @{ Data = $script:Data } {
            $c = Get-LifecycleStatus -Info ([PSCustomObject]@{ Kind = 'client'; Build = 26100; EditionID = 'Professional' }) -Data $Data
            $s = Get-LifecycleStatus -Info ([PSCustomObject]@{ Kind = 'server'; Build = 26100; EditionID = 'ServerStandard' }) -Data $Data
            $c.Product | Should -Be 'Windows 11'
            $s.Product | Should -Be 'Windows Server 2025'
        }
    }

    It 'exposes ESU end date when present' {
        InModuleScope PatchLifecycle -Parameters @{ Data = $script:Data } {
            $info = [PSCustomObject]@{ Kind = 'client'; Build = 19045; EditionID = 'Professional' }
            (Get-LifecycleStatus -Info $info -Data $Data).EsuEnd.ToString('yyyy-MM-dd') | Should -Be '2026-10-13'
        }
    }

    It 'reports Known=false for an unknown build' {
        InModuleScope PatchLifecycle -Parameters @{ Data = $script:Data } {
            $info = [PSCustomObject]@{ Kind = 'client'; Build = 99999; EditionID = 'Professional' }
            (Get-LifecycleStatus -Info $info -Data $Data).Known | Should -BeFalse
        }
    }

    It 'reports Known=false when no lifecycle data is available' {
        InModuleScope PatchLifecycle {
            $info = [PSCustomObject]@{ Kind = 'client'; Build = 22621; EditionID = 'Professional' }
            (Get-LifecycleStatus -Info $info -Data $null).Known | Should -BeFalse
        }
    }
}

Describe 'Bundled data files' {
    BeforeAll {
        $script:Lifecycle = Get-Content -LiteralPath (Join-Path $script:RepoRoot 'Data\WindowsLifecycle.json') -Raw | ConvertFrom-Json
        $script:Baseline  = Get-Content -LiteralPath (Join-Path $script:RepoRoot 'Data\PatchBaseline.json') -Raw | ConvertFrom-Json
    }

    It 'lifecycle entries have unique kind+build keys' {
        $keys = $script:Lifecycle.entries | ForEach-Object { "$($_.kind):$($_.build)" }
        ($keys | Select-Object -Unique).Count | Should -Be @($keys).Count
    }

    It 'all lifecycle dates are valid yyyy-MM-dd values' {
        $names = 'homepro','enterprise','ltsc','mainstreamEnd','extendedEnd','esuEnd'
        foreach ($e in $script:Lifecycle.entries) {
            foreach ($n in $names) {
                $p = $e.PSObject.Properties[$n]
                if ($p) { { [datetime]::ParseExact($p.Value, 'yyyy-MM-dd', [cultureinfo]::InvariantCulture) } | Should -Not -Throw }
            }
        }
    }

    It 'client entries have homepro and enterprise dates; server entries have extendedEnd' {
        foreach ($e in $script:Lifecycle.entries) {
            if ($e.kind -eq 'client') { $e.homepro | Should -Not -BeNullOrEmpty; $e.enterprise | Should -Not -BeNullOrEmpty }
            else { $e.extendedEnd | Should -Not -BeNullOrEmpty }
        }
    }

    It 'enterprise support never ends before Home/Pro support' {
        foreach ($e in @($script:Lifecycle.entries | Where-Object kind -eq 'client')) {
            [datetime]$e.enterprise | Should -BeGreaterOrEqual ([datetime]$e.homepro)
        }
    }

    It 'baseline file has the expected schema' {
        $script:Baseline.schema | Should -Be 1
        $script:Baseline.PSObject.Properties.Name | Should -Contain 'builds'
    }
}
