#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.0.0' }
# Run with:  Invoke-Pester -Path .\Tests -Output Detailed

BeforeAll {
    $script:RepoRoot = Split-Path -Parent $PSScriptRoot
    Import-Module (Join-Path $script:RepoRoot 'Modules\ReportGenerator.psm1') -Force
    $script:Sample = @(
        [PSCustomObject]@{ CheckID='T-1'; Name='A'; Category='Cat'; Severity='High'; Status='Fail'; CurrentValue='1'; ExpectedValue='2'; Description='d'; BusinessImpact='b'; Remediation='r'; Evidence='e'; Timestamp='2026-01-01 00:00:00' }
        [PSCustomObject]@{ CheckID='T-2'; Name='B'; Category='Cat'; Severity='Low';  Status='Pass'; CurrentValue='2'; ExpectedValue='2'; Description='d'; BusinessImpact='b'; Remediation='r'; Evidence='e'; Timestamp='2026-01-01 00:00:00' }
    )
}

AfterAll { Remove-Module ReportGenerator -Force -ErrorAction SilentlyContinue }

Describe 'Export-AuditReports' {
    BeforeEach {
        $script:Dir = Join-Path ([System.IO.Path]::GetTempPath()) ("astra-" + [guid]::NewGuid().ToString('N'))
    }
    AfterEach {
        if (Test-Path -LiteralPath $script:Dir) { Remove-Item -LiteralPath $script:Dir -Recurse -Force }
    }

    It 'creates the output directory and writes HTML and PDF with the same base name' {
        Mock -ModuleName ReportGenerator New-HTMLReport { param($OutputPath) Set-Content -LiteralPath $OutputPath -Value '<html/>'; $OutputPath }
        Mock -ModuleName ReportGenerator Convert-HTMLToPDF { param($HtmlPath, $PdfPath) Set-Content -LiteralPath $PdfPath -Value 'pdf'; $PdfPath }

        $r = Export-AuditReports -Results $script:Sample -OutputDirectory $script:Dir -BaseName 'run1'

        $r.Html | Should -Be (Join-Path $script:Dir 'run1.html')
        $r.Pdf  | Should -Be (Join-Path $script:Dir 'run1.pdf')
        $r.PdfError | Should -BeNullOrEmpty
        $r.Findings | Should -Be 2
        Test-Path $r.Html | Should -BeTrue
        Test-Path $r.Pdf  | Should -BeTrue
    }

    It 'passes every finding to the HTML report' {
        Mock -ModuleName ReportGenerator New-HTMLReport { param($Results, $OutputPath) $script:Seen = @($Results).Count; $OutputPath }
        Mock -ModuleName ReportGenerator Convert-HTMLToPDF { param($PdfPath) $PdfPath }

        [void](Export-AuditReports -Results $script:Sample -OutputDirectory $script:Dir -BaseName 'run2')

        Should -Invoke -ModuleName ReportGenerator New-HTMLReport -Times 1 -ParameterFilter { @($Results).Count -eq 2 }
    }

    It 'keeps the HTML and reports PdfError when PDF conversion fails' {
        Mock -ModuleName ReportGenerator New-HTMLReport { param($OutputPath) Set-Content -LiteralPath $OutputPath -Value '<html/>'; $OutputPath }
        Mock -ModuleName ReportGenerator Convert-HTMLToPDF { throw 'No supported browser found' }

        $r = Export-AuditReports -Results $script:Sample -OutputDirectory $script:Dir -BaseName 'run3'

        $r.Pdf | Should -BeNullOrEmpty
        $r.PdfError | Should -Match 'No supported browser'
        Test-Path $r.Html | Should -BeTrue
    }
}
