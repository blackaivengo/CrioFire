<#
.SYNOPSIS
  Opens every page of the desktop app once and fails when one cannot be opened. Shows a window for
  a few seconds. Works with and without the criofire service.

.EXAMPLE
  ./build/check-app.ps1 -App out/x64/criofire-ui.exe
#>
param(
    [Parameter(Mandatory)]
    [string] $App
)

$ErrorActionPreference = 'Stop'
$exe = (Resolve-Path $App).Path
foreach ($language in 'en', 'de', 'ar') {   # also translated, and from right to left
    $report = Join-Path ([IO.Path]::GetTempPath()) "criofire-pages-$([guid]::NewGuid()).txt"
    try {
        $process = Start-Process $exe -ArgumentList '--check-pages', "`"$report`"", $language -PassThru
        $null = $process.Handle   # keeps the exit code readable
        if (-not $process.WaitForExit(300000)) {
            $process.Kill()
            $problem = 'The app did not finish opening its pages within 5 minutes.'
        }
        else {
            $text = if (Test-Path $report) { Get-Content $report -Raw } else { 'no report was written' }
            $problem = if ($process.ExitCode -eq 0 -and "$text".Trim() -eq 'ok') { $null } else { "exit code $($process.ExitCode)`n$text" }
        }
    }
    finally {
        Remove-Item $report -ErrorAction SilentlyContinue
    }

    if ($problem) {
        if ($env:GITHUB_ACTIONS -eq 'true') {
            Write-Host "::error title=A page of the app cannot be opened ($language)::$($problem.Replace('%', '%25').Replace("`r", '').Replace("`n", '%0A'))"
        }

        throw "FAILED: a page of the app cannot be opened ($language): $problem"
    }
}

Write-Host 'Every page of the app opens.'
