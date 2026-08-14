#requires -Version 5.1

[CmdletBinding()]
param(
    [Parameter()]
    [ValidateNotNullOrEmpty()]
    [string]$PythonCommand = "python",

    [Parameter()]
    [switch]$OfflineDemo,

    [Parameter()]
    [switch]$SkipCollection,

    [Parameter()]
    [switch]$IncludeListening
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$projectRoot = $PSScriptRoot
$artifactDirectory = Join-Path -Path $projectRoot -ChildPath "artifacts"
$resultDirectory = Join-Path -Path $projectRoot -ChildPath "results"
$collectorScript = Join-Path -Path $projectRoot -ChildPath "Collect-SecurityArtefacts.ps1"
$pythonScript = Join-Path -Path $projectRoot -ChildPath "network_threat_triage.py"
$configPath = Join-Path -Path $projectRoot -ChildPath "config.ini"

try {
    if (-not (Get-Command -Name $PythonCommand -ErrorAction SilentlyContinue)) {
        throw "Python command '$PythonCommand' was not found. Try -PythonCommand py on Windows."
    }

    New-Item -ItemType Directory -Path $resultDirectory -Force | Out-Null

    if ($OfflineDemo) {
        $inputCsv = Join-Path -Path $projectRoot -ChildPath "sample_connections.csv"
        Write-Host "Running safe offline demonstration (no API requests)." -ForegroundColor Cyan
    }
    else {
        if (-not $SkipCollection) {
            & $collectorScript -OutputDirectory $artifactDirectory -IncludeListening:$IncludeListening
        }
        $inputCsv = Join-Path -Path $artifactDirectory -ChildPath "connections.csv"
    }

    if (-not (Test-Path -LiteralPath $inputCsv -PathType Leaf)) {
        throw "Input evidence was not found: $inputCsv"
    }

    $pythonArguments = @(
        $pythonScript,
        "--input", $inputCsv,
        "--config", $configPath,
        "--output-dir", $resultDirectory
    )
    if ($OfflineDemo) {
        $pythonArguments += "--offline"
    }

    & $PythonCommand @pythonArguments
    if ($LASTEXITCODE -ne 0) {
        throw "Python analysis returned exit code $LASTEXITCODE."
    }

    Write-Host "Unified workflow completed successfully." -ForegroundColor Green
    Write-Host "Open: $(Join-Path -Path $resultDirectory -ChildPath 'analyst_report.html')"
    exit 0
}
catch {
    Write-Error ("Workflow failed: {0}" -f $_.Exception.Message)
    exit 1
}
