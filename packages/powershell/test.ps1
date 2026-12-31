param([string] $NativeExecutable)
$ErrorActionPreference = 'Stop'
$modulePath = Join-Path $PSScriptRoot 'WindowsSetupDoctor/WindowsSetupDoctor.psd1'
$manifest = Test-ModuleManifest -Path $modulePath
if ($manifest.Version.ToString() -ne '1.0.0') { throw 'Unexpected manifest version.' }
Import-Module $modulePath -Force
$temp = Join-Path ([IO.Path]::GetTempPath()) ([guid]::NewGuid().ToString('N'))
[void](New-Item -Path $temp -ItemType Directory)
try {
    $saved = Join-Path $temp 'fixture report.json'
    '{"schemaVersion":1,"platform":"windows","workspace":"my folder","findings":[]}' | Set-Content -LiteralPath $saved
    $report = Read-WindowsSetupDoctorReport -LiteralPath $saved
    if ($report.workspace -ne 'my folder' -or $report.findings.Count -ne 0) { throw 'Saved report check failed.' }

    '{"schemaVersion":"1","platform":"windows","workspace":"my folder","findings":[]}' | Set-Content -LiteralPath $saved
    $invalidRejected = $false
    try { $null = Read-WindowsSetupDoctorReport -LiteralPath $saved } catch { $invalidRejected = $true }
    if (-not $invalidRejected) { throw 'String schema version was accepted.' }

    if ($NativeExecutable) {
        $report = Invoke-WindowsSetupDoctor -Workspace $temp -Executable $NativeExecutable -Redact
        if ($report.platform -ne 'windows' -or $report.schemaVersion -ne 1) { throw 'Native run check failed.' }

        $schema = Get-Content -LiteralPath (Join-Path $PSScriptRoot '../../schemas/report-v1.schema.json') -Raw
        '{"engines":{"node":">=22"}}' | Set-Content -LiteralPath (Join-Path $temp 'package.json')
        foreach ($redact in @($false, $true)) {
            $scanArgs = @('scan', '--workspace', $temp, '--format', 'json')
            if ($redact) { $scanArgs += '--redact' }
            $json = (& $NativeExecutable @scanArgs) -join "`n"
            if ($LASTEXITCODE -or -not (Test-Json -Json $json -Schema $schema)) {
                throw 'Scanner output does not match the version 1 schema.'
            }
        }
        $invalid = $json | ConvertFrom-Json
        $invalid.schemaVersion = 2
        if (Test-Json -Json ($invalid | ConvertTo-Json -Depth 10) -Schema $schema -ErrorAction SilentlyContinue) {
            throw 'The version 1 schema accepted an unsupported report version.'
        }
        Write-Host 'Native adapter verified on Windows.'
    }
    Write-Host 'PowerShell module metadata, report import and schema rejection passed.'
} finally {
    Remove-Item -LiteralPath $temp -Recurse -Force
}
