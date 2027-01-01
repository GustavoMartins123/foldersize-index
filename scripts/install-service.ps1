param(
    [string]$InstallDir = 'C:\Program Files\FolderSizeIndex',
    [string]$DbDir = 'C:\ProgramData\FolderSizeIndex',
    [int]$BatchIntervalMs = 2000,
    [string]$Volumes = '',
    [switch]$CompatEverythingIpc,
    [switch]$WalkFallback
)

$ErrorActionPreference = 'Stop'

$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Error 'Please run install-service.ps1 from an elevated (Administrator) PowerShell terminal.'
    exit 1
}

$sourceExe = Join-Path $PSScriptRoot 'fsi-daemon.exe'
if (-not (Test-Path -LiteralPath $sourceExe)) {
    Write-Error "fsi-daemon.exe not found next to this script ($sourceExe)."
    exit 1
}

$existingSvc = Get-Service -Name 'FolderSizeIndex' -ErrorAction SilentlyContinue
if ($existingSvc) {
    if ($existingSvc.Status -ne 'Stopped') {
        Write-Host 'Stopping existing FolderSizeIndex service...'
        Stop-Service -Name 'FolderSizeIndex' -Force
        $existingSvc.WaitForStatus('Stopped', [TimeSpan]::FromSeconds(15))
    }
    Write-Host 'Removing previous FolderSizeIndex service registration...'
    & $sourceExe uninstall-service | Out-Null
}

New-Item -ItemType Directory -Path $InstallDir -Force | Out-Null
$targetExe = Join-Path $InstallDir 'fsi-daemon.exe'
if ((Resolve-Path -LiteralPath $sourceExe).Path -ine $targetExe) {
    Copy-Item -LiteralPath $sourceExe -Destination $targetExe -Force
}

$installArgs = @(
    'install-service',
    '--db-dir', $DbDir,
    '--batch-interval-ms', $BatchIntervalMs.ToString()
)
if (-not [string]::IsNullOrWhiteSpace($Volumes)) {
    $installArgs += @('--volumes', $Volumes)
}
if ($CompatEverythingIpc) {
    $installArgs += '--compat-everything-ipc'
}
if ($WalkFallback) {
    $installArgs += '--walk-fallback'
}

Write-Host "Installing FolderSizeIndex service from $targetExe..."
& $targetExe @installArgs
if ($LASTEXITCODE -ne 0) {
    Write-Error "install-service failed with exit code $LASTEXITCODE."
    exit $LASTEXITCODE
}

Write-Host 'Starting FolderSizeIndex service...'
Start-Service -Name 'FolderSizeIndex'
Start-Sleep -Seconds 2

Write-Host 'Service status:'
& $targetExe status
