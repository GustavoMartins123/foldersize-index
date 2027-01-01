param(
    [string]$InstallDir = 'C:\Program Files\FolderSizeIndex',
    [string]$DbDir = 'C:\ProgramData\FolderSizeIndex',
    [switch]$RemoveInstallDir,
    [switch]$RemoveDatabases
)

$ErrorActionPreference = 'Stop'

$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Error 'Please run uninstall-service.ps1 from an elevated (Administrator) PowerShell terminal.'
    exit 1
}

$svc = Get-Service -Name 'FolderSizeIndex' -ErrorAction SilentlyContinue
if ($svc) {
    if ($svc.Status -ne 'Stopped') {
        Write-Host 'Stopping FolderSizeIndex service...'
        Stop-Service -Name 'FolderSizeIndex' -Force
        $svc.WaitForStatus('Stopped', [TimeSpan]::FromSeconds(15))
    }

    $exeCandidates = @(
        (Join-Path $InstallDir 'fsi-daemon.exe'),
        (Join-Path $PSScriptRoot 'fsi-daemon.exe')
    )
    $exe = $exeCandidates | Where-Object { Test-Path -LiteralPath $_ } | Select-Object -First 1
    if ($exe) {
        Write-Host 'Uninstalling FolderSizeIndex service...'
        & $exe uninstall-service
    } else {
        Write-Host 'Deleting FolderSizeIndex service via sc.exe...'
        & sc.exe delete FolderSizeIndex | Out-Null
    }
} else {
    Write-Host 'FolderSizeIndex service is not installed.'
}

if ($RemoveInstallDir -and (Test-Path -LiteralPath $InstallDir)) {
    Write-Host "Removing $InstallDir..."
    Remove-Item -LiteralPath $InstallDir -Recurse -Force
}

if ($RemoveDatabases -and (Test-Path -LiteralPath $DbDir)) {
    Write-Host "Removing $DbDir..."
    Remove-Item -LiteralPath $DbDir -Recurse -Force
}

Write-Host 'Done.'
