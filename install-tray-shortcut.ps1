param(
    [switch]$Desktop,
    [switch]$AutoStart,
    [switch]$Uninstall
)

$ErrorActionPreference = "Stop"

$StartMenuShortcut = Join-Path ([Environment]::GetFolderPath("Programs")) "Gemini Local MCP.lnk"
$DesktopShortcut = Join-Path ([Environment]::GetFolderPath("Desktop")) "Gemini Local MCP.lnk"
$StartupShortcut = Join-Path ([Environment]::GetFolderPath("Startup")) "Gemini Local MCP.lnk"
$IconDir = Join-Path $env:LOCALAPPDATA "gemini-local-mcp"
$IconPath = Join-Path $IconDir "gemini-local-mcp-tray.ico"
$LegacyIconPath = Join-Path $PSScriptRoot ".venv\Scripts\gemini-local-mcp-tray.ico"

if ($Uninstall) {
    $Removed = $false
    foreach ($Path in @($StartMenuShortcut, $DesktopShortcut, $StartupShortcut, $IconPath, $LegacyIconPath)) {
        if (Test-Path -LiteralPath $Path -PathType Leaf) {
            Remove-Item -LiteralPath $Path -Force
            Write-Host "Removed: $Path"
            $Removed = $true
        }
    }
    if (-not $Removed) {
        Write-Host "No Gemini Local MCP shortcuts were installed."
    }
    return
}

$PythonW = Join-Path $PSScriptRoot ".venv\Scripts\pythonw.exe"
$PythonExe = Join-Path $PSScriptRoot ".venv\Scripts\python.exe"
if (-not (Test-Path -LiteralPath $PythonW -PathType Leaf) -or -not (Test-Path -LiteralPath $PythonExe -PathType Leaf)) {
    throw "Missing Python virtual environment in $PSScriptRoot\.venv. Run 'uv sync' first."
}

if (-not (Test-Path -LiteralPath $IconDir -PathType Container)) {
    New-Item -ItemType Directory -Path $IconDir -Force | Out-Null
}

& $PythonExe -m gemini_local_mcp.tray --export-icon $IconPath
if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $IconPath -PathType Leaf)) {
    throw "Failed to generate tray icon at $IconPath."
}

function New-TrayShortcut {
    param(
        [Parameter(Mandatory = $true)]
        [string]$ShortcutPath,
        [Parameter(Mandatory = $true)]
        [string]$TargetPath,
        [Parameter(Mandatory = $true)]
        [string]$Arguments,
        [Parameter(Mandatory = $true)]
        [string]$WorkingDirectory,
        [Parameter(Mandatory = $true)]
        [string]$IconLocation
    )

    $Shell = $null
    $Shortcut = $null
    try {
        $Shell = New-Object -ComObject WScript.Shell
        $Shortcut = $Shell.CreateShortcut($ShortcutPath)
        $Shortcut.TargetPath = $TargetPath
        $Shortcut.Arguments = $Arguments
        $Shortcut.WorkingDirectory = $WorkingDirectory
        $Shortcut.IconLocation = $IconLocation
        $Shortcut.Description = "Gemini Local MCP System Tray Controller"
        $Shortcut.Save()
    } finally {
        if ($null -ne $Shortcut) {
            [void][System.Runtime.InteropServices.Marshal]::ReleaseComObject($Shortcut)
        }
        if ($null -ne $Shell) {
            [void][System.Runtime.InteropServices.Marshal]::ReleaseComObject($Shell)
        }
    }
}

New-TrayShortcut `
    -ShortcutPath $StartMenuShortcut `
    -TargetPath $PythonW `
    -Arguments "-m gemini_local_mcp.tray" `
    -WorkingDirectory $PSScriptRoot `
    -IconLocation "$IconPath,0"
Write-Host "Created Start Menu shortcut: $StartMenuShortcut"

if ($Desktop) {
    New-TrayShortcut `
        -ShortcutPath $DesktopShortcut `
        -TargetPath $PythonW `
        -Arguments "-m gemini_local_mcp.tray" `
        -WorkingDirectory $PSScriptRoot `
        -IconLocation "$IconPath,0"
    Write-Host "Created Desktop shortcut: $DesktopShortcut"
}

if ($AutoStart) {
    New-TrayShortcut `
        -ShortcutPath $StartupShortcut `
        -TargetPath $PythonW `
        -Arguments "-m gemini_local_mcp.tray" `
        -WorkingDirectory $PSScriptRoot `
        -IconLocation "$IconPath,0"
    Write-Host "Created Startup shortcut: $StartupShortcut"
}

Write-Host "Launch 'Gemini Local MCP' from the Start Menu, or right-click it to Pin to taskbar."
