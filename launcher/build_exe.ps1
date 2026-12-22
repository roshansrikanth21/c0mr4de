# Builds dist\c0mr4de.exe - a launcher for THIS machine's c0mr4de install.
# Re-run after moving the repo or changing Python.
$ErrorActionPreference = "Stop"
$repo = (Resolve-Path "$PSScriptRoot\..").Path
$python = (& py -c "import sys; print(sys.executable)").Trim()
$work = Join-Path $repo "build\launcher"
New-Item -ItemType Directory -Force $work | Out-Null

# bake the repo + python paths into a copy of the launcher
$src = Get-Content "$PSScriptRoot\c0mr4de_launcher.py" -Raw
$src = $src.Replace('r"__REPO__"', 'r"' + $repo + '"').Replace('r"__PYTHON__"', 'r"' + $python + '"')
Set-Content -Path "$work\c0mr4de.py" -Value $src -Encoding utf8

Copy-Item "$repo\c0mr4de\web\static\favicon.ico" "$work\c0mr4de.ico" -Force
& py -m PyInstaller --noconfirm --onefile --windowed --name c0mr4de --icon "$work\c0mr4de.ico" `
    --distpath "$repo\dist" --workpath "$work\pyi" --specpath $work "$work\c0mr4de.py"
Write-Output "built: $repo\dist\c0mr4de.exe"
Copy-Item "$PSScriptRoot\Install.cmd","$PSScriptRoot\Uninstall.cmd" "$repo\dist\" -Force
Get-FileHash "$repo\dist\c0mr4de.exe" -Algorithm SHA256 | ForEach-Object { "$($_.Hash.ToLower())  c0mr4de.exe" } | Set-Content "$repo\dist\SHA256SUMS" -Encoding ascii
Write-Output "dist ready: c0mr4de.exe, Install.cmd, Uninstall.cmd, SHA256SUMS"
