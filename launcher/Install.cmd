@echo off
rem Installs c0mr4de for this Windows user: no admin rights, nothing outside your account.
rem Adds a Start-menu and desktop shortcut and an entry in Settings > Apps so Windows can remove it.
setlocal
set "SRC=%~dp0"
set "DEST=%LOCALAPPDATA%\Programs\c0mr4de"
if not exist "%SRC%c0mr4de.exe" (echo c0mr4de.exe not found next to Install.cmd & exit /b 1)
mkdir "%DEST%" 2>nul
copy /y "%SRC%c0mr4de.exe" "%DEST%\c0mr4de.exe" >nul || (echo copy failed - is c0mr4de running? close it and retry & exit /b 1)
copy /y "%SRC%Uninstall.cmd" "%DEST%\Uninstall.cmd" >nul
powershell -NoProfile -ExecutionPolicy Bypass -Command ^
  "$w=New-Object -ComObject WScript.Shell;" ^
  "foreach($p in @([Environment]::GetFolderPath('Programs'),[Environment]::GetFolderPath('Desktop'))){" ^
  " $s=$w.CreateShortcut((Join-Path $p 'c0mr4de.lnk')); $s.TargetPath='%DEST%\c0mr4de.exe'; $s.WorkingDirectory='%DEST%';" ^
  " $s.IconLocation='%DEST%\c0mr4de.exe,0'; $s.Description='c0mr4de pentest console'; $s.Save() }"
set "KEY=HKCU\Software\Microsoft\Windows\CurrentVersion\Uninstall\c0mr4de"
reg add "%KEY%" /v DisplayName /d "c0mr4de" /f >nul
reg add "%KEY%" /v DisplayIcon /d "%DEST%\c0mr4de.exe" /f >nul
reg add "%KEY%" /v Publisher /d "c0mr4de" /f >nul
reg add "%KEY%" /v InstallLocation /d "%DEST%" /f >nul
reg add "%KEY%" /v UninstallString /d "\"%DEST%\Uninstall.cmd\"" /f >nul
reg add "%KEY%" /v NoModify /t REG_DWORD /d 1 /f >nul
echo Installed. Start c0mr4de from the Start menu or the desktop shortcut.
