@echo off
rem Removes the c0mr4de launcher and its shortcuts. Your repo, sessions and reports are not touched.
taskkill /im c0mr4de.exe /f >nul 2>&1
del "%APPDATA%\Microsoft\Windows\Start Menu\Programs\c0mr4de.lnk" 2>nul
powershell -NoProfile -Command "Remove-Item (Join-Path ([Environment]::GetFolderPath('Desktop')) 'c0mr4de.lnk') -ErrorAction SilentlyContinue"
reg delete "HKCU\Software\Microsoft\Windows\CurrentVersion\Uninstall\c0mr4de" /f >nul 2>&1
echo c0mr4de removed.
start "" /b cmd /c "timeout /t 1 >nul & rmdir /s /q \"%LOCALAPPDATA%\Programs\c0mr4de\""
