@echo off
chcp 65001 >nul
if not "%~1"=="" goto run
echo 1. Запустить диагностику
echo 2. Проверить состояние
echo 3. Остановить диагностику
echo 4. Сводка за последние 10 минут
echo 5. Системный монитор без прав администратора
choice /C 12345 /N /M "Выбери действие: "
if errorlevel 5 goto system
if errorlevel 4 goto report
if errorlevel 3 goto stop
if errorlevel 2 goto status
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0monitor-control.ps1" -Action Start
goto done
:report
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0monitor-control.ps1" -Action Report
goto done
:system
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0monitor-control.ps1" -Action Start -SystemOnly
goto done
:stop
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0monitor-control.ps1" -Action Stop
goto done
:status
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0monitor-control.ps1" -Action Status
goto done
:run
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0monitor-control.ps1" -Action %*
exit /b %errorlevel%
:done
pause
