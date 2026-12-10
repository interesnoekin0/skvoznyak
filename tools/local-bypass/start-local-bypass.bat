@echo off
chcp 65001 >nul
setlocal EnableExtensions

rem Сквозняк: локальный обход DPI через ciadpi (byedpi).
rem Положите ciadpi.exe рядом с этим файлом и запустите двойным щелчком.

set "PORT=1080"
set "EXE=%~dp0ciadpi.exe"

if not exist "%EXE%" (
  echo.
  echo   Не найден ciadpi.exe рядом с этим файлом.
  echo   Скачайте byedpi: https://github.com/hufrea/byedpi/releases
  echo   и положите ciadpi.exe в эту папку.
  echo.
  pause
  exit /b 1
)

echo Сквозняк: локальный обход на 127.0.0.1:%PORT%
echo Остановить - Ctrl+C или закрыть окно.
echo.

:run
"%EXE%" -i 127.0.0.1 -p %PORT% --split 1+s --disorder 3+s
echo.
echo   ciadpi завершился. Перезапуск через 3 секунды, Ctrl+C - выход.
timeout /t 3 /nobreak >nul
goto run
