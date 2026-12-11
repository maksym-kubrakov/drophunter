@echo off
chcp 65001 >nul
cd /d "%~dp0"
echo === DropHunter: запуск ===
where docker >nul 2>nul || (echo Docker не знайдено. Встановіть і запустіть Docker Desktop: https://www.docker.com/products/docker-desktop/ & pause & exit /b 1)
docker info >nul 2>nul || (echo Docker Desktop не запущений. Запустіть його, дочекайтесь зеленого статусу і спробуйте ще раз. & pause & exit /b 1)
if exist .env goto haveenv
echo Створюю .env з випадковими паролями...
powershell -NoProfile -Command "$r={-join ((48..57)+(97..122) | Get-Random -Count 24 | %%{[char]$_})}; (Get-Content .env.example -Encoding UTF8) -replace '^POSTGRES_PASSWORD=.*',('POSTGRES_PASSWORD='+(& $r)) -replace '^SECRET_KEY=.*',('SECRET_KEY='+(& $r)+(& $r)) -replace '^ADMIN_PASSWORD=.*',('ADMIN_PASSWORD='+(& $r).Substring(0,12)) -replace '^DNS_UPSTREAM=.*','DNS_UPSTREAM=tls' | Set-Content .env -Encoding UTF8"
:haveenv
rem Docker Desktop не витримує власної DNS-рекурсії (тисячі UDP-з'єднань) - DNS-over-TLS
findstr /b "DNS_UPSTREAM=" .env >nul || (echo.& echo DNS_UPSTREAM=tls)>>.env
if not exist data mkdir data
if not exist backups mkdir backups
docker compose up -d --build || (echo Помилка запуску. Якщо «port is already allocated» — поставте в .env HTTP_PORT=8080 і запустіть ще раз. & pause & exit /b 1)
for /f "tokens=2 delims==" %%a in ('findstr /b "HTTP_PORT=" .env') do set PORT=%%a
if "%PORT%"=="" set PORT=80
echo.
echo Готово! Панель: http://localhost:%PORT%
findstr /b "ADMIN_USERNAME= ADMIN_PASSWORD=" .env
echo (логін і пароль — рядки вище, вони збережені у файлі .env)
start http://localhost:%PORT%
pause
