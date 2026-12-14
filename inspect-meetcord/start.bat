@echo off
chcp 65001 >nul
setlocal
cd /d "%~dp0"
title Meetcord Server

echo ========================================
echo             MEETCORD
echo ========================================
echo.

where node >nul 2>nul
if errorlevel 1 (
  echo [ERROR] Node.js نصب نیست.
  echo از سایت رسمی Node.js نسخه LTS را نصب کن و بعد این فایل را دوباره اجرا کن:
  echo https://nodejs.org/
  echo.
  pause
  exit /b 1
)

where npm >nul 2>nul
if errorlevel 1 (
  echo [ERROR] دستور npm پیدا نشد. Node.js LTS را دوباره نصب کن.
  pause
  exit /b 1
)

echo [1/2] بررسی و نصب وابستگی‌های Meetcord...
call npm install --no-audit --no-fund
if errorlevel 1 (
  echo.
  echo [ERROR] نصب وابستگی‌ها ناموفق بود.
  echo اتصال اینترنت و نصب بودن Node.js LTS را بررسی کن.
  echo اگر خطا مربوط به better-sqlite3 یا node-gyp بود، متن خطا را ارسال کن.
  pause
  exit /b 1
)

echo.
echo [2/2] اجرای سرور Meetcord...
echo وقتی پیام Meetcord running ظاهر شد، مرورگر را باز کن:
echo http://localhost:3000
echo برای توقف سرور Ctrl+C را بزن.
echo.
call npm start
if errorlevel 1 (
  echo.
  echo [ERROR] سرور متوقف شد. متن خطای بالاتر را برای پشتیبانی بفرست.
)
echo.
pause
