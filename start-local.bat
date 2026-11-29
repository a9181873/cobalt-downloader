@echo off
chcp 65001 >nul
title Cobalt 自用媒體下載器 (一鍵啟動器)
echo ====================================================
echo   正在檢查並啟動 Cobalt 自用媒體下載器...
echo ====================================================

netstat -ano | findstr ":3000 " | findstr "LISTENING" >nul
if %errorlevel%==0 (
    echo [狀態] Cobalt 伺服器已經在背景執行中！正在為您開啟網頁介面...
    start "" "http://localhost:3000"
    exit /b 0
)

set FILE_RETENTION_DAYS=7
start "" "http://localhost:3000"
node "%~dp0server.js"
pause
