@echo off
chcp 65001 >nul
title 停止 Cobalt 本機伺服器
echo 正在關閉佔用 Port 3000 的 Cobalt 本機伺服器...
for /f "tokens=5" %%a in ('netstat -ano ^| findstr ":3000 " ^| findstr "LISTENING"') do (
    taskkill /F /PID %%a >nul 2>&1
)
echo 已停止 Cobalt 本機伺服器。
timeout /t 2 >nul
