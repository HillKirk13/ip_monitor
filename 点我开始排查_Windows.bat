@echo off
chcp 936 >nul
title 终端异常外联与木马快速排查工具

if /i "%~1"=="--elevated" goto :RUN_SCRIPT

net session >nul 2>&1
if %errorlevel% equ 0 goto :RUN_SCRIPT

echo 正在请求管理员权限以读取完整进程路径和签名（请在弹窗中点击“是”）...
set "SELF=%~f0"
powershell -NoProfile -Command "Start-Process -FilePath 'cmd.exe' -ArgumentList ('/c \"\"' + $env:SELF + '\" --elevated\"') -Verb RunAs" >nul 2>&1
if %errorlevel% equ 0 exit /b 0

echo [提示] 未能提升为管理员权限，将以当前普通用户权限继续排查...
:RUN_SCRIPT
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0ip_monitor.ps1"
echo.
echo 按任意键关闭此窗口...
pause >nul
