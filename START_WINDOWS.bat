@echo off
setlocal
cd /d "%~dp0"
echo.
echo =====================================================
echo  CSCC v6.1 - LOCAL SECURITY COMMAND CENTER
 echo =====================================================
echo.
where node >nul 2>&1
if errorlevel 1 (
  echo Node.js was not found. Install Node.js 22.13 or newer.
  pause
  exit /b 1
)
node -v
if exist ".env" (
  echo Email configuration file found. Loading .env locally...
  node --env-file=.env server.mjs
) else (
  echo.
  echo No .env file found. Email verification and admin alerts are disabled.
  echo Copy .env.example to .env and enter YOUR SMTP details.
  echo Existing accounts may use password login. Set up SMTP before inviting users.
  echo.
  node server.mjs
)
if errorlevel 1 (
  echo.
  echo Server stopped unexpectedly. Review the error above.
  pause
)
