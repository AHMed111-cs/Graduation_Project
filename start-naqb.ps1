# NAQB - full local start (Windows). Put this file in the project root ("Graduation Project") and run:
#   powershell -ExecutionPolicy Bypass -File .\start-naqb.ps1
# Needs: Docker Desktop running, Node.js 20+.
$ErrorActionPreference = 'Stop'
Set-Location -Path $PSScriptRoot

function Step($m) { Write-Host "`n==> $m" -ForegroundColor Cyan }

Step 'Checking Docker'
docker info *> $null
if ($LASTEXITCODE -ne 0) { Write-Host 'Docker Desktop is not running. Start it and run this script again.' -ForegroundColor Red; exit 1 }

Step 'Starting Supabase (API :55321, Studio :55323)'
npx --yes supabase start
if ($LASTEXITCODE -ne 0) { Write-Host 'supabase start failed (see above).' -ForegroundColor Red; exit 1 }

Step 'Starting the lab targets (Juice Shop, vsftpd, Samba on the internal naqb-lab network)'
docker compose -f lab/docker-compose.yml up -d

Step 'Installing packages and building @naqb/shared'
if (-not (Test-Path node_modules)) { npm install }
npm run build:shared

Step 'Starting the worker (new window)'
Start-Process powershell -ArgumentList '-NoExit', '-Command', "Set-Location '$PSScriptRoot'; `$host.UI.RawUI.WindowTitle='NAQB worker'; node --env-file=.env apps/worker/src/index.js"

Step 'Starting the web app (new window)'
Start-Process powershell -ArgumentList '-NoExit', '-Command', "Set-Location '$PSScriptRoot'; `$host.UI.RawUI.WindowTitle='NAQB web'; npm run web"

Start-Sleep -Seconds 6
Start-Process 'http://localhost:5173'

Write-Host "`nNAQB is up:" -ForegroundColor Green
Write-Host '  App ............ http://localhost:5173'
Write-Host '  Supabase Studio  http://127.0.0.1:55323'
Write-Host '  Juice Shop ..... http://127.0.0.1:3001  (scan it as 10.10.0.5:3000 from the app)'
Write-Host "`nTo stop: close the two windows, then:  npx supabase stop ; docker compose -f lab/docker-compose.yml down"
