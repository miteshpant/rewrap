# Installs the MSI on a clean Windows machine (the CI runner), enrolls the
# agent, starts the RewrapAgent service and checks that it completes a scan
# job against a real server; checks the token is readable only by SYSTEM and
# Administrators; then uninstalls and checks the service is gone.
#   pwsh scripts/test-msi.ps1 -Msi dist\rewrap_0.0.0-ci_windows_amd64.msi
param([Parameter(Mandatory = $true)][string]$Msi)
$ErrorActionPreference = 'Stop'
$Msi = (Resolve-Path $Msi).Path
$work = New-Item -ItemType Directory -Path (Join-Path $env:RUNNER_TEMP "msi-test-$(Get-Random)")
$dir = 'C:\Program Files\Rewrap'
$data = 'C:\ProgramData\Rewrap'
$port = 18091
$admin = 'msi-test-admin-token'
$url = "http://127.0.0.1:$port"
$headers = @{ Authorization = "Bearer $admin" }

function Wait-Until([scriptblock]$cond, [string]$what, [int]$seconds = 60) {
  for ($i = 0; $i -lt $seconds; $i++) { if (& $cond) { return }; Start-Sleep 1 }
  throw "timed out: $what"
}

$p = Start-Process msiexec.exe -ArgumentList '/i', "`"$Msi`"", '/qn', '/l*v', "`"$work\install.log`"" -Wait -PassThru
if ($p.ExitCode -ne 0) { Get-Content "$work\install.log" -Tail 60; throw "msiexec /i exited $($p.ExitCode)" }
& "$dir\rewrap.exe" version
$svc = Get-Service RewrapAgent
if ($svc.StartType -ne 'Manual') { throw "service start type $($svc.StartType), want Manual before enrollment" }
Write-Host 'MSI installed; RewrapAgent service registered'

$env:REWRAP_ADMIN_TOKEN = $admin
$server = Start-Process "$dir\rewrap-server.exe" -ArgumentList '--addr', "127.0.0.1:$port", '--db', "$work\server.db" -PassThru -NoNewWindow
try {
  Wait-Until { try { (Invoke-WebRequest "$url/healthz" -UseBasicParsing).StatusCode -eq 200 } catch { $false } } 'server'
  & "$dir\rewrap.exe" demo "$work\demo" | Out-Null
  $source = "$work\demo\data"
  $agent = Invoke-RestMethod -Method Post "$url/api/v1/agents" -Headers $headers -ContentType 'application/json' -Body '{"name":"windows"}'
  $env:REWRAP_AGENT_TOKEN = $agent.token
  & "$dir\rewrap-agent.exe" enroll --server $url --source $source
  if ($LASTEXITCODE -ne 0) { throw "enroll exited $LASTEXITCODE" }
  Remove-Item Env:REWRAP_AGENT_TOKEN

  $acl = (Get-Acl "$data\agent-token").Access | ForEach-Object { $_.IdentityReference.Value }
  $bad = $acl | Where-Object { $_ -notmatch 'SYSTEM|Administrators' }
  if ($bad) { throw "agent-token is readable by: $($bad -join ', ')" }
  Write-Host 'token readable only by SYSTEM and Administrators'

  Set-Service RewrapAgent -StartupType Automatic
  Start-Service RewrapAgent
  Wait-Until { (Invoke-RestMethod "$url/api/v1/agents" -Headers $headers | Where-Object { $_.name -eq 'windows' -and $_.online }) } 'agent online'
  $job = @{ kind = 'scan'; agent_id = $agent.id; location = $source } | ConvertTo-Json
  Invoke-RestMethod -Method Post "$url/api/v1/jobs" -Headers $headers -ContentType 'application/json' -Body $job | Out-Null
  try {
    Wait-Until { (Invoke-RestMethod "$url/api/v1/jobs" -Headers $headers | Where-Object { $_.agent_id -eq $agent.id }).status -eq 'done' } 'scan job'
  } catch {
    Get-Content "$data\agent.log" -Tail 40 -ErrorAction SilentlyContinue
    throw
  }
  Write-Host 'Windows service completed a scan job'
} finally {
  Stop-Process -Id $server.Id -Force -ErrorAction SilentlyContinue
}

$p = Start-Process msiexec.exe -ArgumentList '/x', "`"$Msi`"", '/qn' -Wait -PassThru
if ($p.ExitCode -ne 0) { throw "msiexec /x exited $($p.ExitCode)" }
if (Get-Service RewrapAgent -ErrorAction SilentlyContinue) { throw 'service still registered after uninstall' }
if (Test-Path "$dir\rewrap-agent.exe") { throw 'files left after uninstall' }
Write-Host 'uninstalled; service removed'
