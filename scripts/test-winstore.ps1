# Seeds certificates into the Windows certificate stores of the CI runner
# and checks what `rewrap windows` reports for each: key algorithm and
# size, SHA-1 signatures, expiry, private key provider, export policy.
# Also reads the AD CS template fixture. Removes the certificates after.
#   pwsh scripts/test-winstore.ps1 -Rewrap .\rewrap.exe
param([Parameter(Mandatory = $true)][string]$Rewrap)
$ErrorActionPreference = 'Stop'
$Rewrap = (Resolve-Path $Rewrap).Path
$work = New-Item -ItemType Directory -Path (Join-Path $env:RUNNER_TEMP "winstore-test-$(Get-Random)")
$tag = "rewrap-ci-$(Get-Random)"
$created = @()

function New-TestCert([hashtable]$p) {
  $c = New-SelfSignedCertificate @p
  $script:created += $c
  return $c
}

try {
  $rsa1024 = New-TestCert @{ Subject = "CN=$tag-rsa1024"; CertStoreLocation = 'Cert:\CurrentUser\My'; KeyAlgorithm = 'RSA'; KeyLength = 1024
    HashAlgorithm = 'SHA1'; KeyExportPolicy = 'Exportable'; Provider = 'Microsoft Software Key Storage Provider' }
  $ecdsa = New-TestCert @{ Subject = "CN=$tag-ecdsa"; CertStoreLocation = 'Cert:\CurrentUser\My'; KeyAlgorithm = 'ECDSA_nistP256'
    KeyExportPolicy = 'NonExportable'; Provider = 'Microsoft Software Key Storage Provider' }
  $csp = New-TestCert @{ Subject = "CN=$tag-csp"; CertStoreLocation = 'Cert:\CurrentUser\My'; KeyLength = 2048
    Provider = 'Microsoft Enhanced RSA and AES Cryptographic Provider'; KeySpec = 'KeyExchange' }
  $expired = New-TestCert @{ Subject = "CN=$tag-expired"; CertStoreLocation = 'Cert:\CurrentUser\My'; KeyLength = 2048
    NotBefore = (Get-Date).AddDays(-30); NotAfter = (Get-Date).AddDays(-1) }
  $machine = New-TestCert @{ Subject = "CN=$tag-machine"; CertStoreLocation = 'Cert:\LocalMachine\My'; KeyLength = 3072
    KeyExportPolicy = 'NonExportable' }

  $out = Join-Path $work 'stores.json'
  & $Rewrap windows --store 'CurrentUser\My' --store 'LocalMachine\My' --format json -o $out
  if ($LASTEXITCODE -ne 0) { throw "rewrap windows exited $LASTEXITCODE" }
  $res = Get-Content $out -Raw | ConvertFrom-Json
  $by = @{}
  foreach ($f in $res.findings) { if ($f.labels.thumbprint) { $by[$f.labels.thumbprint] = $f } }

  function Check($cert, [string]$what, [scriptblock]$ok) {
    $f = $by[$cert.Thumbprint]
    if (-not $f) { throw "$what ($($cert.Thumbprint)) not reported" }
    if (-not (& $ok $f)) { throw "$what reported wrongly: $($f | ConvertTo-Json -Depth 5)" }
    Write-Host "ok: $what"
  }
  function Has($f, [string]$name) { return @($f.algorithms | Where-Object { $_.name -like $name }).Count -gt 0 }

  Check $rsa1024 'RSA-1024, SHA-1, exportable' { param($f)
    (Has $f 'RSA-1024*') -and (Has $f 'SHA-1*') -and $f.labels.key_exportable -eq 'yes' -and $f.labels.private_key -eq 'yes' -and
    $f.labels.store -eq 'CurrentUser\My' -and $f.risk -eq 'critical' -and $f.location -like 'winstore://*/CurrentUser/My/*' }
  Check $ecdsa 'ECDSA P-256, not exportable' { param($f)
    (Has $f 'ECDSA*') -and $f.labels.key_exportable -eq 'no' -and $f.detail -notlike '*exportable*' -and $f.quantum_vulnerable }
  Check $csp 'legacy CryptoAPI provider' { param($f)
    $f.labels.key_provider -like '*Cryptographic Provider*' -and $f.detail -like '*legacy CryptoAPI provider*' }
  Check $expired 'expired' { param($f) $f.detail -like '*xpired*' }
  Check $machine 'machine store, RSA-3072' { param($f)
    (Has $f 'RSA-3072*') -and $f.labels.store -eq 'LocalMachine\My' -and $f.labels.key_exportable -eq 'no' }

  # Templates from an ldifde export, without reading stores.
  $tout = Join-Path $work 'templates.json'
  & $Rewrap windows --no-stores --templates pkg\winstore\testdata\templates.ldf --format json -o $tout
  if ($LASTEXITCODE -ne 0) { throw "rewrap windows --templates exited $LASTEXITCODE" }
  $t = Get-Content $tout -Raw | ConvertFrom-Json
  if (@($t.findings).Count -ne 6) { throw "expected 6 templates, got $(@($t.findings).Count)" }
  if (-not (@($t.findings | Where-Object { $_.labels.enrollee_supplies_subject -eq 'yes' }).Count -eq 1)) { throw 'ESC1 template not flagged exactly once' }
  Write-Host 'ok: AD CS templates'

  # A store that does not exist is reported, not fatal.
  & $Rewrap windows --store 'CurrentUser\NoSuchStore' --store 'CurrentUser\My' --format json -o (Join-Path $work 'partial.json')
  $p = Get-Content (Join-Path $work 'partial.json') -Raw | ConvertFrom-Json
  if ($p.summary.errors -lt 1 -or @($p.findings).Count -lt 4) { throw "missing store: errors $($p.summary.errors), findings $(@($p.findings).Count)" }
  Write-Host 'ok: missing store reported'
} finally {
  foreach ($c in $created) { Remove-Item -Path ("Cert:\" + $c.PSParentPath.Split('::')[-1] + '\' + $c.Thumbprint) -DeleteKey -ErrorAction SilentlyContinue }
}
Write-Host 'Windows certificate store test passed'
