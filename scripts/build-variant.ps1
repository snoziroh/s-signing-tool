# Build one documented packaging variant and verify what it ships.
#
#   usb-first      - product build with workers and extractor, without vendor DLLs.
#   compatibility  - bundles the FPT PKCS#11 module
#                    from vendor/fpt-ca only when the local file matches the
#                    recorded hash and the operator may redistribute it.
#   native-only    - the diagnostic build. No vendor resources at all, distinct
#                    product name/identifier, updater disabled, native-only
#                    provider policy compiled in.
#
# Usage (from the repository root):
#   pwsh -File scripts/build-variant.ps1 -Variant native-only
#   pwsh -File scripts/build-variant.ps1 -Variant compatibility
[CmdletBinding()]
param(
  [ValidateSet('usb-first', 'compatibility', 'native-only')]
  [string]$Variant = 'usb-first',
  [switch]$SkipFrontend,
  [switch]$SkipBundle
)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$app = Join-Path $root 'app'
$started = Get-Date
$vendorDll = Join-Path $root 'vendor/fpt-ca/fptca_v4.dll'
$provenance = Join-Path $root 'vendor/fpt-ca/PROVENANCE.md'
$expectedVendorHash = 'd5fbf36d2a586fbcd2df69c10183f9e15c82801cc5ced5d8f35e017f7579188e'
$sevenZipDir = Join-Path $root 'packaging/7zip'
$workerStage = Join-Path $root 'packaging/token-worker'
$sevenZipFiles = @{
  '7z.exe' = '94205cfc054dd3bbeb978905bc619a65b3f04e9e73bb2717841110b6f46d962e'
  '7z.dll' = '78bf6b668d75801e3aa180b4ccb16e6d8395fba80dec8a065055bb6f8dfabb82'
  'License.txt' = '519ac0a4bded9c18ea02e0afb71f663d8c47373bd9facd3ac96a79f51d77765d'
}

function Get-Sha256([string]$Path) {
  (Get-FileHash -Algorithm SHA256 -LiteralPath $Path).Hash.ToLowerInvariant()
}

function Assert-SevenZip {
  foreach ($name in $sevenZipFiles.Keys) {
    $path = Join-Path $sevenZipDir $name
    if (-not (Test-Path -LiteralPath $path)) {
      throw "Bundled extractor is missing: $path"
    }
    $actual = Get-Sha256 $path
    if ($actual -ne $sevenZipFiles[$name]) {
      throw "Bundled extractor hash mismatch for ${name}: $actual"
    }
  }
  $sourceOffer = Join-Path $sevenZipDir 'SOURCE-OFFER.md'
  if (-not (Test-Path -LiteralPath $sourceOffer)) {
    throw "Bundled extractor source offer is missing: $sourceOffer"
  }
  Write-Host "Bundled 7-Zip verified (app-local, licence and source offer present)."
}

function Prepare-TokenWorkers {
  New-Item -ItemType Directory -Force -Path $workerStage | Out-Null
  Invoke-Native { cargo build --release --bin digicore-token-worker } 'x64 token worker build'
  $x64 = Join-Path $root 'target/release/digicore-token-worker.exe'
  if (-not (Test-Path -LiteralPath $x64)) {
    throw "x64 token worker was not produced: $x64"
  }
  Copy-Item -LiteralPath $x64 -Destination (Join-Path $workerStage 'digicore-token-worker.exe') -Force

  $x86Manifest = Join-Path $root 'src/token/worker/Cargo.toml'
  Invoke-Native { cargo build --release --target i686-pc-windows-msvc --manifest-path $x86Manifest } 'x86 token worker build'
  $x86 = Join-Path $root 'src/token/worker/target/i686-pc-windows-msvc/release/digicore-signing-tool-token-worker.exe'
  if (-not (Test-Path -LiteralPath $x86)) {
    throw "x86 token worker was not produced: $x86"
  }
  Copy-Item -LiteralPath $x86 -Destination (Join-Path $workerStage 'digicore-signing-tool-token-x86.exe') -Force
  Write-Host "Token workers staged in $workerStage"
}

# Native programs write progress to stderr; with ErrorActionPreference=Stop,
# PowerShell would turn that into a terminating error before the exit code is read.
function Invoke-Native {
  param([scriptblock]$Command, [string]$What)
  $previous = $ErrorActionPreference
  $ErrorActionPreference = 'Continue'
  try { & $Command } finally { $ErrorActionPreference = $previous }
  if ($LASTEXITCODE -ne 0) { throw "$What failed (exit $LASTEXITCODE)" }
}

function Invoke-Build {
  param([string[]]$TauriArgs)
  Push-Location $app
  try {
    if (-not $SkipFrontend) {
      Invoke-Native { pnpm build } 'frontend build'
    }
    $arguments = @('exec', 'tauri', 'build') + $TauriArgs
    Invoke-Native { pnpm @arguments } "tauri build (pnpm $($arguments -join ' '))"
  } finally {
    Pop-Location
  }
}

function Assert-Config([string]$Config, [string]$ExpectedIdentifier) {
  $json = Get-Content -LiteralPath $Config -Raw | ConvertFrom-Json
  if ($json.identifier -ne $ExpectedIdentifier) {
    throw "variant identity mismatch: $Config has identifier '$($json.identifier)', expected '$ExpectedIdentifier'"
  }
  $resources = $json.bundle.resources
  if ($null -ne $resources -and @($resources.PSObject.Properties).Count -gt 0) {
    throw "native-only config must not declare bundle resources: $Config"
  }
}

function Find-Installer {
  $bundle = Join-Path $app 'src-tauri/target/release/bundle/nsis'
  if (-not (Test-Path -LiteralPath $bundle)) { return @() }
  # Other variants may have left installers here; only this run's output counts.
  @(Get-ChildItem -LiteralPath $bundle -Filter '*.exe' -File -ErrorAction SilentlyContinue |
      Where-Object { $_.LastWriteTime -ge $started })
}

function Find-NsisScript {
  $release = Join-Path $app 'src-tauri/target/release'
  if (-not (Test-Path -LiteralPath $release)) { return @() }
  @(Get-ChildItem -LiteralPath $release -Recurse -Filter 'installer.nsi' -File -ErrorAction SilentlyContinue)
}

function Assert-InstallerContents([string]$Variant) {
  $scripts = Find-NsisScript
  if (-not $scripts) {
    Write-Warning 'installer.nsi was not found; resource verification relies on the config check only.'
    return
  }
  $resourceMatches = @(Select-String -Path $scripts.FullName -Pattern 'pkcs11|fptca|7-Zip|token-worker' -ErrorAction SilentlyContinue)
  if ($Variant -eq 'native-only' -and $resourceMatches.Count -gt 0) {
    throw "native-only installer references vendor middleware or workers: $($resourceMatches[0].Line)"
  }
  if ($Variant -eq 'usb-first' -and ($resourceMatches | Where-Object { $_.Line -match 'fptca|pkcs11' })) {
    throw 'usb-first installer must not contain a bundled vendor PKCS#11 module.'
  }
  if ($Variant -eq 'compatibility' -or $Variant -eq 'usb-first') {
    $requiredResources = @('7-Zip', 'token-worker')
    if ($Variant -eq 'compatibility') { $requiredResources += 'pkcs11' }
    foreach ($required in $requiredResources) {
      if (-not ($resourceMatches | Where-Object { $_.Line -match [regex]::Escape($required) })) {
        throw "$Variant installer does not reference the required resource '$required'."
      }
    }
  }
}

if ($Variant -eq 'usb-first') {
  Assert-SevenZip
  Prepare-TokenWorkers
  $config = Join-Path $root 'packaging/variants/usb-first.conf.json'
  $tauriArgs = @('--config', $config, '--bundles', 'nsis')
  if ($SkipBundle) { $tauriArgs = @('--config', $config, '--no-bundle') }
  Invoke-Build $tauriArgs
} elseif ($Variant -eq 'compatibility') {
  if (-not (Test-Path -LiteralPath $vendorDll)) {
    throw "The compatibility build needs $vendorDll. Place the vendor module there only if its licence permits redistribution; otherwise ship the base build and let users install the vendor middleware themselves."
  }
  $actual = Get-Sha256 $vendorDll
  if ($actual -ne $expectedVendorHash) {
    throw "vendor module hash mismatch: $actual (PROVENANCE: $expectedVendorHash)"
  }
  $provenanceText = Get-Content -LiteralPath $provenance -Raw
  if ($provenanceText -notmatch [regex]::Escape($expectedVendorHash)) {
    throw 'PROVENANCE.md does not record the bundled vendor hash'
  }
  Assert-SevenZip
  Prepare-TokenWorkers
  $config = Join-Path $root 'packaging/variants/compatibility-vendor.conf.json'
  Write-Host "Building compatibility variant with $vendorDll ($actual)"
  $tauriArgs = @('--config', $config, '--bundles', 'nsis')
  if ($SkipBundle) { $tauriArgs = @('--config', $config, '--no-bundle') }
  Invoke-Build $tauriArgs
} else {
  $config = Join-Path $root 'packaging/variants/native-only.conf.json'
  Assert-Config -Config $config -ExpectedIdentifier 'vn.digicore.signingtool.native'
  $base = Get-Content -LiteralPath (Join-Path $app 'src-tauri/tauri.conf.json') -Raw | ConvertFrom-Json
  if ($null -ne $base.bundle.resources -and @($base.bundle.resources.PSObject.Properties).Count -gt 0) {
    throw 'tauri.conf.json declares bundle resources; the native-only variant would inherit them'
  }
  Write-Host 'Building native-only diagnostic variant (no vendor resources, updater disabled)'
  $tauriArgs = @('--config', $config, '--features', 'native-only', '--bundles', 'nsis')
  if ($SkipBundle) { $tauriArgs = @('--config', $config, '--features', 'native-only', '--no-bundle') }
  Invoke-Build $tauriArgs
}

Assert-InstallerContents $Variant
if ($SkipBundle) {
  Write-Host "Build completed without bundling (-SkipBundle); installer checks skipped."
  exit 0
}
$installers = Find-Installer
if (-not $installers) {
  throw "no NSIS installer was produced under app/src-tauri/target/release/bundle/nsis"
}
foreach ($installer in $installers) {
  $signature = Get-AuthenticodeSignature -LiteralPath $installer.FullName
  $hash = Get-Sha256 $installer.FullName
  Write-Host ("INSTALLER {0}`n  sha256={1}`n  signature={2}" -f $installer.FullName, $hash, $signature.Status)
  if ($signature.Status -ne 'Valid') {
    Write-Warning 'Installer is not Authenticode-signed; do not publish it as a release artifact.'
  }
}
$exe = Join-Path $app 'src-tauri/target/release'
$pkcs11 = Join-Path $exe 'pkcs11'
if ($Variant -eq 'native-only' -and (Test-Path -LiteralPath $pkcs11)) {
  $stamp = (Get-Item -LiteralPath $pkcs11).LastWriteTime
  if ($stamp -ge $started) {
    throw "native-only output created a pkcs11 resource directory: $pkcs11 ($stamp)"
  }
  Write-Warning "stale pkcs11 directory from an earlier compatibility build (not produced by this run): $pkcs11 ($stamp)"
}
Write-Host "Variant $Variant verified."
