<#
.SYNOPSIS
Generates a user's private key on the CA token and installs its CA-issued certificate.
.EXAMPLE
.\new-token-certificate.ps1 -Alias julia -IssuerAlias root-ca -Profile Email -Identity julias@cdac.in -CommonName Julia
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidatePattern('\A[a-zA-Z][a-zA-Z0-9_-]{0,47}\z')][string]$Alias,
    [Parameter(Mandatory)][ValidateSet('Pdf', 'Email', 'Server', 'Client')][string]$Profile,
    [Parameter(Mandatory)][string]$Identity,
    [Parameter(Mandatory)][string]$CommonName,
    [ValidatePattern('\A[a-zA-Z][a-zA-Z0-9_-]{0,47}\z')][string]$IssuerAlias = 'root-ca',
    [ValidatePattern('\A[a-zA-Z][a-zA-Z0-9_-]{0,47}\z')][string]$Name = $Alias,
    [ValidateRange(1, 3650)][int]$Days = 365,
    [ValidateSet(2048, 3072, 4096)][int]$KeySize = 2048,
    [string]$ModulePath = "$env:WINDIR\System32\aetpkss1.dll",
    [ValidateRange(0, 1000)][int]$SlotIndex = 0,
    [string]$OutputDirectory,
    [switch]$UseExistingKey
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
Import-Module (Join-Path $PSScriptRoot 'TokenTools.psm1') -Force
if ($Alias -ieq $IssuerAlias) { throw '-Alias must differ from -IssuerAlias. Choose a separate user key entry.' }
if (-not (Test-Path -LiteralPath $ModulePath -PathType Leaf)) { throw "PKCS#11 driver not found: $ModulePath" }
$ModulePath = (Resolve-Path -LiteralPath $ModulePath).Path
$generationArguments = @(Get-TokenKeyArguments -CommonName $CommonName -Alias $Alias -KeySize $KeySize)
if ([string]::IsNullOrWhiteSpace($OutputDirectory)) { $OutputDirectory = Join-Path $PSScriptRoot 'output\issued' }
$OutputDirectory = [IO.Path]::GetFullPath($OutputDirectory)
[IO.Directory]::CreateDirectory($OutputDirectory) | Out-Null
$csrPath = Join-Path $OutputDirectory "$Name.csr"
$pemPath = Join-Path $OutputDirectory "$Name.pem"
$derPath = Join-Path $OutputDirectory "$Name.cer"
$chainPath = Join-Path $OutputDirectory "$Name-chain.pem"
foreach ($outputPath in @($csrPath, $pemPath, $derPath, $chainPath)) {
    if (Test-Path -LiteralPath $outputPath) { throw "Output already exists: $outputPath. Choose a new -Name." }
}
# Validate the identity and common name before any token access.
$issuanceArguments = @(Get-IssuedCertificateArguments -RequestPath $csrPath -Alias $IssuerAlias -Profile $Profile -Identity $Identity -CommonName $CommonName -Days $Days)
$javaPath = (Get-Command java -ErrorAction Stop).Source
$keytoolPath = Join-Path (Split-Path $javaPath) 'keytool.exe'
if (-not (Test-Path -LiteralPath $keytoolPath)) { throw 'Use a full JDK 17+ containing java.exe and keytool.exe.' }
$checker = Join-Path $PSScriptRoot 'TokenCheck.java'
$temporaryId = [Guid]::NewGuid().ToString('N')
$configPath = Join-Path ([IO.Path]::GetTempPath()) "token-user-$temporaryId.cfg"
$rootPath = Join-Path ([IO.Path]::GetTempPath()) "token-user-$temporaryId-root.pem"
$issuedPath = Join-Path ([IO.Path]::GetTempPath()) "token-user-$temporaryId-issued.cer"
$pinVariable = 'TOKEN_USER_PIN_' + $temporaryId
$securePin = $null
$pinValue = $null
$pinPointer = [IntPtr]::Zero
$generationAttempted = $false

function Invoke-TokenKeytool {
    param([string[]]$Arguments, [string]$FailureMessage)
    & $keytoolPath @Arguments @storeArguments
    if ($LASTEXITCODE -ne 0) { throw "$FailureMessage No automatic retry was made." }
}

try {
    # Generation attributes use the USER alias, independently of the issuer alias.
    Write-TokenProviderConfig -Path $configPath -ModulePath $ModulePath -Alias $Alias -SlotIndex $SlotIndex
    & $javaPath '--enable-native-access=jdk.crypto.cryptoki' $checker 'probe' $configPath ([string]$KeySize)
    if ($LASTEXITCODE -ne 0) { throw 'Token/provider check failed. No PIN was tried.' }
    Write-Host "User token alias: $Alias; issuer: $IssuerAlias; profile: $Profile; identity: $Identity"
    Write-Host "Both entries use the same token at slot list index $SlotIndex."
    $securePin = Read-Host 'Token USER PIN' -AsSecureString
    if ($securePin.Length -eq 0) { throw 'PIN cannot be empty.' }
    $pinPointer = [Runtime.InteropServices.Marshal]::SecureStringToGlobalAllocUnicode($securePin)
    $pinValue = [Runtime.InteropServices.Marshal]::PtrToStringUni($pinPointer)
    [Environment]::SetEnvironmentVariable($pinVariable, $pinValue, 'Process')
    $storeArguments = @(
        '-J--enable-native-access=jdk.crypto.cryptoki',
        '-storetype', 'PKCS11', '-keystore', 'NONE',
        '-addprovider', 'SunPKCS11', '-providerarg', $configPath,
        '-providername', 'SunPKCS11-TokenTest', '-storepass:env', $pinVariable
    )

    # Reject invalid/missing issuers and existing user aliases before creating a key.
    Invoke-TokenKeytool -Arguments @('-exportcert', '-alias', $IssuerAlias, '-rfc', '-file', $rootPath) -FailureMessage 'Cannot read the issuer certificate. Check the alias and PIN.'
    & $javaPath $checker 'check-issuer' $rootPath ([string]$Days)
    if ($LASTEXITCODE -ne 0) { throw 'Issuer is not a valid root CA or requested validity is too long. No user key was generated.' }
    $entryCheck = if ($UseExistingKey) { 'require-token-key' } else { 'require-new-alias' }
    & $javaPath '--enable-native-access=jdk.crypto.cryptoki' $checker $entryCheck $configPath $Alias $pinVariable
    if ($LASTEXITCODE -ne 0) { throw 'User token entry check failed. No key was generated or replaced.' }

    if (-not $UseExistingKey) {
        $generationAttempted = $true
        Invoke-TokenKeytool -Arguments $generationArguments -FailureMessage 'Token key generation failed; a partial object may remain. Inspect the token manager before retrying.'
    }
    Invoke-TokenKeytool -Arguments @('-certreq', '-alias', $Alias, '-sigalg', 'SHA256withRSA', '-file', $csrPath) -FailureMessage 'CSR generation failed.'
    Invoke-TokenKeytool -Arguments ($issuanceArguments + @('-outfile', $issuedPath)) -FailureMessage 'CSR signing failed.'
    & $javaPath $checker 'verify-issued' $issuedPath $rootPath $Profile $Identity ($CommonName.Trim())
    if ($LASTEXITCODE -ne 0) { throw 'Issued certificate verification failed. The CA reply was not installed.' }

    # Preserve the verified public reply for recovery if installation fails.
    $base64 = [Convert]::ToBase64String([IO.File]::ReadAllBytes($issuedPath), [Base64FormattingOptions]::InsertLineBreaks)
    $pem = "-----BEGIN CERTIFICATE-----`r`n$base64`r`n-----END CERTIFICATE-----`r`n"
    [IO.File]::Copy($issuedPath, $derPath, $false)
    [IO.File]::WriteAllText($pemPath, $pem, [Text.Encoding]::ASCII)
    [IO.File]::WriteAllText($chainPath, $pem + [IO.File]::ReadAllText($rootPath), [Text.Encoding]::ASCII)

    # Replaces this user's placeholder certificate; the private key stays on-token.
    Invoke-TokenKeytool -Arguments @('-importcert', '-alias', $Alias, '-file', $chainPath, '-noprompt') -FailureMessage 'Certificate installation failed. The verified public reply is saved in the output directory.'
    & $javaPath '--enable-native-access=jdk.crypto.cryptoki' $checker 'verify-token-entry' $configPath $Alias $pinVariable $derPath
    if ($LASTEXITCODE -ne 0) { throw 'Could not verify the installed certificate and matching token private key.' }
    Write-Host "Done. Certificate installed on token under alias: $Alias"
    Write-Host 'The private key was not exported. Public copies:'
    Write-Host $pemPath
    Write-Host $derPath
    Write-Host $chainPath
} catch {
    if ($generationAttempted -or $UseExistingKey) {
        Write-Warning "The token may contain user entry '$Alias'. No key was deleted. Inspect it before retrying; use -UseExistingKey with a fresh -Name to reuse an existing complete key entry."
    }
    throw
} finally {
    [Environment]::SetEnvironmentVariable($pinVariable, $null, 'Process')
    $pinValue = $null
    if ($pinPointer -ne [IntPtr]::Zero) { [Runtime.InteropServices.Marshal]::ZeroFreeGlobalAllocUnicode($pinPointer) }
    if ($null -ne $securePin) { $securePin.Dispose() }
    foreach ($temporaryPath in @($configPath, $rootPath, $issuedPath)) {
        if (Test-Path -LiteralPath $temporaryPath) { Remove-Item -LiteralPath $temporaryPath -Force }
    }
}
