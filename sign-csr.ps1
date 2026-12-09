<#
.SYNOPSIS
Signs a CSR with the existing root CA private key on the token.
.EXAMPLE
.\sign-csr.ps1 -RequestPath .\person.csr -Profile Pdf -Identity person@example.com -CommonName 'Person One'
.EXAMPLE
.\sign-csr.ps1 -RequestPath .\person.csr -Profile Email -Identity person@example.com -CommonName 'Person One'
.EXAMPLE
.\sign-csr.ps1 -RequestPath .\server.csr -Profile Server -Identity app.example.com
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$RequestPath,
    [Parameter(Mandatory)][ValidateSet('Pdf', 'Email', 'Server', 'Client')][string]$Profile,
    [Parameter(Mandatory)][string]$Identity,
    [string]$CommonName,
    [ValidatePattern('\A[a-zA-Z][a-zA-Z0-9_-]{0,47}\z')][string]$Alias = 'root-ca',
    [ValidatePattern('\A[a-zA-Z][a-zA-Z0-9_-]{0,47}\z')]
    [string]$Name = ('issued-' + (Get-Date -Format 'yyyyMMdd-HHmmss') + '-' + [Guid]::NewGuid().ToString('N').Substring(0, 6)),
    [ValidateRange(1, 3650)][int]$Days = 365,
    [string]$ModulePath = "$env:WINDIR\System32\aetpkss1.dll",
    [ValidateRange(0, 1000)][int]$SlotIndex = 0,
    [string]$OutputDirectory
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
Import-Module (Join-Path $PSScriptRoot 'TokenTools.psm1') -Force
if (-not (Test-Path -LiteralPath $RequestPath -PathType Leaf)) { throw "CSR not found: $RequestPath" }
if (-not (Test-Path -LiteralPath $ModulePath -PathType Leaf)) { throw "PKCS#11 driver not found: $ModulePath" }
$RequestPath = (Resolve-Path -LiteralPath $RequestPath).Path
$ModulePath = (Resolve-Path -LiteralPath $ModulePath).Path
# Validate identity before accessing the token or requesting the PIN.
$issuanceParameters = @{ RequestPath = $RequestPath; Alias = $Alias; Profile = $Profile; Identity = $Identity; Days = $Days }
if ($PSBoundParameters.ContainsKey('CommonName')) { $issuanceParameters.CommonName = $CommonName }
$issuanceArguments = @(Get-IssuedCertificateArguments @issuanceParameters)
$javaPath = (Get-Command java -ErrorAction Stop).Source
$keytoolPath = Join-Path (Split-Path $javaPath) 'keytool.exe'
if (-not (Test-Path -LiteralPath $keytoolPath)) { throw 'Use a full JDK 17+ containing java.exe and keytool.exe.' }
$checker = Join-Path $PSScriptRoot 'TokenCheck.java'
if ([string]::IsNullOrWhiteSpace($OutputDirectory)) { $OutputDirectory = Join-Path $PSScriptRoot 'output\issued' }
$OutputDirectory = [IO.Path]::GetFullPath($OutputDirectory)
[IO.Directory]::CreateDirectory($OutputDirectory) | Out-Null
$pemPath = Join-Path $OutputDirectory "$Name.pem"
$derPath = Join-Path $OutputDirectory "$Name.cer"
$chainPath = Join-Path $OutputDirectory "$Name-chain.pem"
foreach ($outputPath in @($pemPath, $derPath, $chainPath)) {
    if (Test-Path -LiteralPath $outputPath) { throw "Output already exists: $outputPath. Choose a new -Name." }
}

$temporaryId = [Guid]::NewGuid().ToString('N')
$configPath = Join-Path ([IO.Path]::GetTempPath()) "token-ca-$temporaryId.cfg"
$rootPath = Join-Path ([IO.Path]::GetTempPath()) "token-ca-$temporaryId.pem"
$issuedPath = Join-Path ([IO.Path]::GetTempPath()) "token-ca-$temporaryId.cer"
$pinVariable = 'TOKEN_CA_PIN_' + $temporaryId
$securePin = $null
$pinValue = $null
$pinPointer = [IntPtr]::Zero
try {
    Write-TokenProviderConfig -Path $configPath -ModulePath $ModulePath -Alias $Alias -SlotIndex $SlotIndex
    Write-Host "Issuer token alias: $Alias; requested profile: $Profile; approved identity: $Identity"
    if ($PSBoundParameters.ContainsKey('CommonName')) { Write-Host "Subject common name: $($CommonName.Trim())" }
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
    # Read the issuer from the selected token; reject old CA=false test entries.
    & $keytoolPath '-exportcert' '-alias' $Alias '-rfc' '-file' $rootPath @storeArguments
    if ($LASTEXITCODE -ne 0) { throw 'Cannot read the root CA certificate. Check the alias and PIN; no automatic PIN retry was made.' }
    & $javaPath $checker 'check-issuer' $rootPath ([string]$Days)
    if ($LASTEXITCODE -ne 0) { throw 'Issuer is not a valid root CA or requested validity is too long. No certificate was signed.' }

    & $keytoolPath @issuanceArguments '-outfile' $issuedPath @storeArguments
    if ($LASTEXITCODE -ne 0) { throw 'CSR signing failed. Check the request and token; no automatic PIN retry was made.' }
    $verificationArguments = @('verify-issued', $issuedPath, $rootPath, $Profile, $Identity)
    if ($PSBoundParameters.ContainsKey('CommonName')) { $verificationArguments += $CommonName.Trim() }
    & $javaPath $checker @verificationArguments
    if ($LASTEXITCODE -ne 0) { throw 'Issued certificate validation failed; no certificate was published to the output directory.' }

    # DER and PEM contain only the public certificate. No subject private key is needed.
    $base64 = [Convert]::ToBase64String([IO.File]::ReadAllBytes($issuedPath), [Base64FormattingOptions]::InsertLineBreaks)
    $pem = "-----BEGIN CERTIFICATE-----`r`n$base64`r`n-----END CERTIFICATE-----`r`n"
    [IO.File]::Copy($issuedPath, $derPath, $false)
    [IO.File]::WriteAllText($pemPath, $pem, [Text.Encoding]::ASCII)
    [IO.File]::WriteAllText($chainPath, $pem + [IO.File]::ReadAllText($rootPath), [Text.Encoding]::ASCII)
    Write-Host "Issued certificate: $pemPath"
    Write-Host "Issued certificate: $derPath"
    Write-Host "Certificate chain (leaf then root): $chainPath"
} finally {
    [Environment]::SetEnvironmentVariable($pinVariable, $null, 'Process')
    $pinValue = $null
    if ($pinPointer -ne [IntPtr]::Zero) { [Runtime.InteropServices.Marshal]::ZeroFreeGlobalAllocUnicode($pinPointer) }
    if ($null -ne $securePin) { $securePin.Dispose() }
    foreach ($temporaryPath in @($configPath, $rootPath, $issuedPath)) {
        if (Test-Path -LiteralPath $temporaryPath) { Remove-Item -LiteralPath $temporaryPath -Force }
    }
}
