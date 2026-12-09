<#
.SYNOPSIS
Creates a root CA key and certificate on a PKCS#11 token.
.EXAMPLE
.\run.ps1 -CommonName 'My Root CA' -Alias root-ca
.EXAMPLE
.\run.ps1 -Check
.EXAMPLE
.\run.ps1 -ListSlots
#>
[CmdletBinding()]
param(
    [string]$CommonName,
    [ValidatePattern('\A[a-zA-Z][a-zA-Z0-9_-]{0,47}\z')]
    [string]$Alias = 'root-ca',
    [string]$ModulePath = "$env:WINDIR\System32\aetpkss1.dll",
    [ValidateRange(0, 1000)][int]$SlotIndex = 0,
    [ValidateRange(1, 3650)][int]$Days = 3650,
    [ValidateSet(2048, 3072, 4096)][int]$KeySize = 2048,
    [string]$OutputDirectory,
    [switch]$Check,
    [switch]$ListSlots
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
Import-Module (Join-Path $PSScriptRoot 'TokenTools.psm1') -Force
if ([string]::IsNullOrWhiteSpace($OutputDirectory)) { $OutputDirectory = Join-Path $PSScriptRoot 'output' }

if (-not (Test-Path -LiteralPath $ModulePath -PathType Leaf)) {
    throw "PKCS#11 driver not found: $ModulePath. Supply your vendor DLL with -ModulePath."
}
$ModulePath = (Resolve-Path -LiteralPath $ModulePath).Path
Write-Host "Driver: $ModulePath"

if ($ListSlots) {
    $slotTool = Get-Command pkcs11-tool -ErrorAction SilentlyContinue
    if (-not $slotTool) {
        $openScPath = Join-Path $env:ProgramFiles 'OpenSC Project\OpenSC\tools\pkcs11-tool.exe'
        if (-not (Test-Path -LiteralPath $openScPath)) {
            throw 'Slot listing needs OpenSC pkcs11-tool. Alternatively inspect the vendor token manager and use -SlotIndex.'
        }
        $slotTool = Get-Item -LiteralPath $openScPath
        $slotToolPath = $slotTool.FullName
    } else { $slotToolPath = $slotTool.Source }
    & $slotToolPath '--module' $ModulePath '--list-slots'
    if ($LASTEXITCODE -ne 0) { throw "Slot listing failed (exit $LASTEXITCODE)." }
    return
}

$javaCommand = Get-Command java -ErrorAction Stop
$keytoolPath = Join-Path (Split-Path $javaCommand.Source) 'keytool.exe'
if (-not (Test-Path -LiteralPath $keytoolPath)) {
    throw 'Use a JDK 17+ installation containing both java.exe and keytool.exe.'
}
$checker = Join-Path $PSScriptRoot 'TokenCheck.java'

if (-not $Check) {
    if (-not $PSBoundParameters.ContainsKey('CommonName')) {
        $CommonName = Read-Host 'Common name for the ROOT CA certificate'
    }
    # Validate before login or key generation.
    $generationArguments = @(Get-RootCertificateArguments -CommonName $CommonName -Alias $Alias -Days $Days -KeySize $KeySize)
}

$configPath = Join-Path ([IO.Path]::GetTempPath()) ('token-test-' + [Guid]::NewGuid().ToString('N') + '.cfg')
$pinVariable = 'TOKEN_TEST_PIN_' + [Guid]::NewGuid().ToString('N')
$pinValue = $null
$securePin = $null
$pinPointer = [IntPtr]::Zero
$generated = $false
$pemPath = $null
try {
    Write-TokenProviderConfig -Path $configPath -ModulePath $ModulePath -Alias $Alias -SlotIndex $SlotIndex
    # Probe using an explicitly selected provider, without logging in or writing objects.
    & $javaCommand.Source '--enable-native-access=jdk.crypto.cryptoki' $checker 'probe' $configPath ([string]$KeySize)
    if ($LASTEXITCODE -ne 0) {
        throw 'Token/provider check failed. Check driver bitness, token connection, -SlotIndex and -KeySize. No PIN was tried.'
    }
    if ($Check) { return }

    [IO.Directory]::CreateDirectory([IO.Path]::GetFullPath($OutputDirectory)) | Out-Null
    $OutputDirectory = [IO.Path]::GetFullPath($OutputDirectory)
    $pemPath = Join-Path $OutputDirectory "$Alias.pem"
    $derPath = Join-Path $OutputDirectory "$Alias.cer"
    if ((Test-Path -LiteralPath $pemPath) -or (Test-Path -LiteralPath $derPath)) {
        throw 'Certificate output already exists. Choose another -Alias or -OutputDirectory.'
    }

    Write-Host "Creating ROOT CA token entry: $Alias"
    Write-Host "Common name: $CommonName; RSA $KeySize; validity: $Days days"
    $securePin = Read-Host 'Token USER PIN' -AsSecureString
    if ($securePin.Length -eq 0) { throw 'PIN cannot be empty.' }
    $pinPointer = [Runtime.InteropServices.Marshal]::SecureStringToGlobalAllocUnicode($securePin)
    $pinValue = [Runtime.InteropServices.Marshal]::PtrToStringUni($pinPointer)
    # The PIN is not placed in command-line arguments, files, or shell history.
    [Environment]::SetEnvironmentVariable($pinVariable, $pinValue, 'Process')
    $storeArguments = @(
        '-J--enable-native-access=jdk.crypto.cryptoki',
        '-storetype', 'PKCS11', '-keystore', 'NONE',
        '-addprovider', 'SunPKCS11', '-providerarg', $configPath,
        '-providername', 'SunPKCS11-TokenTest', '-storepass:env', $pinVariable
    )

    & $keytoolPath @generationArguments @storeArguments
    if ($LASTEXITCODE -ne 0) {
        throw 'Key/certificate creation failed. No automatic PIN retry was made. Inspect the token manager before retrying; a partial key object can remain after a driver error.'
    }
    $generated = $true
    # Export only the public certificate, never the private key.
    & $keytoolPath '-exportcert' '-alias' $Alias '-rfc' '-file' $pemPath @storeArguments
    if ($LASTEXITCODE -ne 0) { throw 'Public PEM certificate export failed.' }
    & $keytoolPath '-exportcert' '-alias' $Alias '-file' $derPath @storeArguments
    if ($LASTEXITCODE -ne 0) { throw 'Public DER certificate export failed.' }

    & $javaCommand.Source $checker 'verify-root' $pemPath ($CommonName.Trim())
    if ($LASTEXITCODE -ne 0) { throw 'Root CA certificate verification failed.' }
    Write-Host "Done. Token alias: $Alias"
    Write-Host "Public certificate: $pemPath"
    Write-Host "Public certificate: $derPath"
} catch {
    if ($generated) { Write-Warning "Token entry '$Alias' was created. You can recover its public certificate from your token manager; do not generate it again under the same alias." }
    throw
} finally {
    [Environment]::SetEnvironmentVariable($pinVariable, $null, 'Process')
    $pinValue = $null
    if ($pinPointer -ne [IntPtr]::Zero) { [Runtime.InteropServices.Marshal]::ZeroFreeGlobalAllocUnicode($pinPointer) }
    if ($null -ne $securePin) { $securePin.Dispose() }
    if (Test-Path -LiteralPath $configPath) { Remove-Item -LiteralPath $configPath -Force }
}
