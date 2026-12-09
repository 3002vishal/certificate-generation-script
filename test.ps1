<# Software-only CA integration test: never opens or writes a hardware token. #>
[CmdletBinding()]
param()
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
Import-Module (Join-Path $PSScriptRoot 'TokenTools.psm1') -Force
$javaPath = (Get-Command java -ErrorAction Stop).Source
$keytoolPath = Join-Path (Split-Path $javaPath) 'keytool.exe'
$javacPath = Join-Path (Split-Path $javaPath) 'javac.exe'
$checker = Join-Path $PSScriptRoot 'TokenCheck.java'
$testRoot = Join-Path ([IO.Path]::GetTempPath()) ('token-ca-fixture-' + [Guid]::NewGuid().ToString('N'))
$passwordVariable = 'TOKEN_CA_FIXTURE_' + [Guid]::NewGuid().ToString('N')
[IO.Directory]::CreateDirectory($testRoot) | Out-Null
[Environment]::SetEnvironmentVariable($passwordVariable, [Guid]::NewGuid().ToString('N'), 'Process')
function Invoke-FixtureKeytool {
    param([string[]]$Arguments, [switch]$ExpectFailure)
    & $keytoolPath @Arguments
    if ($ExpectFailure) {
        if ($LASTEXITCODE -eq 0) { throw 'Keytool incorrectly accepted an invalid request.' }
    } elseif ($LASTEXITCODE -ne 0) { throw 'Fixture keytool command failed.' }
}
function Invoke-FixtureCheck {
    param([string[]]$Arguments, [switch]$ExpectFailure)
    & $javaPath '-cp' $testRoot 'TokenCheck' @Arguments
    if ($ExpectFailure) {
        if ($LASTEXITCODE -eq 0) { throw 'Certificate verifier incorrectly accepted a negative test.' }
    } elseif ($LASTEXITCODE -ne 0) { throw 'Fixture certificate verification failed.' }
}
try {
    & $javacPath '--release' '17' '-d' $testRoot $checker (Join-Path $PSScriptRoot 'TokenEntryTest.java')
    if ($LASTEXITCODE -ne 0) { throw 'Java checker compilation failed.' }
    $rootStore = @('-storetype', 'PKCS12', '-keystore', (Join-Path $testRoot 'root.p12'), '-storepass:env', $passwordVariable)
    $leafStore = @('-storetype', 'PKCS12', '-keystore', (Join-Path $testRoot 'leaf.p12'), '-storepass:env', $passwordVariable)
    $otherStore = @('-storetype', 'PKCS12', '-keystore', (Join-Path $testRoot 'other.p12'), '-storepass:env', $passwordVariable)
    $generation = @(Get-RootCertificateArguments -CommonName 'Root, QA + Token' -Alias 'root-ca' -Days 7)
    Invoke-FixtureKeytool -Arguments ($generation + $rootStore)
    $rootPem = Join-Path $testRoot 'root.pem'
    $rootDer = Join-Path $testRoot 'root.cer'
    Invoke-FixtureKeytool -Arguments (@('-exportcert', '-alias', 'root-ca', '-rfc', '-file', $rootPem) + $rootStore)
    Invoke-FixtureKeytool -Arguments (@('-exportcert', '-alias', 'root-ca', '-file', $rootDer) + $rootStore)
    Invoke-FixtureCheck -Arguments @('verify-root', $rootPem, 'Root, QA + Token')
    Invoke-FixtureCheck -Arguments @('verify-root', $rootPem, 'Wrong Root Name') -ExpectFailure
    Invoke-FixtureCheck -Arguments @('verify-root', $rootDer)
    Invoke-FixtureCheck -Arguments @('check-issuer', $rootPem, '2')
    Invoke-FixtureCheck -Arguments @('check-issuer', $rootPem, '30') -ExpectFailure

    Invoke-FixtureKeytool -Arguments (@('-genkeypair', '-alias', 'subject', '-keyalg', 'RSA', '-keysize', '2048', '-sigalg', 'SHA256withRSA', '-dname', 'CN=Subject', '-validity', '7') + $leafStore)
    $notCaPem = Join-Path $testRoot 'not-ca.pem'
    Invoke-FixtureKeytool -Arguments (@('-exportcert', '-alias', 'subject', '-rfc', '-file', $notCaPem) + $leafStore)
    Invoke-FixtureCheck -Arguments @('check-issuer', $notCaPem, '1') -ExpectFailure
    $csr = Join-Path $testRoot 'subject.csr'
    # Hostile requested extensions must not survive issuance.
    Invoke-FixtureKeytool -Arguments (@('-certreq', '-alias', 'subject', '-file', $csr, '-ext', 'BC:critical=ca:true', '-ext', 'KU=keyCertSign,cRLSign', '-ext', 'EKU=codeSigning', '-ext', 'SAN=DNS:unapproved.example.com') + $leafStore)
    foreach ($profile in @('Pdf', 'Email', 'Server', 'Client')) {
        $identity = if ($profile -eq 'Server') { 'app.example.com' } else { 'tester+ca@example.com' }
        $issued = Join-Path $testRoot "$profile.cer"
        $issuanceParameters = @{ RequestPath = $csr; Alias = 'root-ca'; Profile = $profile; Identity = $identity; Days = 2 }
        $expectedName = 'Subject' # Preserve the CSR subject when CommonName is omitted.
        if ($profile -in @('Pdf', 'Email')) {
            $issuanceParameters.CommonName = 'Person, QA + User'
            $expectedName = 'Person, QA + User'
        } elseif ($profile -eq 'Server') {
            $issuanceParameters.CommonName = 'app.example.com'
            $expectedName = 'app.example.com'
        }
        $issuance = @(Get-IssuedCertificateArguments @issuanceParameters)
        Invoke-FixtureKeytool -Arguments ($issuance + @('-outfile', $issued) + $rootStore)
        Invoke-FixtureCheck -Arguments @('verify-issued', $issued, $rootPem, $profile, $identity, $expectedName)
        Invoke-FixtureCheck -Arguments @('verify-issued', $issued, $rootPem, $profile, $identity, 'Wrong User Name') -ExpectFailure
        $base64 = [Convert]::ToBase64String([IO.File]::ReadAllBytes($issued), [Base64FormattingOptions]::InsertLineBreaks)
        $pem = Join-Path $testRoot "$profile.pem"
        [IO.File]::WriteAllText($pem, "-----BEGIN CERTIFICATE-----`r`n$base64`r`n-----END CERTIFICATE-----`r`n", [Text.Encoding]::ASCII)
        Invoke-FixtureCheck -Arguments @('verify-issued', $pem, $rootPem, $profile, $identity, $expectedName)
        Invoke-FixtureCheck -Arguments @('verify-issued', $issued, $rootPem, $profile, 'wrong@example.com') -ExpectFailure
        Invoke-FixtureCheck -Arguments @('verify-root', $issued) -ExpectFailure
    }
    $emailCertificate = Join-Path $testRoot 'Email.cer'
    $pdfCertificate = Join-Path $testRoot 'Pdf.cer'
    Invoke-FixtureCheck -Arguments @('verify-issued', $emailCertificate, $rootPem, 'Pdf', 'tester+ca@example.com') -ExpectFailure
    Invoke-FixtureCheck -Arguments @('verify-issued', $pdfCertificate, $rootPem, 'Email', 'tester+ca@example.com') -ExpectFailure
    # Install the PDF certificate chain with the original subject private key.
    # This also checks that the issued public key matches the CSR's private key.
    $pdfChain = Join-Path $testRoot 'Pdf-chain.pem'
    [IO.File]::WriteAllText($pdfChain, [IO.File]::ReadAllText((Join-Path $testRoot 'Pdf.pem')) + [IO.File]::ReadAllText($rootPem), [Text.Encoding]::ASCII)
    Invoke-FixtureKeytool -Arguments (@('-importcert', '-alias', 'fixture-root', '-file', $rootPem, '-noprompt') + $leafStore)
    Invoke-FixtureKeytool -Arguments (@('-importcert', '-alias', 'subject', '-file', $pdfChain, '-noprompt') + $leafStore)
    # Exercise generation, issuance and reply installation with CA and user in one store.
    # The software store substitutes for hardware; production uses PKCS11 exclusively.
    $userGeneration = @(Get-TokenKeyArguments -CommonName 'Julia' -Alias 'token-user')
    Invoke-FixtureKeytool -Arguments ($userGeneration + $rootStore)
    $userCsr = Join-Path $testRoot 'token-user.csr'
    $userCert = Join-Path $testRoot 'token-user.cer'
    $userChain = Join-Path $testRoot 'token-user-chain.pem'
    Invoke-FixtureKeytool -Arguments (@('-certreq', '-alias', 'token-user', '-file', $userCsr) + $rootStore)
    $userIssuance = @(Get-IssuedCertificateArguments -RequestPath $userCsr -Alias 'root-ca' -Profile Email -Identity 'julias@cdac.in' -CommonName 'Julia' -Days 2)
    Invoke-FixtureKeytool -Arguments ($userIssuance + @('-outfile', $userCert, '-rfc') + $rootStore)
    Invoke-FixtureCheck -Arguments @('verify-issued', $userCert, $rootPem, 'Email', 'julias@cdac.in', 'Julia')
    [IO.File]::WriteAllText($userChain, [IO.File]::ReadAllText($userCert) + [IO.File]::ReadAllText($rootPem), [Text.Encoding]::ASCII)
    Invoke-FixtureKeytool -Arguments (@('-importcert', '-alias', 'token-user', '-file', $userChain, '-noprompt') + $rootStore)
    & $javaPath '-cp' $testRoot 'TokenEntryTest' (Join-Path $testRoot 'root.p12') $passwordVariable $userCert
    if ($LASTEXITCODE -ne 0) { throw 'Installed key entry verification tests failed.' }
    # Confirm installing the user reply left the issuer certificate intact.
    $rootAfter = Join-Path $testRoot 'root-after.pem'
    Invoke-FixtureKeytool -Arguments (@('-exportcert', '-alias', 'root-ca', '-rfc', '-file', $rootAfter) + $rootStore)
    if ([IO.File]::ReadAllText($rootAfter) -cne [IO.File]::ReadAllText($rootPem)) { throw 'Issuer certificate changed during user installation.' }
    Invoke-FixtureCheck -Arguments @('verify-issued', $emailCertificate, $rootPem, 'Client', 'tester+ca@example.com') -ExpectFailure
    Invoke-FixtureCheck -Arguments @('check-issuer', $emailCertificate, '1') -ExpectFailure
    Invoke-FixtureCheck -Arguments @('verify-issued', $rootPem, $rootPem, 'Email', 'tester+ca@example.com') -ExpectFailure
    Invoke-FixtureKeytool -Arguments ($generation + $otherStore)
    $otherPem = Join-Path $testRoot 'other.pem'
    Invoke-FixtureKeytool -Arguments (@('-exportcert', '-alias', 'root-ca', '-rfc', '-file', $otherPem) + $otherStore)
    Invoke-FixtureCheck -Arguments @('verify-issued', $emailCertificate, $otherPem, 'Email', 'tester+ca@example.com') -ExpectFailure

    $badCsr = Join-Path $testRoot 'invalid.csr'
    [IO.File]::WriteAllText($badCsr, 'not a CSR')
    $badIssuance = @(Get-IssuedCertificateArguments -RequestPath $badCsr -Alias 'root-ca' -Profile Email -Identity 'tester@example.com' -Days 2)
    Invoke-FixtureKeytool -Arguments ($badIssuance + @('-outfile', (Join-Path $testRoot 'invalid.cer')) + $rootStore) -ExpectFailure
    foreach ($badEmail in @('a@example.com,DNS:example.com', 'a@example.com:extra', "a@example.com`nextra", "a@example.com`n", 'a@example-.com', '.a@example.com', 'not-an-email')) {
        $rejected = $false
        try { Get-IssuedCertificateArguments -RequestPath $csr -Alias 'root-ca' -Profile Email -Identity $badEmail | Out-Null } catch { $rejected = $true }
        if (-not $rejected) { throw 'An invalid email was accepted.' }
    }
    foreach ($badDns in @('app.example.com,EMAIL:a@example.com', '*.example.com', 'a..example.com', '127.0.0.1', "app.example.com`n")) {
        $rejected = $false
        try { Get-IssuedCertificateArguments -RequestPath $csr -Alias 'root-ca' -Profile Server -Identity $badDns | Out-Null } catch { $rejected = $true }
        if (-not $rejected) { throw 'An invalid DNS identity was accepted.' }
    }
    foreach ($badName in @('', '   ', "Person`nExtra", "Person`tExtra")) {
        $rejected = $false
        try { Get-IssuedCertificateArguments -RequestPath $csr -Alias 'root-ca' -Profile Email -Identity 'person@example.com' -CommonName $badName | Out-Null } catch { $rejected = $true }
        if (-not $rejected) { throw 'An invalid common name was accepted.' }
    }
    Write-Host 'PASS: root CA, CSR signing for all profiles, explicit and preserved CNs, PEM/DER, chain validation, CSR extension override, and negative cases.'
    Write-Host 'Software-only test; no hardware token was accessed or modified.'
} finally {
    [Environment]::SetEnvironmentVariable($passwordVariable, $null, 'Process')
    # Delete only this test's known files, without recursive deletion.
    $fixtureNames = @('TokenCheck.class', 'TokenEntryTest.class', 'TokenEntryTest$Check.class', 'root.p12', 'leaf.p12', 'other.p12', 'root.pem', 'root.cer', 'other.pem', 'not-ca.pem', 'subject.csr', 'invalid.csr', 'invalid.cer', 'Pdf-chain.pem', 'token-user.csr', 'token-user.cer', 'token-user-chain.pem', 'root-after.pem')
    foreach ($profile in @('Pdf', 'Email', 'Server', 'Client')) { $fixtureNames += "$profile.cer"; $fixtureNames += "$profile.pem" }
    foreach ($fixtureName in $fixtureNames) {
        $fixturePath = Join-Path $testRoot $fixtureName
        if (Test-Path -LiteralPath $fixturePath) { Remove-Item -LiteralPath $fixturePath -Force }
    }
    Remove-Item -LiteralPath $testRoot
}
