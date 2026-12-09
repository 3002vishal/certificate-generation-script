Set-StrictMode -Version Latest

function Assert-TestEmail {
    param([Parameter(Mandatory)][string]$Email)
    if ($Email.Length -gt 254 -or $Email -notmatch '\A[A-Za-z0-9_%+\-]+(?:\.[A-Za-z0-9_%+\-]+)*@[A-Za-z0-9](?:[A-Za-z0-9\-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9\-]{0,61}[A-Za-z0-9])?)*\z' -or $Email.IndexOf('@') -gt 64) {
        throw 'Use a plain ASCII email address, for example tester@example.com.'
    }
}

function ConvertTo-CertificateSubject {
    param([Parameter(Mandatory)][string]$CommonName)
    if ([string]::IsNullOrWhiteSpace($CommonName) -or $CommonName -match '[\x00-\x1f\x7f]') {
        throw 'CommonName must contain text without control characters.'
    }
    # Treat the supplied value as one CN, not as a complete distinguished name.
    $escapedName = $CommonName.Trim() -replace '([,=+<>#;"\\])', '\$1'
    "CN=$escapedName"
}

function Get-RootCertificateArguments {
    param(
        [Parameter(Mandatory)][string]$CommonName,
        [Parameter(Mandatory)][string]$Alias,
        [ValidateRange(1, 3650)][int]$Days = 3650,
        [ValidateSet(2048, 3072, 4096)][int]$KeySize = 2048
    )
    $subject = ConvertTo-CertificateSubject -CommonName $CommonName
    @(
        '-genkeypair', '-alias', $Alias,
        '-keyalg', 'RSA', '-keysize', [string]$KeySize,
        '-sigalg', 'SHA256withRSA', '-dname', $subject,
        '-startdate', '-5M', '-validity', [string]$Days,
        '-ext', 'BC:critical=ca:true,pathlen:0',
        '-ext', 'KU:critical=keyCertSign,cRLSign'
    )
}

function Get-TokenKeyArguments {
    param(
        [Parameter(Mandatory)][string]$CommonName,
        [Parameter(Mandatory)][ValidatePattern('\A[a-zA-Z][a-zA-Z0-9_-]{0,47}\z')][string]$Alias,
        [ValidateSet(2048, 3072, 4096)][int]$KeySize = 2048
    )
    # This self-signed end-entity certificate is replaced by the CA reply.
    @(
        '-genkeypair', '-alias', $Alias,
        '-keyalg', 'RSA', '-keysize', [string]$KeySize,
        '-sigalg', 'SHA256withRSA', '-dname', (ConvertTo-CertificateSubject -CommonName $CommonName),
        '-startdate', '-5M', '-validity', '1',
        '-ext', 'BC:critical=ca:false', '-ext', 'KU:critical=digitalSignature'
    )
}

function Get-IssuedCertificateArguments {
    param(
        [Parameter(Mandatory)][string]$RequestPath,
        [Parameter(Mandatory)][string]$Alias,
        [Parameter(Mandatory)][ValidateSet('Pdf', 'Email', 'Server', 'Client')][string]$Profile,
        [Parameter(Mandatory)][string]$Identity,
        [string]$CommonName,
        [ValidateRange(1, 3650)][int]$Days = 365
    )
    $keyUsage = 'digitalSignature'
    if ($Profile -eq 'Server') {
        # A single ASCII DNS name; commas and extension syntax are not accepted.
        if ($Identity.Length -gt 253 -or $Identity -notmatch '\A[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*\z' -or $Identity -match '\A[0-9.]+\z') {
            throw 'Server identity must be a DNS name, for example app.example.com (no IP addresses or wildcards).'
        }
        $san = "SAN=DNS:$Identity"
        $eku = 'serverAuth'
    } else {
        Assert-TestEmail $Identity
        $san = "SAN=EMAIL:$Identity"
        $eku = switch ($Profile) {
            'Email' { 'emailProtection' }
            'Client' { 'clientAuth' }
            'Pdf' { $null }
        }
        if ($Profile -eq 'Pdf') {
            $keyUsage = 'digitalSignature,nonRepudiation'
            # Omit EKU rather than restricting this key to email or TLS.
            # Reader-specific document-signing EKU requirements need separate testing.
        }
    }
    # Do not honor CSR extensions: the issuer chooses identity, purpose and CA=false.
    @(
        '-gencert', '-alias', $Alias, '-infile', $RequestPath,
        '-sigalg', 'SHA256withRSA', '-startdate', '-5M', '-validity', [string]$Days,
        '-ext', 'BC:critical=ca:false', '-ext', "KU:critical=$keyUsage",
        '-ext', $san
    )
    if ($null -ne $eku) { '-ext'; "EKU=$eku" }
    if ($PSBoundParameters.ContainsKey('CommonName')) {
        '-dname'
        ConvertTo-CertificateSubject -CommonName $CommonName
    }
}

function Write-TokenProviderConfig {
    param(
        [Parameter(Mandatory)][string]$Path,
        [Parameter(Mandatory)][string]$ModulePath,
        [Parameter(Mandatory)][string]$Alias,
        [int]$SlotIndex = 0
    )
    if ($Alias -notmatch '\A[a-zA-Z][a-zA-Z0-9_-]{0,47}\z') {
        throw 'Alias must start with a letter and use 1-48 letters, digits, underscores, or hyphens.'
    }
    if ($ModulePath -match '[\r\n"]') { throw 'The driver path cannot contain quotes or line breaks.' }
    $library = $ModulePath.Replace('\', '/')
    $objectId = ([BitConverter]::ToString([Text.Encoding]::UTF8.GetBytes($Alias))).Replace('-', '')
    # CKA_ID associates both key objects and the certificate; all share the alias.
    $config = @"
name = TokenTest
library = "$library"
slotListIndex = $SlotIndex
attributes(generate, CKO_PUBLIC_KEY, CKK_RSA) = {
    CKA_TOKEN = true
    CKA_VERIFY = true
    CKA_ID = 0h$objectId
    CKA_LABEL = 0h$objectId
}
attributes(generate, CKO_PRIVATE_KEY, CKK_RSA) = {
    CKA_TOKEN = true
    CKA_PRIVATE = true
    CKA_SENSITIVE = true
    CKA_EXTRACTABLE = false
    CKA_SIGN = true
    CKA_ID = 0h$objectId
    CKA_LABEL = 0h$objectId
}
"@
    [IO.File]::WriteAllText($Path, $config, [Text.UTF8Encoding]::new($false))
}

Export-ModuleMember -Function Assert-TestEmail, Get-RootCertificateArguments, Get-TokenKeyArguments, Get-IssuedCertificateArguments, Write-TokenProviderConfig
