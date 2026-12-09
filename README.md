# Moser Baer token root CA

Create a private root certificate authority with its RSA private key on a PKCS#11 hardware token, then use that key to sign certificate signing requests (CSRs). Windows PowerShell and the JDK's built-in tools are used; no Maven or extra Java libraries are required.

A root CA certificate is self-signed: it has no parent issuer. Certificates issued to people or servers are signed by that root CA, not by themselves. This creates a private CA, not a publicly trusted commercial CA. Applications must explicitly trust your root certificate before accepting certificates it issues.

## Requirements

- Windows PowerShell 5.1+ or PowerShell 7.
- A full JDK 17+ on PATH, containing `java.exe`, `keytool.exe` and (for tests) `javac.exe`.
- The token and its installed PKCS#11 driver, with matching Java/DLL bitness.

The default driver is `C:\Windows\System32\aetpkss1.dll` and the default slot list index is `0`. Override these with `-ModulePath` and `-SlotIndex` on both scripts when necessary. SlotIndex is the zero-based position in the slot list, not the slot ID.

## 1. Create your root CA once

Run in this project directory with the token connected:

```powershell
.\run.ps1 -CommonName "My Root CA" -Alias "root-ca"
```

Enter the token USER PIN at the masked prompt. The script generates the root key pair on the token, creates its CA certificate, and exports only the public certificate:

```text
output/root-ca.pem
output/root-ca.cer
```

`-CommonName` is the root CA's name. If omitted, the script prompts for it; no fixed name is used. The `-Check` and `-ListSlots` modes do not ask for a name. An existing certificate's name cannot be changed by editing its PEM file. Keep your current root when issuing certificates for different users; their names are set separately below.

Root defaults:

- RSA 2048, SHA256withRSA, validity 3650 days.
- Critical Basic Constraints: `CA:true,pathlen:0`.
- Critical Key Usage: `keyCertSign,cRLSign`.
- No email SAN or end-user EKU restriction.
- Private key marked sensitive and non-extractable.

`pathlen:0` allows this root to issue end-user certificates directly; it does not allow an intermediate CA. This project implements that direct-issuance layout.

Optional: `-Days 1825`, `-KeySize 3072`, `-OutputDirectory "C:\ca-public"`. Use a key size supported by your hardware; the existing project used 2048 bits for this token. Do not recreate the root for each certificate. Keep using its alias with `sign-csr.ps1`.

Existing email test certificates from the earlier version have `CA:false` and cannot be used as a CA. Create a new CA entry. Existing aliases and output files are not overwritten; inspect the vendor token manager after a driver failure because partial key objects may remain.

Read-only hardware checks:

```powershell
.\run.ps1 -Check
.\run.ps1 -ListSlots # Requires OpenSC pkcs11-tool
```

## 2. Generate the user's private key on the token and install the certificate

For a user's private key and certificate to live on the **same token as your existing root CA**, run:

```powershell
.\new-token-certificate.ps1 -Alias julia -IssuerAlias root-ca -Profile Email -Identity "julias@cdac.in" -CommonName "Julia"
```

Enter the token USER PIN at the masked prompt. This command checks the issuer and alias, generates a new RSA private key directly on the token with sensitive/non-extractable attributes, creates its CSR, signs it with `root-ca`, and installs the verified certificate chain under `julia`. It then reads that entry back and signs a random challenge with the token key to verify that the installed certificate matches the private key. No `.p12` file is created and no private key is exported.

`-Alias` selects the **user's** entry; `-IssuerAlias` selects the existing **CA** entry. They must differ. Both entries use the same `-ModulePath` and `-SlotIndex`. This command does not provision a separate user token. `Pdf`, `Email`, `Server` and `Client` profiles are supported, with the same identity rules as the external CSR signer below. `-KeySize`, `-Days`, `-Name` and `-OutputDirectory` are optional; defaults are RSA 2048, 365 days, the user alias as the filename, and `output\issued`.

Public copies are saved as `julia.csr`, `julia.cer`, `julia.pem` and `julia-chain.pem` under `output\issued`. Existing aliases and output filenames are rejected. If Julia's earlier key is in `julia.p12`, this command generates a new token key and certificate; it does not move that software key.

If a driver or installation failure occurs after generation, the script leaves the key in place and preserves any public CSR/reply already written. Inspect the token manager before retrying. For an existing complete **user** key entry, explicitly reuse it with a fresh output name:

```powershell
.\new-token-certificate.ps1 -Alias julia -IssuerAlias root-ca -Profile Email -Identity "julias@cdac.in" -CommonName "Julia" -UseExistingKey -Name julia-retry
```

The command replaces that user's certificate after validating the new reply; it does not delete or regenerate the existing key. Orphan objects left by a failed driver operation require inspection in the vendor tool; `-UseExistingKey` requires a complete private-key/certificate entry. No token keys are automatically deleted on failure.

Refresh or reopen the vendor token manager after success. Application visibility also depends on the installed vendor middleware; this command verifies storage and signing through PKCS#11, without changing Windows trust stores.

The following steps are an alternative workflow for a CSR generated elsewhere.

## 3. Generate a key and CSR outside the token (optional)

If you already have a CSR, use it in step 4. Otherwise, this example creates a person's private key in a password-protected PKCS#12 file and creates the corresponding CSR. Run it on the requester's machine; their private key does not need to be sent to the CA.

```powershell
keytool -genkeypair -alias person -keyalg RSA -keysize 2048 -dname "CN=Person One" -validity 365 -storetype PKCS12 -keystore person.p12
keytool -certreq -alias person -keystore person.p12 -file person.csr
```

Enter the keystore password when prompted. `keytool` initially puts a temporary self-signed placeholder certificate alongside the new key. Importing the CA-issued certificate in step 5 replaces that placeholder; it is not the final certificate.

The signer accepts RSA or EC subject keys; output verification requires RSA >=2048 or EC >=256 bits. A weak or unsupported CSR key causes output verification to fail. Review the CSR subject and confirm the requested identity belongs to the requester before signing. The script does not perform identity or domain ownership verification for you.

## 4. Sign an external CSR using your token CA

For an email signing certificate:

```powershell
.\sign-csr.ps1 -RequestPath .\person.csr -Alias root-ca -Profile Email -Identity "person@example.com" -CommonName "Person One" -Name person -Days 365
```

For a TLS server certificate:

```powershell
.\sign-csr.ps1 -RequestPath .\server.csr -Alias root-ca -Profile Server -Identity "app.example.com" -CommonName "app.example.com" -Name server -Days 365
```

For a client authentication certificate:

```powershell
.\sign-csr.ps1 -RequestPath .\person.csr -Alias root-ca -Profile Client -Identity "person@example.com" -CommonName "Person One" -Name person-client -Days 365
```

Supply `-CommonName` for each user or server to set the issued certificate's subject to `CN=<your name>`. This replaces the entire CSR subject with a single CN while retaining the CSR public key. If `-CommonName` is omitted, the full subject from the CSR is preserved. Blank names and control characters are rejected; punctuation is escaped as part of the name. `-Name` only chooses the output filename, and `-Identity` sets the email/DNS SAN independently of the common name.

Profiles use these extensions:

| Profile | SAN identity | Extended Key Usage |
| --- | --- | --- |
| Email | One ASCII email address | emailProtection |
| Server | One ASCII DNS name | serverAuth |
| Client | One ASCII email address | clientAuth |

All issued certificates have `CA:false` and `digitalSignature` key usage. Email certificates support signing. Server certificates support TLS signature authentication; legacy RSA key exchange is outside this profile. DNS wildcards, IP SANs, multiple SANs, email encryption, code signing, and intermediate CA issuance are not implemented.

The issuer takes the public key from the CSR and uses either its original subject or your explicit common name. It explicitly sets the SAN, purpose, and end-user constraints; it does not honor requested CSR extensions. The script reads the actual CA certificate from the token, checks CA permissions and remaining lifetime before signing, and then verifies the issued certificate, its requested common name (when supplied), and its path to that root. Choose a `-Days` value shorter than the root's remaining lifetime.

The signing command creates these public files by default:

```text
output/issued/person.pem
output/issued/person.cer
output/issued/person-chain.pem   # Issued certificate followed by root CA
```

The subject's private key stays wherever the CSR was generated. Signing does not create a new subject key or store the issued certificate on the CA token. Output files are published only after verification. Use a fresh `-Name` when issuing another certificate.

## 5. Install an external CSR's signed certificate with its private key

For the PKCS#12 example above, inspect the root fingerprint through a trusted channel before importing it, then run on the requester's machine with the public files copied there:

```powershell
keytool -printcert -file .\output\root-ca.cer
keytool -importcert -alias my-root-ca -file .\output\root-ca.cer -keystore person.p12
keytool -importcert -alias person -file .\output\issued\person-chain.pem -keystore person.p12
```

The `person` alias must match the alias used to create the CSR. `person.p12` now contains the original private key and the CA-issued certificate chain. Import the public root certificate into the specific clients or applications that should trust this CA; these scripts do not alter Windows or browser trust stores.

## Verification and tests

Public certificate verification does not require the token:

```powershell
java .\TokenCheck.java verify-root .\output\root-ca.pem
java .\TokenCheck.java verify-issued .\output\issued\person.pem .\output\root-ca.pem Email "person@example.com" "Person One"
```

Run the software-only integration tests:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\test.ps1
```

Tests create temporary PKCS#12 keystores, exercise all four issuance profiles and PEM/DER verification, check explicit/preserved common names and CSR CA/identity/purpose extension overrides, and reject wrong roots, names, identities, purposes, excessive lifetimes, invalid inputs and malformed CSRs. They also install a user reply alongside the CA entry in one software store, prove that its private key matches, reject certificate-only/mismatched key entries and duplicate aliases, and confirm the CA certificate remains intact. They never access the hardware token and remove their fixtures afterward.

## Operational limits

The PIN is passed through a temporary process environment variable, not command arguments or files, and cleared in `finally`. The scripts do not automatically retry a failed PIN. They do not reset the token, change its PIN, or delete token entries.

This is a small local issuance utility. It has no CA database, revocation list generation/publication, OCSP service, renewal automation or audit service. Verification checks signatures, certificate constraints and identity, with revocation checking disabled. The root's `cRLSign` permission reserves that capability; no revocation service is configured. Retain issued certificates and manage root trust deliberately. A non-exportable CA key cannot be recovered from the exported public certificate if the token is lost.

Reference: [Oracle keytool documentation](https://docs.oracle.com/en/java/javase/25/docs/specs/man/keytool.html), including `-gencert`, certificate extensions, and certificate chains.
