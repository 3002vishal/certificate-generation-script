import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.Provider;
import java.security.SecureRandom;
import java.security.Security;
import java.security.Signature;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.security.cert.CertPathValidator;
import java.security.cert.PKIXParameters;
import java.security.cert.TrustAnchor;
import java.security.interfaces.ECPublicKey;
import java.security.interfaces.RSAPublicKey;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Collection;
import java.util.Arrays;
import java.util.List;
import java.util.Set;
import javax.naming.ldap.Rdn;
import javax.security.auth.x500.X500Principal;

/** Read-only provider and certificate checks. Requires JDK 17 or newer. */
public final class TokenCheck {
    private static final String SHA256_WITH_RSA_OID = "1.2.840.113549.1.1.11";

    private TokenCheck() {}

    public static void main(String[] args) {
        try {
            if ((args.length == 2 || args.length == 3) && "probe".equals(args[0])) {
                probe(Path.of(args[1]), args.length == 3 ? Integer.parseInt(args[2]) : 2048);
            } else if ((args.length == 2 || args.length == 3) && "verify-root".equals(args[0])) {
                X509Certificate root = readCertificate(Path.of(args[1]));
                verifyRoot(root);
                if (args.length == 3) { verifyCommonName(root, args[2]); }
                System.out.println("Verified: root CA, pathlen:0, keyCertSign and cRLSign.");
            } else if (args.length == 3 && "check-issuer".equals(args[0])) {
                X509Certificate root = readCertificate(Path.of(args[1]));
                verifyRoot(root);
                int days = Integer.parseInt(args[2]);
                if (days < 1 || days > 3650 || !Instant.now().plus(days, ChronoUnit.DAYS)
                        .isBefore(root.getNotAfter().toInstant())) {
                    throw new IllegalArgumentException("Requested validity exceeds root CA lifetime; reduce -Days");
                }
            } else if ((args.length == 5 || args.length == 6) && "verify-issued".equals(args[0])) {
                X509Certificate issued = readCertificate(Path.of(args[1]));
                verifyIssued(issued, readCertificate(Path.of(args[2])), args[3], args[4]);
                if (args.length == 6) { verifyCommonName(issued, args[5]); }
            } else if (args.length == 4 && ("require-new-alias".equals(args[0])
                    || "require-token-key".equals(args[0]))) {
                Provider provider = tokenProvider(Path.of(args[1]));
                KeyStore store = loadTokenStore(provider, args[3]);
                if ("require-new-alias".equals(args[0])) {
                    requireNewAlias(store, args[2]);
                    System.out.println("Available token alias: " + args[2]);
                } else {
                    verifyKeyEntry(store, args[2], (X509Certificate) store.getCertificate(args[2]), provider, null);
                }
            } else if (args.length == 5 && "verify-token-entry".equals(args[0])) {
                Provider provider = tokenProvider(Path.of(args[1]));
                KeyStore store = loadTokenStore(provider, args[3]);
                verifyKeyEntry(store, args[2], readCertificate(Path.of(args[4])), provider, null);
            } else {
                throw new IllegalArgumentException(
                        "Usage: TokenCheck probe <absolute-pkcs11-config> [rsa-bits] | "
                                + "verify-root <root> [common-name] | check-issuer <root> <days> | "
                                + "verify-issued <certificate> <root> <Pdf|Email|Server|Client> <identity> [common-name] | "
                                + "require-new-alias <config> <alias> <pin-env-name> | "
                                + "require-token-key <config> <alias> <pin-env-name> | "
                                + "verify-token-entry <config> <alias> <pin-env-name> <certificate>");
            }
        } catch (Exception | LinkageError error) {
            System.err.println("Check failed: " + describe(error));
            System.exit(1);
        }
    }

    private static Provider tokenProvider(Path config) throws Exception {
        if (!config.isAbsolute() || !Files.isRegularFile(config)) {
            throw new IllegalArgumentException(
                    "PKCS#11 configuration must be an existing absolute file path");
        }
        Provider base = Security.getProvider("SunPKCS11");
        if (base == null) {
            throw new IllegalStateException(
                    "SunPKCS11 is unavailable; use a full JDK with jdk.crypto.cryptoki");
        }
        return base.configure(config.toString());
    }

    private static KeyStore loadTokenStore(Provider provider, String pinVariable) throws Exception {
        String value = System.getenv(pinVariable);
        if (value == null || value.isEmpty()) {
            throw new IllegalArgumentException("Token PIN environment variable is missing");
        }
        char[] pin = value.toCharArray();
        try {
            KeyStore store = KeyStore.getInstance("PKCS11", provider);
            store.load(null, pin);
            return store;
        } finally {
            Arrays.fill(pin, '\0');
        }
    }

    static void requireNewAlias(KeyStore store, String alias) throws Exception {
        if (store.containsAlias(alias)) {
            throw new IllegalArgumentException("Token alias already exists: " + alias
                    + ". Use another alias, or -UseExistingKey to reuse this user's key.");
        }
    }

    static void verifyKeyEntry(KeyStore store, String alias, X509Certificate expected,
            Provider signingProvider, char[] keyPassword) throws Exception {
        if (!store.isKeyEntry(alias) || expected == null
                || !expected.equals(store.getCertificate(alias))) {
            throw new IllegalArgumentException("Stored key/certificate entry does not match: " + alias);
        }
        if (!(store.getKey(alias, keyPassword) instanceof PrivateKey key)) {
            throw new IllegalArgumentException("No private key for alias: " + alias);
        }
        byte[] challenge = new byte[32];
        new SecureRandom().nextBytes(challenge);
        Signature signer = signingProvider == null ? Signature.getInstance("SHA256withRSA")
                : Signature.getInstance("SHA256withRSA", signingProvider);
        signer.initSign(key);
        signer.update(challenge);
        byte[] signed = signer.sign();
        Signature verifier = Signature.getInstance("SHA256withRSA");
        verifier.initVerify(expected.getPublicKey());
        verifier.update(challenge);
        if (!verifier.verify(signed)) {
            throw new IllegalArgumentException("Private key does not match certificate: " + alias);
        }
        System.out.println("Verified installed certificate and private-key signing for alias: " + alias);
    }

    private static void probe(Path config, int keyBits) throws Exception {
        Provider provider = tokenProvider(config);
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA", provider);
        Signature signature = Signature.getInstance("SHA256withRSA", provider);
        if (generator.getProvider() != provider || signature.getProvider() != provider) {
            throw new IllegalStateException("The requested token provider was not selected");
        }
        // initialize checks the token's mechanism size limits; it does not generate a key.
        generator.initialize(keyBits);
        System.out.println("Ready: " + provider.getName()
                + " supports RSA " + keyBits + " key generation and SHA256withRSA signing.");
        System.out.println("Read-only probe: no PIN login attempted and no keys generated.");
    }

    private static X509Certificate readCertificate(Path certificateFile) throws Exception {
        try (InputStream input = Files.newInputStream(certificateFile)) {
            return (X509Certificate) CertificateFactory.getInstance("X.509")
                    .generateCertificate(input);
        }
    }

    private static void verifyCommonName(X509Certificate certificate, String commonName) throws Exception {
        X500Principal expected = new X500Principal(new Rdn("CN", commonName).toString());
        if (commonName.isBlank() || !certificate.getSubjectX500Principal().equals(expected)) {
            throw new IllegalArgumentException("Certificate subject does not match the supplied common name");
        }
        System.out.println("Verified subject CN: " + commonName);
    }

    private static void verifyRoot(X509Certificate certificate) throws Exception {
        certificate.checkValidity();
        if (!certificate.getSubjectX500Principal().equals(certificate.getIssuerX500Principal())) {
            throw new IllegalArgumentException("Certificate subject and issuer differ");
        }
        if (!(certificate.getPublicKey() instanceof RSAPublicKey rsa)) {
            throw new IllegalArgumentException("Certificate public key is not RSA");
        }
        int keyBits = rsa.getModulus().bitLength();
        if (keyBits < 2048) {
            throw new IllegalArgumentException("RSA public key must be at least 2048 bits");
        }
        if (!SHA256_WITH_RSA_OID.equals(certificate.getSigAlgOID())) {
            throw new IllegalArgumentException("Certificate signature must be SHA256withRSA");
        }
        certificate.verify(certificate.getPublicKey());
        if (certificate.getBasicConstraints() != 0) {
            throw new IllegalArgumentException("Root must have CA:true and pathlen:0");
        }
        boolean[] usage = certificate.getKeyUsage();
        if (usage == null || usage.length < 7 || !usage[5] || !usage[6]) {
            throw new IllegalArgumentException("Root must allow keyCertSign and cRLSign");
        }
        Set<String> critical = certificate.getCriticalExtensionOIDs();
        if (critical == null || !critical.containsAll(Set.of("2.5.29.19", "2.5.29.15"))) {
            throw new IllegalArgumentException("Root basic constraints and key usage must be critical");
        }
        if (certificate.getExtendedKeyUsage() != null) {
            throw new IllegalArgumentException("Root must not be restricted to an end-entity EKU");
        }
    }

    private static void verifyIssued(X509Certificate certificate, X509Certificate root,
            String profile, String identity) throws Exception {
        verifyRoot(root);
        certificate.checkValidity();
        if (!certificate.getIssuerX500Principal().equals(root.getSubjectX500Principal())) {
            throw new IllegalArgumentException("Certificate issuer does not match root CA");
        }
        certificate.verify(root.getPublicKey());
        if (!SHA256_WITH_RSA_OID.equals(certificate.getSigAlgOID())) {
            throw new IllegalArgumentException("Issued signature must be SHA256withRSA");
        }
        if (certificate.getNotAfter().after(root.getNotAfter())) {
            throw new IllegalArgumentException("Issued certificate outlives its root CA");
        }
        if (certificate.getPublicKey() instanceof RSAPublicKey rsa) {
            if (rsa.getModulus().bitLength() < 2048) {
                throw new IllegalArgumentException("Issued RSA key must be at least 2048 bits");
            }
        } else if (certificate.getPublicKey() instanceof ECPublicKey ec) {
            if (ec.getParams().getOrder().bitLength() < 256) {
                throw new IllegalArgumentException("Issued EC key must be at least 256 bits");
            }
        } else {
            throw new IllegalArgumentException("Supported CSR keys are RSA and EC");
        }
        boolean[] usage = certificate.getKeyUsage();
        if (certificate.getBasicConstraints() != -1 || usage == null || !usage[0]
                || (usage.length > 5 && usage[5]) || (usage.length > 6 && usage[6])) {
            throw new IllegalArgumentException("Issued certificate must be a signing end entity, not a CA");
        }
        if ("pdf".equalsIgnoreCase(profile) && (usage.length < 2 || !usage[1])) {
            throw new IllegalArgumentException("PDF profile requires contentCommitment (nonRepudiation) key usage");
        }
        List<String> expectedEku = switch (profile.toLowerCase(java.util.Locale.ROOT)) {
            case "pdf" -> null; // Local PDF profile deliberately omits EKU.
            case "email" -> List.of("1.3.6.1.5.5.7.3.4");
            case "server" -> List.of("1.3.6.1.5.5.7.3.1");
            case "client" -> List.of("1.3.6.1.5.5.7.3.2");
            default -> throw new IllegalArgumentException("Unknown certificate profile");
        };
        if (!java.util.Objects.equals(expectedEku, certificate.getExtendedKeyUsage())) {
            throw new IllegalArgumentException("Issued certificate has the wrong purpose (EKU)");
        }
        Collection<List<?>> names = certificate.getSubjectAlternativeNames();
        int nameType = "server".equalsIgnoreCase(profile) ? 2 : 1;
        if (identity.isEmpty() || names == null || names.size() != 1
                || !names.iterator().next().equals(List.of(nameType, identity))) {
            throw new IllegalArgumentException("Certificate must contain exactly the approved identity SAN");
        }
        // Validate the path with the explicitly supplied root; no system trust changes.
        PKIXParameters parameters = new PKIXParameters(Set.of(new TrustAnchor(root, null)));
        parameters.setRevocationEnabled(false); // This small local CA has no CRL/OCSP service.
        CertPathValidator.getInstance("PKIX").validate(CertificateFactory.getInstance("X.509")
                .generateCertPath(List.of(certificate)), parameters);
        System.out.println("Verified: CA-issued " + profile + " certificate for " + identity + ".");
    }

    private static String describe(Throwable error) {
        StringBuilder result = new StringBuilder();
        for (int count = 0; error != null && count < 6; count++, error = error.getCause()) {
            if (count != 0) {
                result.append(" -> ");
            }
            result.append(error.getClass().getSimpleName());
            String message = error.getMessage();
            if (message != null && !message.isBlank()) {
                result.append(": ").append(message.replaceAll("[\\r\\n]+", " "));
            }
        }
        return result.toString();
    }
}
