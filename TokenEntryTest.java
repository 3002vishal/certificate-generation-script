import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyStore;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.util.Arrays;

/** Software-only checks for installation and matching-private-key verification. */
public final class TokenEntryTest {
    interface Check { void run() throws Exception; }

    private static void reject(Check check) throws Exception {
        try {
            check.run();
        } catch (IllegalArgumentException expected) {
            return;
        }
        throw new AssertionError("Expected entry verification to reject this case");
    }

    public static void main(String[] args) throws Exception {
        char[] password = System.getenv(args[1]).toCharArray();
        try {
            KeyStore store = KeyStore.getInstance("PKCS12");
            try (InputStream input = Files.newInputStream(Path.of(args[0]))) {
                store.load(input, password);
            }
            X509Certificate issued;
            try (InputStream input = Files.newInputStream(Path.of(args[2]))) {
                issued = (X509Certificate) CertificateFactory.getInstance("X.509").generateCertificate(input);
            }
            TokenCheck.verifyKeyEntry(store, "token-user", issued, null, password);
            if (store.getCertificateChain("token-user").length != 2) {
                throw new AssertionError("The installed reply must contain leaf and root");
            }
            TokenCheck.requireNewAlias(store, "unused-alias");
            reject(() -> TokenCheck.requireNewAlias(store, "token-user"));
            reject(() -> TokenCheck.requireNewAlias(store, "root-ca"));
            reject(() -> TokenCheck.verifyKeyEntry(store, "missing", issued, null, password));
            reject(() -> TokenCheck.verifyKeyEntry(store, "root-ca", issued, null, password));

            store.setCertificateEntry("certificate-only", issued);
            reject(() -> TokenCheck.verifyKeyEntry(store, "certificate-only", issued, null, password));
            // Deliberately pair the correct leaf certificate with the wrong private key.
            KeyStore wrong = KeyStore.getInstance("JKS");
            wrong.load(null, password);
            wrong.setKeyEntry("token-user", store.getKey("root-ca", password), password,
                    store.getCertificateChain("token-user"));
            reject(() -> TokenCheck.verifyKeyEntry(wrong, "token-user", issued, null, password));
            System.out.println("PASS: same-store certificate installation, duplicate aliases, missing keys,"
                    + " certificate-only entries and mismatched private keys.");
        } finally {
            Arrays.fill(password, '\0');
        }
    }
}
