package identity.plus.selfauthority.payloads;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.math.BigInteger;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.security.cert.X509Certificate;
import java.time.Instant;
import java.util.Arrays;
import java.util.Base64;
import java.util.Enumeration;
import java.util.Objects;

import jakarta.json.JsonObject;

/**
 * An X.509 identity issued by identity +: the identity as a password-protected PKCS#12 bundle,
 * plus the certificate and private key, both PEM encoded.
 *
 * Contains secret material: {@link #toString()} redacts it, and arrays are copied on the way in
 * and on the way out, so the record stays immutable.
 *
 * @param name         the name the identity was issued for
 * @param p12          the identity in PKCS#12 format
 * @param password     password for the PKCS#12 bundle
 * @param certificate  PEM encoded certificate
 * @param private_key  PEM encoded private key
 * @param error        error reported by the server; null on success
 */
public record MTLS_ID(
        String name,
        byte[] p12,
        String password,
        byte[] certificate,
        byte[] private_key,
        String error
) {

    public MTLS_ID {
        p12         = copy(p12);
        certificate = copy(certificate);
        private_key = copy(private_key);
    }

    /** Parses the v2 REST response. Binary fields arrive base64 encoded. */
    public static MTLS_ID from_json(JsonObject o) {
        return new MTLS_ID(
                text(o, "name"),
                base64(o, "p12"),
                text(o, "password"),
                base64(o, "certificate"),
                base64(o, "private_key"),
                text(o, "error"));
    }

    /** True if the response carries an identity (and no error). */
    public boolean issued() {
        return (error == null || error.isEmpty()) && p12 != null && p12.length > 0;
    }

    /** The PKCS#12 bundle loaded as a KeyStore, ready for a KeyManagerFactory. */
    public KeyStore key_store() {
        try {
            KeyStore ks = KeyStore.getInstance("PKCS12");
            ks.load(new ByteArrayInputStream(p12), password_chars());
            return ks;
        } catch (IOException | GeneralSecurityException e) {
            throw new IllegalStateException("Unable to load the PKCS#12 identity" + (name == null ? "" : " for " + name), e);
        }
    }

    public char[] password_chars() {
        return password == null ? new char[0] : password.toCharArray();
    }

    @Override public byte[] p12()         { return copy(p12); }
    @Override public byte[] certificate() { return copy(certificate); }
    @Override public byte[] private_key() { return copy(private_key); }

    @Override
    public boolean equals(Object o) {
        return o instanceof MTLS_ID x
            && Objects.equals(name, x.name)
            && Objects.equals(password, x.password)
            && Objects.equals(error, x.error)
            && Arrays.equals(p12, x.p12)
            && Arrays.equals(certificate, x.certificate)
            && Arrays.equals(private_key, x.private_key);
    }

    @Override
    public int hashCode() {
        return Objects.hash(name, password, error, Arrays.hashCode(p12), Arrays.hashCode(certificate), Arrays.hashCode(private_key));
    }

    @Override
    public String toString() {
        return "MTLS_ID[name=" + name
             + ", certificate=" + (certificate == null ? "null" : certificate.length + " bytes")
             + ", p12=" + (p12 == null ? "null" : "<redacted>")
             + ", private_key=" + (private_key == null ? "null" : "<redacted>")
             + ", password=" + (password == null ? "null" : "<redacted>")
             + ", error=" + error + "]";
    }

    private static byte[] copy(byte[] b) { return b == null ? null : b.clone(); }

    private static String text(JsonObject o, String key) {
        return o.containsKey(key) && !o.isNull(key) ? o.getString(key) : null;
    }

    private static byte[] base64(JsonObject o, String key) {
        String s = text(o, key);
        return s == null || s.isEmpty() ? null : Base64.getMimeDecoder().decode(s);
    }
    
    public X509Certificate x509_certificate() {
        try {
            KeyStore ks = key_store();
            
            for (Enumeration<String> aliases = ks.aliases(); aliases.hasMoreElements(); ) {
                String alias = aliases.nextElement();
                if (ks.isKeyEntry(alias)) return (X509Certificate) ks.getCertificate(alias);
            }
            throw new IllegalStateException("No private key entry in the PKCS#12 bundle of " + name);
        } 
        catch (GeneralSecurityException e) {
            throw new IllegalStateException("Unable to read the certificate of " + name, e);
        }
    }

    public BigInteger serial_number() { 
        return x509_certificate().getSerialNumber();
    }

    public Instant not_after(){
        return x509_certificate().getNotAfter().toInstant(); 
    }
}
