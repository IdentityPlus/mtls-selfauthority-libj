/*
 * (C) Copyright 2016 Identity+ (https://identity.plus) and others.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 *
 * This code is part of the identity+ API Wrapper suite and it is meant to facilitate
 * access to the identity + ReST Service. While the ReST service is not dependent
 * upon this code, this code shortens implementation time because it wraps regular
 * ReST calls into a more developer friendly package.
 *
 * You are free to make changes to this code to better suite your particular
 * implementation and keep it closed source, however, if you consider the changes are relevant to the
 * the identity + community, please consider donating your changes back to the community.
 *
 * You are permitted to use the identity.plus package names in your fork as long as the
 * code can be used exclusively to connect to the Identity + ReST API services.
 *
 * Please submit bugs or improvement requests at https://identity.plus/
 *
 * Contributors:
 *     Stefan Harsan Farr
 */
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
 * An ID issued by identity +: an X.509 certificate with its private key, as a password-protected
 * PKCS#12 bundle, plus the certificate and private key PEM encoded. Used both for agent IDs and for
 * service IDs; kept in an {@link identity.plus.selfauthority.MTLS_ID_Wallet}.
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

    /** Copies the byte arrays, so later changes to the caller's arrays do not affect the record. */
    public MTLS_ID {
        p12         = copy(p12);
        certificate = copy(certificate);
        private_key = copy(private_key);
    }

    /**
     * Parses a v2 response that issues an ID. Binary fields arrive base64 encoded.
     *
     * @param o  the JSON response
     * @return the ID; check {@link #issued()} before using it
     */
    public static MTLS_ID from_json(JsonObject o) {
        return new MTLS_ID(
                text(o, "name"),
                base64(o, "p12"),
                text(o, "password"),
                base64(o, "certificate"),
                base64(o, "private_key"),
                text(o, "error"));
    }

    /**
     * Returns true if this carries an ID and no error: the call issued a new ID.
     *
     * @return true if this carries an ID and no error: the call issued a new ID
     */
    public boolean issued() {
        return (error == null || error.isEmpty()) && p12 != null && p12.length > 0;
    }

    /**
     * Returns the PKCS#12 bundle loaded as a KeyStore, ready for a KeyManagerFactory.
     *
     * @return the PKCS#12 bundle loaded as a KeyStore, ready for a KeyManagerFactory
     * @throws IllegalStateException if the bundle cannot be loaded (corrupt, or the wrong password)
     */
    public KeyStore key_store() {
        try {
            KeyStore ks = KeyStore.getInstance("PKCS12");
            ks.load(new ByteArrayInputStream(p12), password_chars());
            return ks;
        } catch (IOException | GeneralSecurityException e) {
            throw new IllegalStateException("Unable to load the PKCS#12 identity" + (name == null ? "" : " for " + name), e);
        }
    }

    /**
     * Returns the PKCS#12 password as characters, empty if there is none.
     *
     * @return the PKCS#12 password as characters, empty if there is none
     */
    public char[] password_chars() {
        return password == null ? new char[0] : password.toCharArray();
    }

    /**
     * Returns a copy of the PKCS#12 bundle.
     *
     * @return a copy of the PKCS#12 bundle
     */
    @Override public byte[] p12()         { return copy(p12); }
    /**
     * Returns a copy of the PEM encoded certificate.
     *
     * @return a copy of the PEM encoded certificate
     */
    @Override public byte[] certificate() { return copy(certificate); }
    /**
     * Returns a copy of the PEM encoded private key.
     *
     * @return a copy of the PEM encoded private key
     */
    @Override public byte[] private_key() { return copy(private_key); }

    /** Equal if every field is equal, comparing array contents. */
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

    /** Consistent with {@link #equals(Object)}. */
    @Override
    public int hashCode() {
        return Objects.hash(name, password, error, Arrays.hashCode(p12), Arrays.hashCode(certificate), Arrays.hashCode(private_key));
    }

    /** The name, certificate size and error; secret fields are shown as {@code <redacted>}. */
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
    
    /**
     * Returns the certificate of the private key entry in the PKCS#12 bundle.
     *
     * @return the certificate of the private key entry in the PKCS#12 bundle
     * @throws IllegalStateException if the bundle cannot be read or has no private key entry
     */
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

    /**
     * Returns the serial number of the certificate, as identity + refers to it.
     *
     * @return the serial number of the certificate, as identity + refers to it
     */
    public BigInteger serial_number() { 
        return x509_certificate().getSerialNumber();
    }

    /**
     * Returns when the certificate expires.
     *
     * @return when the certificate expires
     */
    public Instant not_after(){
        return x509_certificate().getNotAfter().toInstant(); 
    }
}
