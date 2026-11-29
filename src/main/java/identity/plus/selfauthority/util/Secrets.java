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
package identity.plus.selfauthority.util;

import java.util.Arrays;
import java.util.Objects;

import identity.plus.selfauthority.payloads.Outcome;

/**
 * Helpers for records that carry secret material: defensive copies, equality, redacted printing.
 * Not used by the library itself.
 */
public final class Secrets {
    private Secrets() {}

    /**
     * Returns a copy of the array, or null.
     *
     * @param b  the array, or null
     * @return a copy of the array, or null
     */
    public static byte[] copy(byte[] b)     { return b == null ? null : b.clone(); }
    /**
     * Returns the array's size as text ({@code "1234 bytes"}), or {@code "null"}.
     *
     * @param b  the array, or null
     * @return the array's size as text ({@code "1234 bytes"}), or {@code "null"}
     */
    public static String size(byte[] b)     { return b == null ? "null" : b.length + " bytes"; }
    /**
     * Returns {@code "<redacted>"}, or {@code "null"} if there is nothing to hide.
     *
     * @param o  the secret value, or null
     * @return {@code "<redacted>"}, or {@code "null"} if there is nothing to hide
     */
    public static String redacted(Object o) { return o == null ? "null" : "<redacted>"; }

    /**
     * Returns true if both sets of credential fields are equal, comparing array contents.
     *
     * @param p12_a   the first PKCS#12 bundle
     * @param pw_a    the first password
     * @param cert_a  the first certificate
     * @param key_a   the first private key
     * @param p12_b   the second PKCS#12 bundle
     * @param pw_b    the second password
     * @param cert_b  the second certificate
     * @param key_b   the second private key
     * @return true if both sets of credential fields are equal, comparing array contents
     */
    public static boolean same(byte[] p12_a, String pw_a, byte[] cert_a, byte[] key_a, byte[] p12_b, String pw_b, byte[] cert_b, byte[] key_b) {
        return Objects.equals(pw_a, pw_b)
            && Arrays.equals(p12_a, p12_b)
            && Arrays.equals(cert_a, cert_b)
            && Arrays.equals(key_a, key_b);
    }

    /**
     * Returns a hash of the credential fields, consistent with {@link #same}.
     *
     * @param p12          the PKCS#12 bundle
     * @param password     the password
     * @param certificate  the certificate
     * @param private_key  the private key
     * @return a hash of the credential fields, consistent with {@link #same}
     */
    public static int hash(byte[] p12, String password, byte[] certificate, byte[] private_key) {
        return Objects.hash(password, Arrays.hashCode(p12), Arrays.hashCode(certificate), Arrays.hashCode(private_key));
    }

    /**
     * Returns a printable description in which every secret field is redacted.
     *
     * @param type         the record's name
     * @param outcome      the outcome
     * @param p12          the PKCS#12 bundle
     * @param password     the password
     * @param certificate  the certificate
     * @param private_key  the private key
     * @return a printable description in which every secret field is redacted
     */
    public static String describe(String type, Outcome outcome, byte[] p12, String password, byte[] certificate, byte[] private_key) {
        return type + "[outcome=" + outcome
             + ", certificate=" + size(certificate)
             + ", p12=" + redacted(p12)
             + ", private_key=" + redacted(private_key)
             + ", password=" + redacted(password) + "]";
    }
}