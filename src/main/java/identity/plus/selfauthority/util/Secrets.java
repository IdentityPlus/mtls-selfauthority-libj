/*
 * Copyright (c) 2026 Identity Plus, Inc.
 * SPDX-License-Identifier: BSD-3-Clause-Clear
 *
 * Part of the identity + selfauthority client library for Java. Use of this source code is
 * governed by the Clear BSD License, found in the LICENSE file at the root of this repository.
 * The license grants no patent rights.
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