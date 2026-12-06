/*
 * Copyright (c) 2026 Identity Plus, Inc.
 * SPDX-License-Identifier: BSD-3-Clause-Clear
 *
 * Part of the identity + selfauthority client library for Java. Use of this source code is
 * governed by the Clear BSD License, found in the LICENSE file at the root of this repository.
 * The license grants no patent rights.
 */
package identity.plus.selfauthority.util;

import java.net.Socket;
import java.security.GeneralSecurityException;
import java.security.Principal;
import java.security.PrivateKey;
import java.security.cert.X509Certificate;

import javax.net.ssl.KeyManager;
import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLEngine;
import javax.net.ssl.X509ExtendedKeyManager;

import identity.plus.selfauthority.payloads.MTLS_ID;

/**
 * A key manager whose identity can be swapped at runtime. Every SSLContext and HttpClient built on it
 * presents the newest identity on its next handshake, so nothing has to be rebuilt after a rotation.
 * Connections already open keep the certificate they were opened with until they close; resumed TLS
 * sessions do too, which is why {@link identity.plus.Selfauthority} drops its cached sessions on rotation.
 *
 * The X509ExtendedKeyManager methods delegate to the current identity, and select nothing while
 * there is none (no client certificate is presented).
 */
public final class Rotating_Key_Manager extends X509ExtendedKeyManager {

    private volatile X509ExtendedKeyManager delegate;   // null: no identity, no client certificate

    /**
     * Presents this ID from the next handshake on.
     *
     * @param identity  the ID to present
     * @throws IllegalStateException if the ID's PKCS#12 bundle cannot be used
     */
    public void use(MTLS_ID identity) {
        try {
            KeyManagerFactory kmf = KeyManagerFactory.getInstance("SunX509");
            kmf.init(identity.key_store(), identity.password_chars());

            for (KeyManager km : kmf.getKeyManagers()) {
                if (km instanceof X509ExtendedKeyManager x) {
                    delegate = x;
                    return;
                }
            }
            throw new IllegalStateException("No X.509 key manager available");
        } 
        catch (GeneralSecurityException e) {
            throw new IllegalStateException("Unable to use the identity " + identity.name(), e);
        }
    }

    /**
     * Returns true once an ID has been set with {@link #use(MTLS_ID)}.
     *
     * @return true once an ID has been set with {@link #use(MTLS_ID)}
     */
    public boolean has_id() { 
        return delegate != null; 
    }

    @Override public String[] getClientAliases(String type, Principal[] issuers) {
        X509ExtendedKeyManager d = delegate; return d == null ? null : d.getClientAliases(type, issuers);
    }
    
    @Override public String chooseClientAlias(String[] types, Principal[] issuers, Socket socket) {
        X509ExtendedKeyManager d = delegate; return d == null ? null : d.chooseClientAlias(types, issuers, socket);
    }
    
    @Override public String chooseEngineClientAlias(String[] types, Principal[] issuers, SSLEngine engine) {
        X509ExtendedKeyManager d = delegate; return d == null ? null : d.chooseEngineClientAlias(types, issuers, engine);
    }
    
    @Override public String[] getServerAliases(String type, Principal[] issuers) {
        X509ExtendedKeyManager d = delegate; return d == null ? null : d.getServerAliases(type, issuers);
    }
    
    @Override public String chooseServerAlias(String type, Principal[] issuers, Socket socket) {
        X509ExtendedKeyManager d = delegate; return d == null ? null : d.chooseServerAlias(type, issuers, socket);
    }
    
    @Override public String chooseEngineServerAlias(String type, Principal[] issuers, SSLEngine engine) {
        X509ExtendedKeyManager d = delegate; return d == null ? null : d.chooseEngineServerAlias(type, issuers, engine);
    }
    
    @Override public X509Certificate[] getCertificateChain(String alias) {
        X509ExtendedKeyManager d = delegate; return d == null ? null : d.getCertificateChain(alias);
    }
    
    @Override public PrivateKey getPrivateKey(String alias) {
        X509ExtendedKeyManager d = delegate; return d == null ? null : d.getPrivateKey(alias);
    }
}
