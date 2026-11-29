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
