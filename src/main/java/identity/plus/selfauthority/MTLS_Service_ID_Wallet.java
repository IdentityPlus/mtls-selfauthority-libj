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
package identity.plus.selfauthority;

import java.io.IOException;

import identity.plus.selfauthority.util.Filesystem_Service_ID_Wallet;

/**
 * Where a service keeps its service ID and the trust chain between uses. The default,
 * {@link Filesystem_Service_ID_Wallet}, keeps them on disk, in the selfauthority CLI layout.
 *
 * There is one service ID per service: it identifies the service endpoint (for example the load
 * balancer), while each worker behind it has its own agent ID ({@link MTLS_ID_Wallet}). The service
 * ID is issued through an agent of the service; rotate it from a single agent, so that rotations
 * do not replace each other.
 *
 * The service name ({@link #name()}) is configured in identity + and arrives with the issued ID.
 */
public interface MTLS_Service_ID_Wallet extends MTLS_ID_Wallet {

    /**
     * The stored trust chain.
     *
     * @return the PEM encoded certificates, or null if none have been stored yet
     * @throws IOException if the storage cannot be read
     */
    String load_trust_chain() throws IOException;

    /**
     * Stores the trust chain: the certificates of the authorities that issue client IDs, for the
     * service to validate the clients it receives. Replaces any previous one.
     *
     * @param pem  the PEM encoded certificates, already validated by the caller
     * @throws IOException if the trust chain could not be stored
     */
    void save_trust_chain(String pem) throws IOException;
}
