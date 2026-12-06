/*
 * Copyright (c) 2026 Identity Plus, Inc.
 * SPDX-License-Identifier: BSD-3-Clause-Clear
 *
 * Part of the identity + selfauthority client library for Java. Use of this source code is
 * governed by the Clear BSD License, found in the LICENSE file at the root of this repository.
 * The license grants no patent rights.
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
