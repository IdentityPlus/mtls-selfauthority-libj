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

import identity.plus.selfauthority.payloads.MTLS_ID;
import identity.plus.selfauthority.util.Filesystem_ID_Wallet;

/**
 * Where an agent keeps its ID between uses. The default, {@link Filesystem_ID_Wallet}, keeps it on disk;
 * implement this interface to keep it anywhere else: in memory, an encrypted file, a secret store, Redis.
 *
 * Every agent is fully independent in the identity lifecycle: it enrolls, rotates and is revoked on its
 * own. Wherever the IDs are kept:
 * <ul>
 * <li>each agent has its own name, unique within the service (for example {@code service-worker-1},
 *     {@code service-worker-2}). Agents sharing a name replace each other's IDs: a rotation by one
 *     revokes the certificate the other is using;</li>
 * <li>each agent's ID is stored under its own key (in a shared store, keyed by the agent name) and is
 *     only ever loaded by that agent.</li>
 * </ul>
 */
public interface MTLS_ID_Wallet {

    /**
     * The name the identity is issued under. Agents choose theirs: it is sent when enrolling, so it
     * must be known up front. Services get theirs from identity +, with the issued ID: it may be null
     * until an ID has been loaded or saved.
     *
     * @return the name, or null for a service wallet that holds no ID yet
     */
    String name();

    /**
     * The stored ID.
     *
     * @return the ID, or null if none has been stored yet
     * @throws IOException if the storage cannot be read
     */
    MTLS_ID load() throws IOException;

    /**
     * Stores the ID, replacing any previous one. Called before the ID is used for the first time, so
     * it must be durable when it returns: identity + revokes the previous certificate as soon as the
     * new one is used, and an ID lost after that point cannot be recovered.
     *
     * @param identity  the ID to store; it contains secret material
     * @throws IOException if the ID could not be stored; the previous ID then stays in use
     */
    void save(MTLS_ID identity) throws IOException;
}
