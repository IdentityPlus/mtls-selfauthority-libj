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
