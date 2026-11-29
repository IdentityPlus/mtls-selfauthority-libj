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

import java.io.IOException;
import java.nio.file.Path;

import identity.plus.selfauthority.MTLS_ID_Wallet;
import identity.plus.selfauthority.payloads.MTLS_ID;

/**
 * The default {@link MTLS_ID_Wallet}: keeps an agent ID on disk, in the same layout as the
 * selfauthority CLI: {@code <name>.p12}, {@code <name>.password}, {@code <name>.cer}, {@code <name>.key}.
 *
 * Every file is written atomically (temporary file, then rename). Key material is readable by the
 * owner only on POSIX systems. Several agents may share a folder, as long as their names differ.
 */
public class Filesystem_ID_Wallet extends Abstract_Filesystem_Wallet implements MTLS_ID_Wallet {

    private final Path folder;
    private final String name;

    /**
     * A wallet for the agent {@code name}, in {@code folder}.
     *
     * @param folder  the folder holding the ID files; created when the first ID is saved
     * @param name    the agent name, unique within the service
     * @throws IllegalArgumentException if either is missing
     */
    public Filesystem_ID_Wallet(Path folder, String name) {
        super();
        if (folder == null || name == null || name.isBlank())
            throw new IllegalArgumentException("Both the folder and the name must be specified");
        this.folder = folder;
        this.name = name;
    }

    /**
     * An agent ID in {@code id_directory}, as the CLI stores it.
     *
     * @param id_directory  the CLI's ID directory
     * @param agent_name    the agent name, unique within the service
     * @return the wallet
     */
    public static Filesystem_ID_Wallet agent(Path id_directory, String agent_name) {
        return new Filesystem_ID_Wallet(id_directory, agent_name);
    }

    /**
     * The service ID in {@code id_directory/service-id}, as the CLI stores it.
     *
     * @param id_directory  the CLI's ID directory
     * @return the wallet
     */
    public static Filesystem_Service_ID_Wallet service(Path id_directory) {
        return new Filesystem_Service_ID_Wallet(id_directory.resolve("service-id"));
    }

    /**
     * Returns the agent name.
     *
     * @return the agent name
     */
    @Override public String name() { return name; }

    /**
     * Returns the folder holding the ID files.
     *
     * @return the folder holding the ID files
     */
    @Override
    public Path folder() { return folder; }

    /** {@inheritDoc} */
    @Override
    public MTLS_ID load() throws IOException {
        return load_bundle(name);
    }

    /** {@inheritDoc} The {@code .p12} is written last, as {@link #load()} looks for it first. */
    @Override
    public void save(MTLS_ID identity) throws IOException {
        save_bundle(name, identity);
    }
}
