/*
 * Copyright (c) 2026 Identity Plus, Inc.
 * SPDX-License-Identifier: BSD-3-Clause-Clear
 *
 * Part of the identity + selfauthority client library for Java. Use of this source code is
 * governed by the Clear BSD License, found in the LICENSE file at the root of this repository.
 * The license grants no patent rights.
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
