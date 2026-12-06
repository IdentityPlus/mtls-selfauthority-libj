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
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Comparator;
import java.util.stream.Stream;

import identity.plus.selfauthority.MTLS_Service_ID_Wallet;
import identity.plus.selfauthority.payloads.MTLS_ID;

/**
 * The default {@link MTLS_Service_ID_Wallet}: keeps the service ID and the trust chain on disk, in the CLI layout:
 * {@code service-id/<name>.p12|.password|.cer|.key} and {@code service-id/identity-plus-root-ca.cer}.
 *
 * The service name is configured in identity + and arrives with the issued ID, so it is not needed
 * up front: {@link #save(MTLS_ID)} uses the issued name, {@link #load()} finds the stored one.
 */
public class Filesystem_Service_ID_Wallet extends Abstract_Filesystem_Wallet implements MTLS_Service_ID_Wallet {

    /** The file name of the trust chain, as the CLI names it. */
    public static final String TRUST_CHAIN_FILE = "identity-plus-root-ca.cer";

    private final Path folder;
    private volatile String name;   // comes from identity +, with the issued ID

    /**
     * A wallet for the service ID kept in {@code service_id_directory}.
     *
     * @param service_id_directory  the CLI's {@code service-id} folder; created when first written
     * @throws IllegalArgumentException if it is null
     */
    public Filesystem_Service_ID_Wallet(Path service_id_directory) {
        if (service_id_directory == null) throw new IllegalArgumentException("The service ID folder must be specified");
        this.folder = service_id_directory;
    }

    /**
     * Returns the {@code service-id} folder.
     *
     * @return the {@code service-id} folder
     */
    @Override
    public Path folder() { return folder; }

    /**
     * Returns the service name as configured in identity +; null until an ID has been loaded or saved.
     *
     * @return the service name as configured in identity +; null until an ID has been loaded or saved
     */
    @Override
    public String name() { return name; }

    /**
     * Returns the path of the trust chain file.
     *
     * @return the path of the trust chain file
     */
    public Path trust_chain_file() {
        return folder.resolve(TRUST_CHAIN_FILE);
    }

    /** {@inheritDoc} Finds the newest {@code <name>.p12} in the folder, and takes its name. */
    @Override
    public MTLS_ID load() throws IOException {
        String stored = stored_name();
        if (stored == null) return null;

        MTLS_ID identity = load_bundle(stored);
        name = stored;
        return identity;
    }

    /**
     * {@inheritDoc} The files are named after the service name carried by the ID.
     *
     * @throws IOException also if the ID carries no name
     */
    @Override
    public void save(MTLS_ID identity) throws IOException {
        String issued = identity.name();
        if (issued == null || issued.isBlank()) throw new IOException("The service ID arrived without a name");

        save_bundle(issued, identity);
        name = issued;
    }

    /** {@inheritDoc} */
    @Override
    public String load_trust_chain() throws IOException {
        Path file = trust_chain_file();
        return Files.exists(file) ? Files.readString(file, StandardCharsets.US_ASCII) : null;
    }

    /** {@inheritDoc} Written as {@value #TRUST_CHAIN_FILE}, readable by everyone (0644): it holds public certificates only. */
    @Override
    public void save_trust_chain(String pem) throws IOException {
        Files.createDirectories(folder);
        write("trust-chain", trust_chain_file(), pem.getBytes(StandardCharsets.US_ASCII), false);   // public material: 0644
    }

    /**
     * Name of the newest {@code <name>.p12} in the folder; null if there is none. Newest, because a
     * service renamed in identity + leaves the previous files behind (the library never deletes).
     */
    private String stored_name() throws IOException {
        if (!Files.isDirectory(folder)) return null;

        try (Stream<Path> files = Files.list(folder)) {
            return files
                    .filter(f -> Files.isRegularFile(f) && f.getFileName().toString().endsWith(".p12"))
                    .max(Comparator.comparingLong(Filesystem_Service_ID_Wallet::modified))
                    .map(f -> {
                        String n = f.getFileName().toString();
                        return n.substring(0, n.length() - ".p12".length());
                    })
                    .orElse(null);
        }
    }

    /** Last modification time of a file; 0 if it disappeared meanwhile. */
    private static long modified(Path f) {
        try {
            return Files.getLastModifiedTime(f).toMillis();
        }
        catch (IOException gone) {
            return 0;
        }
    }
}
