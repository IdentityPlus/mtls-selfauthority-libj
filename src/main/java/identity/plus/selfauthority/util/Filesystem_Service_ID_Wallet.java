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
