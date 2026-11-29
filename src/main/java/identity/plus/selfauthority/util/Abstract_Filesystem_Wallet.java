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
import java.nio.file.StandardCopyOption;
import java.nio.file.attribute.PosixFilePermissions;

import identity.plus.selfauthority.payloads.MTLS_ID;

/**
 * The file handling shared by the filesystem wallets: the selfauthority CLI layout
 * ({@code <name>.p12}, {@code .password}, {@code .cer}, {@code .key}) and atomic, permission-aware
 * writes. Secret files are readable by the owner only (0600) on POSIX systems; public ones are 0644.
 */
public abstract class Abstract_Filesystem_Wallet {

    /**
     * Returns the file's content, or null if it does not exist.
     *
     * @param path  the file
     * @return the file's content, or null if it does not exist
     * @throws IOException if the file exists but cannot be read
     */
    protected static byte[] read_optional(Path path) throws IOException {
        return Files.exists(path) ? Files.readAllBytes(path) : null;
    }

    /**
     * Returns the folder the wallet keeps its files in.
     *
     * @return the folder the wallet keeps its files in
     */
    protected abstract Path folder();

    /**
     * Returns the path of that file in the wallet folder.
     *
     * @param name       the ID name
     * @param extension  the extension, with its dot (for example {@code ".p12"})
     * @return the path of that file in the wallet folder
     */
    protected Path file(String name, String extension) {
        return folder().resolve(name + extension);
    }

    /**
     * Reads an ID stored as {@code <name>.p12|.password|.cer|.key}, as the CLI stores it.
     *
     * @param name  the ID name
     * @return the ID, or null if there is no {@code <name>.p12}
     * @throws IOException if the files exist but cannot be read
     */
    protected MTLS_ID load_bundle(String name) throws IOException {
        Path p12 = file(name, ".p12");
        if (!Files.exists(p12)) return null;

        return new MTLS_ID(
                name,
                Files.readAllBytes(p12),
                read_text(file(name, ".password")),
                read_optional(file(name, ".cer")),
                read_optional(file(name, ".key")),
                null);
    }

    /**
     * Writes an ID as {@code <name>.p12|.password|.cer|.key}, each file atomically.
     *
     * @param name      the ID name
     * @param identity  the ID
     * @throws IOException if a file cannot be written
     */
    protected void save_bundle(String name, MTLS_ID identity) throws IOException {
        Files.createDirectories(folder());
        // The .p12 goes last: load_bundle() keys off it, so a reader never sees a new bundle with an old password.
        write(name, file(name, ".password"), identity.password() == null ? new byte[0] : identity.password().getBytes(StandardCharsets.UTF_8), true);
        write(name, file(name, ".key"), identity.private_key(), true);
        write(name, file(name, ".cer"), identity.certificate(), false);
        write(name, file(name, ".p12"), identity.p12(), true);
    }

    /**
     * Writes a file atomically: to a temporary file in the same folder, then renamed over the target,
     * so readers see either the old or the new content, never a partial file.
     *
     * @param name     used to name the temporary file
     * @param target   the file to write
     * @param content  the content; nothing is written if null
     * @param secret   true for owner-only permissions (0600), false for 0644
     * @throws IOException if the file cannot be written
     */
    protected void write(String name, Path target, byte[] content, boolean secret) throws IOException {
        if (content == null) return;

        Path tmp = Files.createTempFile(folder(), "." + name, ".tmp");   // created owner-only on POSIX
        try {
            Files.write(tmp, content);
            if (!secret) set_permissions(tmp, "rw-r--r--");
            Files.move(tmp, target, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
        } finally {
            Files.deleteIfExists(tmp);
        }
    }

    /**
     * Sets POSIX permissions; does nothing on systems without them (Windows), where the folder's ACL applies.
     *
     * @param path         the file
     * @param permissions  for example {@code "rw-r--r--"}
     * @throws IOException if the permissions cannot be set
     */
    protected static void set_permissions(Path path, String permissions) throws IOException {
        try {
            Files.setPosixFilePermissions(path, PosixFilePermissions.fromString(permissions));
        } catch (UnsupportedOperationException not_posix) {
            // Windows: permissions follow the folder's ACL
        }
    }

    /**
     * Returns the file's text (UTF-8, surrounding whitespace removed), or null if it does not exist.
     *
     * @param path  the file
     * @return the file's text (UTF-8, surrounding whitespace removed), or null if it does not exist
     * @throws IOException if the file exists but cannot be read
     */
    protected static String read_text(Path path) throws IOException {
        return Files.exists(path) ? Files.readString(path, StandardCharsets.UTF_8).strip() : null;
    }

}
