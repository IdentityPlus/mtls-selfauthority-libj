package identity.plus.selfauthority.util;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;

import identity.plus.selfauthority.MTLS_ID_Wallet;
import identity.plus.selfauthority.payloads.MTLS_ID;

/**
 * Keeps an identity on disk, in the same layout as the selfauthority CLI:
 * {@code <name>.p12}, {@code <name>.password}, {@code <name>.cer}, {@code <name>.key}.
 *
 * Every file is written atomically (temporary file, then rename). Key material is readable by the
 * owner only on POSIX systems.
 */
public class Filesystem_ID_Wallet extends Abstract_Filesystem_Wallet implements MTLS_ID_Wallet {

    private final Path folder;
    private final String name;

    public Filesystem_ID_Wallet(Path folder, String name) {
        super();
        if (folder == null || name == null || name.isBlank())
            throw new IllegalArgumentException("Both the folder and the name must be specified");
        this.folder = folder;
        this.name = name;
    }

    /** An agent identity in {@code id_directory}, as the CLI stores it. */
    public static Filesystem_ID_Wallet agent(Path id_directory, String agent_name) {
        return new Filesystem_ID_Wallet(id_directory, agent_name);
    }

    /** A service identity in {@code id_directory/service-id}, as the CLI stores it. */
    public static Filesystem_Service_ID_Wallet service(Path id_directory, String service_name) {
        return new Filesystem_Service_ID_Wallet(id_directory.resolve("service-id"));
    }

    @Override public String name() { return name; }

    @Override
    public Path folder() { return folder; }

    @Override
    public MTLS_ID load() throws IOException {
        Path p12 = file(".p12");
        if (!Files.exists(p12)) return null;

        return new MTLS_ID(
                name,
                Files.readAllBytes(p12),
                read_text(file(".password")),
                read_optional(file(".cer")),
                read_optional(file(".key")),
                null);
    }

    @Override
    public void save(MTLS_ID identity) throws IOException {
        Files.createDirectories(folder);
        // The .p12 goes last: load() keys off it, so a reader never sees a new bundle with an old password.
        write(name, file(".password"), identity.password() == null ? new byte[0] : identity.password().getBytes(StandardCharsets.UTF_8), true);
        write(name, file(".key"), identity.private_key(), true);
        write(name, file(".cer"), identity.certificate(), false);
        write(name, file(".p12"), identity.p12(), true);
    }

    private Path file(String extension) {
        return folder.resolve(name + extension);
    }

}
