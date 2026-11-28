package identity.plus.selfauthority.util;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.attribute.PosixFilePermissions;

public abstract class Abstract_Filesystem_Wallet {
    
    protected static byte[] read_optional(Path path) throws IOException {
        return Files.exists(path) ? Files.readAllBytes(path) : null;
    }

    protected abstract Path folder();
    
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

    protected static void set_permissions(Path path, String permissions) throws IOException {
        try {
            Files.setPosixFilePermissions(path, PosixFilePermissions.fromString(permissions));
        } catch (UnsupportedOperationException not_posix) {
            // Windows: permissions follow the folder's ACL
        }
    }

    protected static String read_text(Path path) throws IOException {
        return Files.exists(path) ? Files.readString(path, StandardCharsets.UTF_8).strip() : null;
    }
    
}