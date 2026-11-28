package identity.plus.selfauthority.util;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.HashMap;

import identity.plus.selfauthority.MTLS_Service_ID_Wallet;
import identity.plus.selfauthority.payloads.MTLS_ID;

/**
 * Keeps a service ID and its trust chain on disk, in the CLI layout:
 * {@code service-id/<name>.p12|.password|.cer|.key} and {@code service-id/identity-plus-root-ca.cer}.
 */
public class Filesystem_Service_ID_Wallet extends Abstract_Filesystem_Wallet implements MTLS_Service_ID_Wallet {

    public static final String TRUST_CHAIN_FILE = "identity-plus-root-ca.cer";
    private final Path folder;
    private String name;

    /** @param id_directory the CLI's id directory; files go into its {@code service-id} subfolder */
    public Filesystem_Service_ID_Wallet(Path id_directory) {
        this.folder = id_directory;
    }

    @Override
    public Path folder() { return folder; }

    public Path trust_chain_file() {
        return folder().resolve(TRUST_CHAIN_FILE);
    }

    @Override
    public void save(MTLS_ID identity) throws IOException {
        Files.createDirectories(folder);
        
        this.name = identity.name();
        
        write(name, file(identity.name(), ".password"), identity.password() == null ? new byte[0] : identity.password().getBytes(StandardCharsets.UTF_8), true);
        write(name, file(identity.name(), ".key"), identity.private_key(), true);
        write(name, file(identity.name(), ".cer"), identity.certificate(), false);
    }
    
    @Override
    public MTLS_ID load() throws IOException {
        HashMap<String, Object> material = new HashMap<>();
        
        Files.list(folder).forEach(f -> { try{
            if(f.endsWith(".p12")) material.put("p12", Files.readAllBytes(f));
            else if(f.endsWith(".password")) material.put("password", read_text(f));
            else if(f.endsWith(".cer")) material.put("cer", read_optional(f));
            else if(f.endsWith(".key")) material.put("key", read_optional(f));
        }
        catch(IOException ioe) {
            
        }});
        
        if (material.isEmpty()) return null;

        return new MTLS_ID(
                name,
                (byte[])material.get("p12"),
                (String)material.get("password"),
                (byte[])material.get(".cer"),
                (byte[])material.get(".key"),
                null);
    }

    @Override
    public String name() {
        return null;
    }
    
    private Path file(String name, String extension) {
        return folder.resolve(name + extension);
    }

    @Override
    public String load_trust_chain() throws IOException {
        Path file = trust_chain_file();
        return Files.exists(file) ? Files.readString(file, StandardCharsets.US_ASCII) : null;
    }

    @Override
    public void save_trust_chain(String pem) throws IOException {
        if(name() == null) return;
        
        Files.createDirectories(folder());
        write(name(), trust_chain_file(), pem.getBytes(StandardCharsets.US_ASCII), false);   // public material: 0644
    }
}