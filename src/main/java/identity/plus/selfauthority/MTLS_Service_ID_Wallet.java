package identity.plus.selfauthority;

import java.io.IOException;

import identity.plus.selfauthority.util.Filesystem_ID_Wallet;

/**
 * Where an identity lives between uses. The default, {@link Filesystem_ID_Wallet}, keeps it on disk;
 * implement this interface to keep it in memory, Redis, a secret store, or anywhere else.
 *
 * Each worker has its own identity: implementations must never share one identity between instances.
 */
public interface MTLS_Service_ID_Wallet extends MTLS_ID_Wallet{

    /** The stored identity, or null if none has been stored yet. */
    String load_trust_chain() throws IOException;

    /**
     * Stores the identity, replacing any previous one. Called before the identity is used for the
     * first time, so it must be durable when it returns: identity + revokes the previous certificate
     * as soon as the new one is used.
     */
    void save_trust_chain(String pem) throws IOException;
}
