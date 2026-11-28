package identity.plus.selfauthority;

import identity.plus.selfauthority.payloads.MTLS_ID;

/** Notified after a new identity has been saved and taken into use. */
@FunctionalInterface
public interface Rotation_Listener {
    void rotated(Rotation_Event kind, MTLS_ID identity);
}