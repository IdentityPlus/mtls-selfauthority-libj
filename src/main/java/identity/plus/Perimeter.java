package identity.plus;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.lang.System.Logger.Level;
import java.math.BigInteger;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.security.cert.CertificateException;
import java.security.cert.CertificateFactory;
import java.time.Duration;

import identity.plus.selfauthority.Identity_Profile_Store;
import identity.plus.selfauthority.MTLS_Service_ID_Wallet;
import identity.plus.selfauthority.Rotation_Event;
import identity.plus.selfauthority.Selfauthority_Exception;
import identity.plus.selfauthority.payloads.Backup_Identity_Profile;
import identity.plus.selfauthority.payloads.Identity_Profile;
import identity.plus.selfauthority.payloads.MTLS_ID;
import identity.plus.selfauthority.util.Identity_Plus_Utils;

public class Perimeter {
    private static final System.Logger LOG = System.getLogger(Selfauthority.class.getName());

    public final Selfauthority selfauthority;
    private final MTLS_Service_ID_Wallet service_wallet;
    private final Identity_Profile_Store profile_store;
    
    public Perimeter(Selfauthority selfauthority, MTLS_Service_ID_Wallet service_wallet, Identity_Profile_Store profile_store) {
        this.selfauthority = selfauthority;
        this.service_wallet = service_wallet;
        this.profile_store = profile_store;
    }
    
    public MTLS_ID renew_service_identity() {
        return issue_service_identity("renew");
    }
    
    public MTLS_ID update_service_identity() {
        return issue_service_identity("update");
    }
    
    private String endpoint() {
        return "https://perimeter." + selfauthority.broker() + "/api/rest/v2";
    }

    /**
     * Issues, renews or updates the service identity, and saves it through the service provider.
     * @param verb the operation, as in the CLI (for example "issue", "renew", "update")
     * @return the new identity, or null if none was issued
     */
    public MTLS_ID issue_service_identity(String verb) {
        if (service_wallet == null) throw new IllegalStateException("No service identity provider configured");
        
        HttpResponse<String> response = selfauthority.mtls_http_call("POST", selfauthority.endpoint() + "/service/this/identity/" + Identity_Plus_Utils.segment(verb) + "?format=json", "");
        MTLS_ID mtls_id = MTLS_ID.from_json(Identity_Plus_Utils.json(response.body()));

        if (!mtls_id.issued()) {
            LOG.log(verb.equals("update") ? Level.INFO : Level.WARNING, "Did not " + verb + " service ID was not: " + mtls_id.error());
            return null;
        }

        try {
            service_wallet.save(mtls_id);
        } 
        catch (IOException e) {
            throw new Selfauthority_Exception("Unable to save the identity for " + mtls_id.name() + "; the previous identity stays in use", 0, null, e);
        }

        selfauthority.notify(Rotation_Event.SERVICE, mtls_id);
        return mtls_id;
    }

    public String revoke_service_identity(){ 
        HttpResponse<String> response = selfauthority.mtls_http_call("POST", endpoint() + "/service/this/identity/revoke", "");
        return response.body();
    }

    /** Downloads the trust chain, saves it to the service wallet, and returns it as PEM. */
    public String get_trust_chain() {
        if (service_wallet == null) throw new IllegalStateException("No service ID wallet configured");

        HttpResponse<String> response = selfauthority.mtls_http_call("GET", selfauthority.endpoint() + "/service/this/trust-chain", null);

        if(response.statusCode() / 100 != 2) throw new Selfauthority_Exception("Unable to download trust-chain", response.statusCode(), response.body());

        int count = count_certificates(response.body()); 

        try {
            service_wallet.save_trust_chain(response.body());
        } 
        catch (IOException e) {
            throw new Selfauthority_Exception("Unable to save the trust chain for " + service_wallet.name(), 0, null, e);
        }
        
        LOG.log(Level.DEBUG, () -> "Saved trust chain with " + count + " certificate(s)");
        
        return response.body();
    }

    public Identity_Profile identity_profile(BigInteger sn) {
        long now = System.currentTimeMillis();
        long cutoff = profile_store.last_invalidation();
        
        String ref = sn.toString();

        Backup_Identity_Profile backup = profile_store.get(ref);
        
        // if within the risk window and not invalidated, just return it
        if(backup != null && backup.is_hot(now, profile_store.risk_window.toMillis(), cutoff)) {
            return backup.profile();
        }
        
        // if no longer in the risk window but still async-compatible, revalidate asynchronousely
        if(backup != null && backup.is_warm(now, profile_store.async_window.toMillis(), cutoff)) {
            // pretend the profile is fresh, so if subsequent requests don't trigger secondary async refreshes
            // the flow is now committed anyway and the refresh will occur
            profile_store.try_queue_for_validation(ref);
            
            Thread.startVirtualThread(() -> {
                try {
                    profile_store.put(ref, fetch_identity_profile(ref), now);
                } 
                catch(Exception e) {
                    LOG.log(Level.WARNING, "Background profile refresh failed for: " + ref, e);
                } 
                finally {
                    profile_store.done_validating(ref);
                }
            });
            
            return backup.profile();
        }
        
        Identity_Profile fresh_profile = fetch_identity_profile(ref);
        if(fresh_profile != null) profile_store.put(ref, fresh_profile, now);
        
        return fresh_profile;
    }

    public Identity_Profile consume_intent(String intent_ref) {
        Identity_Profile profile = fetch_identity_profile(intent_ref);

        if(profile != null && profile.authorizing_certificate() != null) {
            profile_store.put(profile.authorizing_certificate().toString(), profile, System.currentTimeMillis());
        }
        
        return profile;
    }
    
    private Identity_Profile fetch_identity_profile(String sn_or_intent) {
        try {
            HttpResponse<String> response = selfauthority.mtls_http_call("GET", endpoint() + "/perimeter/identity/" + Identity_Plus_Utils.segment(sn_or_intent) + "/profile", null);
            return Identity_Profile.from_json(Identity_Plus_Utils.json(response.body()));
        }
        catch(Exception e) {
            LOG.log(Level.WARNING, "Broker (" + selfauthority.broker() + ") is not reachable: " + e.getMessage());
            return null;
        }
    }
    
    public Identity_Profile bind(String local_id, BigInteger sn) {
        try {
            HttpResponse<String> response = selfauthority.mtls_http_call("POST", endpoint() + "/perimeter/identity/" + Identity_Plus_Utils.segment(sn.toString()) + "/bind/" + Identity_Plus_Utils.segment(local_id), null);

            Identity_Profile fresh_profile = Identity_Profile.from_json(Identity_Plus_Utils.json(response.body()));
            
            profile_store.put(fresh_profile.authorizing_certificate().toString(), fresh_profile, System.currentTimeMillis());
            
            return fresh_profile;
        }
        catch(Exception e) {
            LOG.log(Level.WARNING, "Broker (" + selfauthority.broker() + ") is not reachable: " + e.getMessage());
            return null;
        }
    }

    public Identity_Profile unbind(String local_id) {
        try {
            HttpResponse<String> response = selfauthority.mtls_http_call("DELETE", endpoint() + "/perimeter/identity/terminate/" + Identity_Plus_Utils.segment(local_id), null);

            Identity_Profile fresh_profile = Identity_Profile.from_json(Identity_Plus_Utils.json(response.body()));
            
            profile_store.invalidate(System.currentTimeMillis());
            
            return fresh_profile;
        }
        catch(Exception e) {
            LOG.log(Level.WARNING, "Broker (" + selfauthority.broker() + ") is not reachable: " + e.getMessage());
            return null;
        }
    }
    
    private static int count_certificates(String pem) {
        try {
            int n = CertificateFactory.getInstance("X.509")
                    .generateCertificates(new ByteArrayInputStream(pem.getBytes(StandardCharsets.US_ASCII)))
                    .size();
            
            if (n == 0) throw new Selfauthority_Exception("The trust chain response contains no certificates", 200, pem);
            
            return n;
        } 
        catch (CertificateException e) {
            throw new Selfauthority_Exception("The trust chain response is not valid PEM", 200, pem, e);
        }
    }

    public void enable_autorotation(Duration every) {
        selfauthority.schedule_rotation(() -> {
            try {
                update_service_identity();
            } 
            catch (RuntimeException e) {
                LOG.log(Level.WARNING, "Automatic certificate rotation failed, retrying in " + every, e);
            }
        }, every);
    }
}
