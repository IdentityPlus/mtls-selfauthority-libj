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
import java.time.temporal.ChronoUnit;
import java.util.concurrent.ScheduledFuture;

import identity.plus.selfauthority.MTLS_Service_ID_Wallet;
import identity.plus.selfauthority.Perimeter_KV_Store;
import identity.plus.selfauthority.Rotation_Event;
import identity.plus.selfauthority.Selfauthority_Exception;
import identity.plus.selfauthority.payloads.Backup_Identity_Profile;
import identity.plus.selfauthority.payloads.Identity_Profile;
import identity.plus.selfauthority.payloads.Intent_Reference;
import identity.plus.selfauthority.payloads.Intent_Type;
import identity.plus.selfauthority.payloads.MTLS_ID;
import identity.plus.selfauthority.util.Identity_Plus_Utils;

/**
 * The service side: access control on the perimeter host ({@code perimeter.<broker>}), plus the
 * lifecycle of the service ID. Acts through an agent ({@link Selfauthority}); the agent does not
 * need a perimeter.
 *
 * <ul>
 * <li><b>Who is this client?</b> {@link #identity_profile(BigInteger)} returns the identity behind a
 *     client certificate, from cache when possible, refreshing privileged profiles in the background
 *     and serving them during an outage of the broker;</li>
 * <li><b>Legacy setups</b>, where the service cannot see the client certificate:
 *     {@link #create_intent} sends the user to identity +, and {@link #consume_intent} reads the
 *     result when the user comes back;</li>
 * <li><b>Local accounts:</b> {@link #bind} and {@link #unbind} associate local accounts with identities;</li>
 * <li><b>Service ID:</b> issued, renewed, updated and revoked through the agent, saved to the service
 *     wallet, with its trust chain.</li>
 * </ul>
 *
 * <pre>{@code
 * var perimeter = new Perimeter(agent,
 *         Filesystem_ID_Wallet.service(Path.of("/var/lib/my-worker")),
 *         new Mem_Perimeter_KV_Store(Duration.ofMinutes(5), Duration.ofHours(2), Duration.ofHours(48)));
 *
 * Identity_Profile who = perimeter.identity_profile(client_certificate.getSerialNumber());
 * }</pre>
 *
 * Profile calls fail closed: they throw {@link Selfauthority_Exception} rather than return null.
 * With several workers, give them a shared {@link Perimeter_KV_Store}.
 */
public class Perimeter {
    private static final System.Logger LOG = System.getLogger(Perimeter.class.getName());

    private static final Duration INTENT_TTL = Duration.of(10, ChronoUnit.MINUTES);

    /** The agent this perimeter acts through. */
    public final Selfauthority selfauthority;
    private final MTLS_Service_ID_Wallet service_wallet;
    private final Perimeter_KV_Store kv_store;
    private ScheduledFuture<?> service_rotation;

    /**
     * A perimeter acting through the given agent.
     *
     * @param selfauthority   the agent to act through
     * @param service_wallet  where the service ID and trust chain are kept; null if this worker does not manage them
     * @param kv_store        the store for cached profiles, invalidations, revalidation claims and intents
     */
    public Perimeter(Selfauthority selfauthority, MTLS_Service_ID_Wallet service_wallet, Perimeter_KV_Store kv_store) {
        this.selfauthority = selfauthority;
        this.service_wallet = service_wallet;
        this.kv_store = kv_store;
    }
    
    /**
     * Renews the service ID now, whether it is due or not, and saves it to the service wallet.
     *
     * @return the new service ID, or null if identity + did not issue one
     * @see #issue_service_identity(String)
     */
    public MTLS_ID renew_service_identity() {
        return issue_service_identity("renew");
    }
    
    /**
     * Renews the service ID only if identity + considers it due, and saves it to the service wallet.
     *
     * @return the new service ID, or null if no renewal was needed
     * @see #issue_service_identity(String)
     */
    public MTLS_ID update_service_identity() {
        return issue_service_identity("update");
    }
    
    /**
     * Returns the base URL of the perimeter v2 API: {@code https://perimeter.<broker>/api/rest/v2}.
     *
     * @return the base URL of the perimeter v2 API: {@code https://perimeter.<broker>/api/rest/v2}
     */
    private String endpoint() {
        return "https://perimeter." + selfauthority.broker() + "/api/rest/v2";
    }

    /**
     * Issues, renews or updates the service ID, saves it to the service wallet, and notifies the
     * rotation listeners. Runs under the agent's rotation lock, so it never overlaps another rotation.
     *
     * @param verb  the operation, as in the CLI: "issue", "renew" or "update"
     * @return the new service ID, or null if none was issued
     * @throws IllegalStateException    if no service wallet is configured
     * @throws Selfauthority_Exception  if the call or the save fails
     */
    public MTLS_ID issue_service_identity(String verb) {
        if (service_wallet == null) throw new IllegalStateException("No service identity provider configured");

        return selfauthority.rotating(() -> {
            HttpResponse<String> response = selfauthority.mtls_http_call("POST", selfauthority.endpoint() + "/service/this/identity/" + Identity_Plus_Utils.segment(verb) + "?format=json", "");
            MTLS_ID mtls_id = MTLS_ID.from_json(Identity_Plus_Utils.json(response.body()));

            if (!mtls_id.issued()) {
                selfauthority.notify(Rotation_Event.SERVICE_NOOP, mtls_id);
                LOG.log(verb.equals("update") ? Level.INFO : Level.WARNING, "Did not " + verb + " service ID was not: " + mtls_id.error());
                
                return null;
            }
            else try {
                service_wallet.save(mtls_id);
                selfauthority.notify(Rotation_Event.SERVICE, mtls_id);
                
                return mtls_id;
            }
            catch (IOException e) {
                throw new Selfauthority_Exception("Unable to save the identity for " + mtls_id.name() + "; the previous identity stays in use", 0, null, e);
            }
        });
    }

    /**
     * Revokes the ID of this agent's own service.
     *
     * @return the response body, as the CLI prints it
     * @throws Selfauthority_Exception if the call fails
     */
    public String revoke_service_identity() {
        return revoke_service_identity("this");
    }

    /**
     * Revokes the ID of the service {@code domain}: {@code "this"} for the agent's own service, or the
     * domain of a service this agent's service has administrative rights on.
     *
     * @param domain  {@code "this"}, or the domain of a managed service
     * @return the response body, as the CLI prints it
     * @throws Selfauthority_Exception if the call fails
     */
    public String revoke_service_identity(String domain) {
        HttpResponse<String> response = selfauthority.mtls_http_call("POST",
                selfauthority.endpoint() + "/service/" + Identity_Plus_Utils.segment(domain) + "/identity/revoke", "");
        return response.body();
    }

    /**
     * Downloads the trust chain (the certificates of the authorities that issue client IDs), checks
     * that it holds valid certificates, and saves it to the service wallet.
     *
     * @return the trust chain, PEM encoded
     * @throws IllegalStateException    if no service wallet is configured
     * @throws Selfauthority_Exception  if the call fails, the response is not valid PEM, or the save fails
     */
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

    /**
     * The identity behind a client certificate, as seen by this service. Served from the store when
     * possible:
     * <ul>
     * <li>hot (younger than the risk window, or final, and not invalidated): from the store;</li>
     * <li>warm (privileged and younger than the async window): from the store, and refreshed in the
     *     background, once across workers;</li>
     * <li>otherwise: fetched from identity +; if the broker is unavailable (no response or 5xx), a
     *     privileged profile that is still stored and not invalidated is served instead.</li>
     * </ul>
     *
     * @param sn  the serial number of the client certificate
     * @return the profile; check its {@link Identity_Profile#outcome()}
     * @throws Selfauthority_Exception if the profile cannot be obtained and no cached one may be used
     */
    public Identity_Profile identity_profile(BigInteger sn) {
        long now = System.currentTimeMillis();
        long cutoff = kv_store.last_invalidation();
        
        String ref = sn.toString();

        Backup_Identity_Profile backup = kv_store.get_profile(ref);
        
        // if within the risk window and not invalidated, just return it
        if(backup != null && backup.is_hot(now, kv_store.risk_window.toMillis(), cutoff)) {
            return backup.profile();
        }
        
        // if no longer in the risk window but still async-compatible, revalidate asynchronously
        if(backup != null && backup.is_warm(now, kv_store.async_window.toMillis(), cutoff)) {
            if (kv_store.try_queue_for_validation(ref)) {
                long started = System.currentTimeMillis();   // received_at = fetch start
                selfauthority.mtls_http_call_async("GET", profile_url(ref), null)
                    .thenApply(Perimeter::parse_profile)
                    .whenComplete((profile, error) -> {
                        try {
                            if (profile != null) kv_store.put(ref, profile, started);
                            else LOG.log(Level.WARNING, "Background profile refresh failed for: " + ref, error);
                        }
                        finally {
                            kv_store.done_validating(ref);
                        }
                    });
            }

            return backup.profile();
        }

        Identity_Profile fresh;
        try {
            fresh = fetch_identity_profile(ref);
        }
        catch (Selfauthority_Exception e) {
            if (is_outage(e) && backup != null && backup.is_outage_fallback(cutoff)) {
                LOG.log(Level.WARNING, "Broker (" + selfauthority.broker() + ") unavailable, serving the cached profile for " + ref, e);
                return backup.profile();
            }
            throw e;
        }

        kv_store.put(ref, fresh, now);
        return fresh;
    }

    /**
     * Starts an intent, for setups where the service cannot see the client certificate itself (for
     * example behind a legacy proxy without mutual TLS). Redirect the user to the returned URL;
     * identity + identifies them (asking them to enroll the device if the service requires a
     * certificate), completes the intent, and redirects back to the URL configured for the service,
     * with the intent value in the {@value Intent_Reference#INTENT_RESPONSE_PARAMETER} query
     * parameter. Then call {@link #consume_intent(String, String)}.
     *
     * The intent is stored bound to {@code session_id}, so only the session that started it can
     * consume it: this prevents login CSRF, where an attacker's intent is fed to a victim's session.
     * Use the web session ID, and make sure that:
     * <ul>
     * <li>the session exists before the redirect (create one for anonymous users);</li>
     * <li>its ID does not change until the intent is consumed (rotate it after logging the user in);</li>
     * <li>the session cookie is not {@code SameSite=Strict}: the browser would not send it on the way
     *     back from identity +, and every intent would appear expired.</li>
     * </ul>
     * Without a session, any per-browser value works, for example a random value in a short-lived
     * HttpOnly, Secure cookie. Intents expire after ten minutes.
     *
     * @param session_id   the user's session, which the intent is bound to
     * @param type         what identity + should do for the user
     * @param strict_mtls  true if the service reaches the user's session through the client
     *                     certificate itself, so identity + does not need to return an intent reference
     * @return the URL to redirect the user to
     * @throws IllegalArgumentException if the session ID is missing
     * @throws Selfauthority_Exception  if identity + does not create the intent
     */
    public String create_intent(String session_id, Intent_Type type, boolean strict_mtls) {
        HttpResponse<String> response = selfauthority.mtls_http_call("POST", endpoint() + "/perimeter/intent?type=" + type.toString() + (strict_mtls ? "&mode=mtls" : ""), "");
        if(response.statusCode() / 100 != 2) throw new Selfauthority_Exception("Unable to create intent: " + response.body(), response.statusCode(), response.body());
        
        Intent_Reference intent = Intent_Reference.from_json(Identity_Plus_Utils.json(response.body()));
        
        kv_store.put(intent_key(session_id, intent.value()), response.body(), INTENT_TTL);
        
        return intent.compute_redirect(selfauthority.broker());
    }
    
    /**
     * Completes an intent when the user comes back from identity +. The intent is taken from the
     * store, so it can be consumed once, only by the session that created it, and only before it
     * expires; then the identity it established is fetched from identity +.
     *
     * The profile is cached under its certificate's serial number, never under the intent.
     *
     * @param session_id          the user's session, as passed to {@link #create_intent}
     * @param return_query_param  the value of the {@value Intent_Reference#INTENT_RESPONSE_PARAMETER} query parameter
     * @return the profile of the identity established by the intent
     * @throws Selfauthority_Exception  if the intent expired, was already used, or belongs to another
     *                                  session (status 404), or the profile cannot be obtained
     * @throws IllegalArgumentException if the session ID is missing
     */
    public Identity_Profile consume_intent(String session_id, String return_query_param) {
        
        String in_store = return_query_param == null ? null : kv_store.consume(intent_key(session_id, return_query_param));
        Intent_Reference requested_intent = in_store != null ? Intent_Reference.from_json(Identity_Plus_Utils.json(in_store)) : null;
        if(requested_intent == null || !requested_intent.value().equals(return_query_param)) throw new Selfauthority_Exception("Intent expired or never issued: " + return_query_param, 404, "");
        
        long started = System.currentTimeMillis();

        Identity_Profile profile = fetch_identity_profile(requested_intent.value());   // use fetch so that we never cached under the token

        if (profile.authorizing_certificate() != null) {
            kv_store.put(profile.authorizing_certificate().toString(), profile, started);
        }

        return profile;
    }

    /**
     * Binds a local account to the identity behind a client certificate. The returned profile
     * replaces the cached one.
     *
     * @param local_id  the local account, as this service identifies it
     * @param sn        the serial number of the client certificate
     * @return the updated profile; check its {@link Identity_Profile#outcome()}
     * @throws Selfauthority_Exception if the call fails
     */
    public Identity_Profile bind(String local_id, BigInteger sn) {
        long started = System.currentTimeMillis();
        Identity_Profile fresh = parse_profile(selfauthority.mtls_http_call("POST",
                endpoint() + "/perimeter/identity/" + Identity_Plus_Utils.segment(sn.toString()) + "/bind/" + Identity_Plus_Utils.segment(local_id), null));

        kv_store.put(sn.toString(), fresh, started);   // put() skips non-cachable (ER_) outcomes
        return fresh;
    }

    /**
     * Removes the binding of a local account. The returned profile replaces the cached one; if it
     * names no certificate, every cached profile is invalidated instead.
     *
     * @param local_id  the local account, as this service identifies it
     * @return the updated profile; check its {@link Identity_Profile#outcome()}
     * @throws Selfauthority_Exception if the call fails
     */
    public Identity_Profile unbind(String local_id) {
        long started = System.currentTimeMillis();
        Identity_Profile fresh = parse_profile(selfauthority.mtls_http_call("DELETE",
                endpoint() + "/perimeter/identity/terminate/" + Identity_Plus_Utils.segment(local_id), null));

        if (fresh.authorizing_certificate() != null) kv_store.put(fresh.authorizing_certificate().toString(), fresh, started);
        else kv_store.invalidate(started);

        return fresh;
    }

    /**
     * The store key of a pending intent: bound to the session that created it (prevents login CSRF),
     * and hashed, so the store never holds session IDs.
     */
    private static String intent_key(String session_id, String intent_value) {
        if (session_id == null || session_id.isBlank()) throw new IllegalArgumentException("Intents must be bound to a session");
        return "idp:intent/" + Identity_Plus_Utils.b64u(Identity_Plus_Utils.sha256((session_id + "\n" + intent_value).getBytes(StandardCharsets.UTF_8)));
    }

    /** Fetches a profile from identity +, by certificate serial number or intent value, without the cache. */
    private Identity_Profile fetch_identity_profile(String sn_or_intent) {
        return parse_profile(selfauthority.mtls_http_call("GET", profile_url(sn_or_intent), null));
    }

    /** The profile URL of a certificate serial number or intent value. */
    private String profile_url(String sn_or_intent) {
        return endpoint() + "/perimeter/identity/" + Identity_Plus_Utils.segment(sn_or_intent) + "/profile";
    }

    /**
     * The profile in the response. Server errors (5xx) and unreadable bodies throw with the real status
     * and never with the body: a profile response may carry user_secret.
     */
    private static Identity_Profile parse_profile(HttpResponse<String> response) {
        int status = response.statusCode();
        if (status / 100 == 5) throw new Selfauthority_Exception("Broker error", status, null);

        Identity_Profile profile;
        try {
            profile = Identity_Profile.from_json(Identity_Plus_Utils.json(response.body()));
        }
        catch (RuntimeException e) {
            // a Selfauthority_Exception from json() carries the body in its toString(): keep only its message
            Throwable cause = e instanceof Selfauthority_Exception ? null : e;
            throw new Selfauthority_Exception("Unreadable profile response: " + e.getMessage(), status, null, cause);
        }

        if (profile.outcome() == null) throw new Selfauthority_Exception("Profile response without an outcome", status, null);
        return profile;
    }

    /** Outage: no response (status 0) or a server error (5xx). */
    private static boolean is_outage(Selfauthority_Exception e) {
        return e.status() == 0 || e.status() / 100 == 5;
    }
    
    /** Parses the PEM as X.509 certificates and counts them; throws if there are none or it is not valid. */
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

    /**
     * Calls {@link #update_service_identity()} periodically. Requires the agent's autorotation
     * ({@link Selfauthority#enable_autorotation(Duration)}), and stops when it is disabled. Rotate the
     * service ID from a single agent of the service. Does nothing if already enabled.
     *
     * @param every  the time between two checks; identity + decides whether a renewal is due
     * @throws IllegalStateException if the agent's automatic rotation is not enabled
     */
    public synchronized void enable_autorotation(Duration every) {
        if (service_rotation != null && !service_rotation.isDone()) return;   // done: cancelled with the agent's rotation

        service_rotation = selfauthority.schedule_dependent_rotation(() -> {
            try {
                update_service_identity();
            }
            catch (RuntimeException e) {
                LOG.log(Level.WARNING, "Automatic certificate rotation failed, retrying in " + every, e);
            }
        }, every);
    }

    /** Stops the automatic rotation of the service ID; the agent's rotation continues. */
    public synchronized void disable_autorotation() {
        if (service_rotation != null) service_rotation.cancel(false);
        service_rotation = null;
    }
}
