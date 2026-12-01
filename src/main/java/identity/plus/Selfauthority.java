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

import java.io.IOException;
import java.io.InputStream;
import java.lang.System.Logger.Level;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.security.cert.Certificate;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Enumeration;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.TimeUnit;
import java.util.function.Supplier;

import javax.net.ssl.KeyManager;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLSession;
import javax.net.ssl.SSLSessionContext;
import javax.net.ssl.TrustManager;
import javax.net.ssl.TrustManagerFactory;
import javax.net.ssl.X509TrustManager;

import identity.plus.selfauthority.MTLS_ID_Wallet;
import identity.plus.selfauthority.Rotation_Event;
import identity.plus.selfauthority.Rotation_Listener;
import identity.plus.selfauthority.Selfauthority_Exception;
import identity.plus.selfauthority.payloads.MTLS_ID;
import identity.plus.selfauthority.util.Identity_Plus_Utils;
import identity.plus.selfauthority.util.Rotating_Key_Manager;
import jakarta.json.Json;
import jakarta.json.JsonObject;

/**
 * An agent: a worker that holds an ID issued by identity + and acts with it. This class covers the
 * identity lifecycle, against the selfauthority host ({@code selfauthority.<broker>}): enrolling,
 * renewing and updating the agent ID, assisting other agents to enroll, and managing the agents of
 * the same selfauthority.
 *
 * <pre>{@code
 * var agent = Selfauthority.provision(
 *         new Filesystem_ID_Wallet(Path.of("/var/lib/my-worker"), "service-worker-1"),
 *         () -> System.getenv("IDP_AUTOPROVISIONING_TOKEN"));   // only read when the wallet is empty
 *
 * agent.enable_autorotation(Duration.ofHours(6));
 *
 * HttpClient http = agent.mtls_http_client();   // presents the agent ID, follows rotations
 * }</pre>
 *
 * The agent ID lives in an {@link MTLS_ID_Wallet}. A new ID is always saved to the wallet before it
 * is used, because identity + revokes the previous certificate once the new one is used.
 * {@link #mtls_http_client()} and {@link #mtls_context()} make the agent ID available to any other
 * mTLS connection, and present the new ID after each rotation without being rebuilt.
 *
 * Access control (validating the clients of a service) is in {@link Perimeter}, which acts through an
 * agent. The library never revokes its own agent ID: cleaning up agents is the orchestrator's job.
 *
 * Instances are thread safe. {@link #close()} stops automatic rotation.
 */
public final class Selfauthority implements AutoCloseable {
    /** The identity broker used when none is given. */
    public static final String DEFAULT_BROKER = "identity.plus";

    private static final System.Logger LOG = System.getLogger(Selfauthority.class.getName());
    private static final Duration TIMEOUT = Duration.ofSeconds(40);

    private final MTLS_ID_Wallet agent_wallet;
    private final String broker;

    private final Rotating_Key_Manager key_manager = new Rotating_Key_Manager();
    private final SSLContext secure_context;
    private final HttpClient secure_http;
    private final HttpClient insecure_http;   // TLS without a client certificate (the server is still verified)

    private final List<Rotation_Listener> listeners = new CopyOnWriteArrayList<>();

    private final Object rotation_lock = new Object();                              // one rotation at a time: scheduled or manual, agent or service
    private ScheduledExecutorService rotation_scheduler;                            // created on first use, shut down by close()
    private ScheduledFuture<?> agent_rotation;
    private final List<ScheduledFuture<?>> dependent_rotations = new ArrayList<>(); // service rotations, which require the agent's
    private volatile MTLS_ID mtls_id = null;

    /**
     * An agent on the default broker, trusting the system's certificate authorities.
     *
     * @param agent  the wallet holding this agent's ID; it may still be empty
     * @see #Selfauthority(MTLS_ID_Wallet, String, List)
     */
    public Selfauthority(MTLS_ID_Wallet agent) {
        this(agent, DEFAULT_BROKER, List.of());
    }

    /**
     * An agent, with the ID found in the wallet if there is one. If the wallet is empty, the agent has
     * no ID until {@link #enroll(String)}; {@link #provision} does both in one call.
     *
     * @param agent_wallet  the wallet holding this agent's ID (required); it may still be empty
     * @param broker        the identity broker domain; null for {@value #DEFAULT_BROKER}
     * @param trust_store   PEM files with additional certificate authorities to trust for the broker's
     *                      servers, on top of the system ones; empty for none
     * @throws IllegalArgumentException if the wallet is missing
     * @throws Selfauthority_Exception  if the wallet cannot be read
     */
    public Selfauthority(MTLS_ID_Wallet agent_wallet, String broker, List<Path> trust_store) {
        if (agent_wallet == null) throw new IllegalArgumentException("The agent identity provider must be specified");
        this.agent_wallet = agent_wallet;
        this.broker = broker == null || broker.isBlank() ? DEFAULT_BROKER : broker;

        TrustManager[] trust = trust_managers(trust_store == null ? List.of() : trust_store);
        this.secure_context = ssl_context(new KeyManager[] { key_manager }, trust);
        this.secure_http    = http(secure_context);
        this.insecure_http  = http(ssl_context(null, trust));

        try {
            MTLS_ID stored = agent_wallet.load();
            if (stored != null) {
                key_manager.use(stored);
                mtls_id = stored;
            }
        } 
        catch (IOException e) {
            throw new Selfauthority_Exception("Unable to load the agent identity", 0, null, e);
        }
    }
    
    /**
    * Returns an agent with an ID: the one in the wallet, or a new one enrolled with the token, on the
    * default broker. The token source is only consulted when the wallet is empty.
    * The wallet's name is the agent name: it must be unique within the service (see {@link MTLS_ID_Wallet}).
    *
    * @param wallet          the wallet holding this agent's ID
    * @param token_supplier  supplies a single-use autoprovisioning token; called only if the wallet is empty
    * @return the agent, with an ID
    * @see #provision(MTLS_ID_Wallet, String, List, Supplier)
    */
   public static Selfauthority provision(MTLS_ID_Wallet wallet, Supplier<String> token_supplier) {
       return provision(wallet, null, List.of(), token_supplier);
   }

   /**
    * Returns an agent with an ID: the one in the wallet, or a new one enrolled with the token.
    * The token source is only consulted when the wallet is empty.
    *
    * Enrollment tokens are single use: a worker that enrolled before with a wallet that did not
    * survive (for example a container without a volume) needs a new token.
    *
    * @param agent_wallet    the wallet holding this agent's ID; its name is the agent name
    * @param broker          the identity broker domain; null for {@value #DEFAULT_BROKER}
    * @param trust_store     PEM files with additional certificate authorities to trust; empty for none
    * @param token_supplier  supplies a single-use autoprovisioning token; called only if the wallet is empty
    * @return the agent, with an ID
    * @throws IllegalStateException    if the wallet is empty and no token was supplied
    * @throws Selfauthority_Exception  if the enrollment fails
    */
   public static Selfauthority provision(MTLS_ID_Wallet agent_wallet, String broker, List<Path> trust_store, Supplier<String> token_supplier) {
       Selfauthority agent = new Selfauthority(agent_wallet, broker, trust_store);
       if (agent.has_id()) return agent;

       String token = token_supplier == null ? null : token_supplier.get();
       if (token == null || token.isBlank())
           throw new IllegalStateException("The wallet '" + agent_wallet.name() + "' holds no ID and no enrollment token was provided");

       try {
           agent.enroll(token.strip());
       } 
       catch (Selfauthority_Exception e) {
           throw new Selfauthority_Exception(
               "Enrollment failed for '" + agent_wallet.name() + "'. Enrollment tokens are single use: "
             + "if this worker enrolled before with a non-persistent wallet, it needs a new token (redeploy).",
               e.status(), e.body(), e);
       }
       
       return agent;
    }
   
   // ------------------------------------------------------------------ identity

    /**
     * Returns true once the agent has an ID, loaded from the wallet or enrolled.
     *
     * @return true once the agent has an ID, loaded from the wallet or enrolled
     */
    public boolean has_id() {
        return mtls_id != null;   // set after the key manager, so the identity is ready to present
    }

    /**
     * Enrolls this agent with a single-use autoprovisioning token, under the wallet's name. The new ID
     * is saved to the wallet, then used.
     *
     * @param autoprovisioning_token  the single-use token, for example from {@link #assist_enroll(String)}
     * @return the new agent ID
     * @throws Selfauthority_Exception if identity + does not issue an ID, or the call or the save fails
     */
    public MTLS_ID enroll(String autoprovisioning_token) {
        String body = Json.createObjectBuilder().add("autoprovisioning_token", autoprovisioning_token).build().toString();
        
        HttpResponse<String> response = send(insecure_http, "POST", endpoint() + "/agent/" + Identity_Plus_Utils.segment(agent_wallet.name()) + "/enroll?format=json", body);

        MTLS_ID identity = MTLS_ID.from_json(Identity_Plus_Utils.json(response.body()));
        if (!identity.issued()) throw new Selfauthority_Exception("Agent enrollment failed: " + identity.error(), response.statusCode(), response.body());
        
        activate_agent(identity);
        return identity;
    }

    /**
     * Renews the agent ID now, whether it is due or not. The new ID is saved to the wallet, then used.
     *
     * @return the new agent ID, or null if identity + did not issue one
     * @throws Selfauthority_Exception if the call or the save fails
     */
    public MTLS_ID renew() {
        return rotate_agent_id("renew");
    }

    /**
     * Renews the agent ID only if identity + considers it due. The new ID is saved to the wallet,
     * then used.
     *
     * @return the new agent ID, or null if no renewal was needed
     * @throws Selfauthority_Exception if the call or the save fails
     */
    public MTLS_ID update() {
        return rotate_agent_id("update");
    }

    /**
     * Creates a single-use autoprovisioning token another agent can enroll with: for this agent's
     * service, or for a service it has administrative rights on.
     *
     * @param service_name  the service the new agent will belong to
     * @return the autoprovisioning token
     * @throws Selfauthority_Exception if identity + refuses or the call fails
     */
    public String assist_enroll(String service_name) {
        HttpResponse<String> response = mtls_http_call("POST", endpoint() + "/service/" + Identity_Plus_Utils.segment(service_name) + "/assist", "");

        if(response.statusCode() / 100 != 2) throw new Selfauthority_Exception("Unable to assist: " + service_name, response.statusCode(), response.body());

        JsonObject o = Identity_Plus_Utils.json(response.body());
        return o.getString("autoprovisioning_token", null);
    }

    // ------------------------------------------------------------------ automatic rotation

    /**
     * Calls {@link #update()} periodically on a daemon thread. Failures are logged and retried next
     * time. Does nothing if automatic rotation is already enabled.
     *
     * Service ID rotation ({@link Perimeter#enable_autorotation(Duration)}) can only be enabled while
     * this runs: a service ID is issued with the agent ID, and rotating a service (often with load
     * balancers and other dependencies to reload) while the agent ID is left to expire makes no sense.
     * If agents are rotated outside this library, rotate the service ID the same way.
     *
     * @param every  the time between two checks; identity + decides whether a renewal is due
     */
    public synchronized void enable_autorotation(Duration every) {
        if (agent_rotation != null) return;

        agent_rotation = schedule(() -> {
            try {
                update();
            }
            catch (RuntimeException e) {
                LOG.log(Level.WARNING, "Automatic certificate rotation failed, retrying in " + every, e);
            }
        }, every);
    }

    /** Stops automatic rotation of the agent ID, and of any service ID rotated by a Perimeter on this agent. */
    public synchronized void disable_autorotation() {
        if (agent_rotation != null) agent_rotation.cancel(false);
        agent_rotation = null;

        dependent_rotations.forEach(f -> f.cancel(false));
        dependent_rotations.clear();
    }

    /**
     * Returns true while the agent ID is rotated automatically.
     *
     * @return true while the agent ID is rotated automatically
     */
    public synchronized boolean is_autorotating() {
        return agent_rotation != null;
    }

    /**
     * Registers a listener, called after each rotation of the agent ID and of service IDs issued
     * through a {@link Perimeter} on this agent.
     *
     * @param listener  the listener
     */
    public void on_rotation(Rotation_Listener listener) {
        listeners.add(listener);
    }

    /** Stops all automatic rotation, agent and service, and its thread. The agent remains usable. */
    @Override
    public synchronized void close() {
        disable_autorotation();
        if (rotation_scheduler != null) rotation_scheduler.shutdownNow();
        rotation_scheduler = null;
    }

    /**
     * Schedules a service rotation for {@link Perimeter}; it stops when the agent's rotation is disabled.
     *
     * @param r      the rotation task
     * @param every  the time between two runs
     * @return the scheduled task
     * @throws IllegalStateException if the agent's automatic rotation is not enabled
     */
    synchronized ScheduledFuture<?> schedule_dependent_rotation(Runnable r, Duration every) {
        if (agent_rotation == null)
            throw new IllegalStateException("Enable the agent's autorotation first: service IDs are issued with the agent ID");

        ScheduledFuture<?> f = schedule(r, every);
        dependent_rotations.add(f);
        return f;
    }

    /**
     * Runs a rotation under the rotation lock, so two rotations (scheduled or manual, agent or
     * service) never interleave their save and use.
     *
     * @param <T>       the result type
     * @param rotation  the rotation
     * @return the rotation's result
     */
    <T> T rotating(Supplier<T> rotation) {
        synchronized (rotation_lock) {
            return rotation.get();
        }
    }

    /** Schedules a periodic task on the rotation thread, creating it on first use. Callers hold the monitor. */
    private ScheduledFuture<?> schedule(Runnable r, Duration every) {   // callers hold the monitor
        if (rotation_scheduler == null) {
            rotation_scheduler = Executors.newSingleThreadScheduledExecutor(t -> {
                Thread thread = new Thread(t, "selfauthority-rotation");
                thread.setDaemon(true);
                return thread;
            });
        }
        return rotation_scheduler.scheduleWithFixedDelay(r, every.toMillis(), every.toMillis(), TimeUnit.MILLISECONDS);
    }
    
    // ------------------------------------------------------------------ calls returning the raw body, as in the CLI

    /**
     * Asks identity + how it sees this connection: with the agent ID if there is one, falling back to
     * a connection without a client certificate.
     *
     * @return the response body, as the CLI prints it
     * @throws Selfauthority_Exception if the call fails
     */
    public String connection_type() {
        if (has_id()) {
            try {
                HttpResponse<String> response = send(secure_http, "GET", endpoint() + "/session/connection-type", null);
                return response.body();
            } 
            catch (Selfauthority_Exception secure_failed) {
                LOG.log(Level.DEBUG, "mTLS connection-type call failed, retrying without client certificate", secure_failed);
            }
        }
        
        HttpResponse<String> response = send(insecure_http, "GET", endpoint() + "/session/connection-type", null);
        return response.body();
    }

    /**
     * Returns the agents of this agent's selfauthority, as the response body (as the CLI prints it).
     *
     * @return the agents of this agent's selfauthority, as the response body (as the CLI prints it)
     * @throws Selfauthority_Exception if the call fails
     */
    public String agents(){
        HttpResponse<String> response = mtls_http_call("GET",  endpoint() + "/selfauthority/this/agents", null);
        return response.body();
    }
    
    /**
     * Revokes the ID of another agent of this selfauthority.
     *
     * @param agent_name  the agent
     * @return the response body, as the CLI prints it
     * @throws Selfauthority_Exception if the call fails
     */
    public String revoke(String agent_name){ 
        HttpResponse<String> response = mtls_http_call("POST", endpoint() + "/agent/" + Identity_Plus_Utils.segment(agent_name) + "/revoke", "");
        return response.body();
    }
    
    /**
     * Locks another agent of this selfauthority: its ID is refused until it is cleared.
     *
     * @param agent_name  the agent
     * @return the response body, as the CLI prints it
     * @throws Selfauthority_Exception if the call fails
     */
    public String lock(String agent_name){ 
        HttpResponse<String> response = mtls_http_call("POST", endpoint() + "/agent/" + Identity_Plus_Utils.segment(agent_name) + "/lock", "");
        return response.body();
    }
    
    /**
     * Clears a lock on another agent of this selfauthority.
     *
     * @param agent_name  the agent
     * @return the response body, as the CLI prints it
     * @throws Selfauthority_Exception if the call fails
     */
    public String clear(String agent_name){ 
        HttpResponse<String> response = mtls_http_call("POST", endpoint() + "/agent/" + Identity_Plus_Utils.segment(agent_name) + "/clear", "");
        return response.body();
    }
    
    // ------------------------------------------------------------------ mTLS for everyone

    /**
     * Returns an HttpClient that presents the agent ID, including after rotations; safe to keep and share.
     *
     * @return an HttpClient that presents the agent ID, including after rotations; safe to keep and share
     */
    public HttpClient mtls_http_client() { 
        return secure_http; 
    }

    /**
     * Returns the SSLContext behind {@link #mtls_http_client()}, for other HTTP clients, gRPC, JDBC and so on.
     *
     * @return the SSLContext behind {@link #mtls_http_client()}, for other HTTP clients, gRPC, JDBC and so on
     */
    public SSLContext mtls_context() { 
        return secure_context; 
    }

    // ------------------------------------------------------------------ internals

    /**
     * Returns the base URL of the selfauthority v2 API: {@code https://selfauthority.<broker>/api/rest/v2}.
     *
     * @return the base URL of the selfauthority v2 API: {@code https://selfauthority.<broker>/api/rest/v2}
     */
    public String endpoint() {
        return "https://selfauthority." + broker() + "/api/rest/v2";
    }

    /**
     * Returns the identity broker domain.
     *
     * @return the identity broker domain
     */
    public String broker() {
        return this.broker;
    }
    /**
     * Calls any URL with the agent ID, with a JSON content type.
     *
     * @param method  the HTTP method
     * @param url     the URL
     * @param body    the request body; null or empty for none
     * @return the response, whatever its status
     * @throws IllegalStateException    if the agent has no ID
     * @throws Selfauthority_Exception  if no response was received (status 0)
     */
    public HttpResponse<String> mtls_http_call(String method, String url, String body) {
        return mtls_http_call(method, url, body, Map.of());
    }
    
    /**
     * Calls any URL with the agent ID. Neither the body nor the headers are logged.
     *
     * @param method   the HTTP method
     * @param url      the URL
     * @param body     the request body; null or empty for none
     * @param headers  request headers; Content-Type defaults to application/json
     * @return the response, whatever its status
     * @throws IllegalStateException    if the agent has no ID
     * @throws Selfauthority_Exception  if no response was received (status 0)
     */
    public HttpResponse<String> mtls_http_call(String method, String url, String body, Map<String, String> headers) {
        if (!has_id()) throw new IllegalStateException("No agent identity: enroll first");
        return send(secure_http, method, url, body, headers);
    }

    /**
     * As {@link #mtls_http_call(String, String, String)}, without blocking a thread while waiting for
     * the response. Transport failures complete the future exceptionally (IOException), as with
     * {@link HttpClient#sendAsync}.
     *
     * @param method  the HTTP method
     * @param url     the URL
     * @param body    the request body; null or empty for none
     * @return the response, when it arrives
     * @throws IllegalStateException if the agent has no ID
     */
    public CompletableFuture<HttpResponse<String>> mtls_http_call_async(String method, String url, String body) {
        if (!has_id()) throw new IllegalStateException("No agent identity: enroll first");
        return secure_http.sendAsync(request(method, url, body, Map.of()), HttpResponse.BodyHandlers.ofString());
    }

    /**
     * Returns the agent ID in use, or null if there is none yet; it contains secret material.
     *
     * @return the agent ID in use, or null if there is none yet; it contains secret material
     */
    public MTLS_ID mtls_id() {
        return mtls_id;
    }
    
    /** Asks identity + for a new agent ID ("renew" or "update") and, if one is issued, saves and uses it. */
    private MTLS_ID rotate_agent_id(String verb) {
        return rotating(() -> {
            HttpResponse<String> response = mtls_http_call("POST", endpoint() + "/agent/this/" + verb + "?format=json", "");
            MTLS_ID identity = MTLS_ID.from_json(Identity_Plus_Utils.json(response.body()));

            if(!identity.issued()) {
                notify(Rotation_Event.AGENT_NOOP, identity);
                LOG.log(Level.INFO, "Agent ID was not rotated: " + identity.error());
                return null;
            }
            else activate_agent(identity);

            return identity;
        });
    }

    /**
     * Saves the new agent ID, then uses it, then notifies the listeners. Save first: identity +
     * revokes the previous certificate once the new one is used.
     *
     * @param identity  the new agent ID
     * @throws Selfauthority_Exception if the ID cannot be saved; the previous ID then stays in use
     */
    void activate_agent(MTLS_ID identity) {   // package-private for tests
        try {
            agent_wallet.save(identity);
        } 
        catch (IOException e) {
            throw new Selfauthority_Exception("Unable to save the identity for " + agent_wallet.name() + "; the previous identity stays in use", 0, null, e);
        }
        
        key_manager.use(identity);
        forget_sessions();
        this.mtls_id = identity;
        
        notify(Rotation_Event.AGENT, identity);
    }

    /**
     * A resumed TLS session carries the certificate it was created with, without a new handshake.
     * Dropping the cached sessions forces the next connection to present the new identity.
     */
    private void forget_sessions() {
        SSLSessionContext sessions = secure_context.getClientSessionContext();
        
        for (Enumeration<byte[]> ids = sessions.getIds(); ids.hasMoreElements(); ) {
            SSLSession session = sessions.getSession(ids.nextElement());
            if (session != null) session.invalidate();
        }
    }

    /**
     * Notifies the rotation listeners; a failing listener is logged and does not stop the others.
     *
     * @param kind      which ID was checked, and whether it was rotated
     * @param identity  the new ID, or for a no-op the response without an ID
     */
    void notify(Rotation_Event kind, MTLS_ID identity) {
        for (Rotation_Listener l : listeners) {
            try {
                l.rotated(kind, identity);
            } 
            catch (RuntimeException e) {
                LOG.log(Level.WARNING, "Rotation listener failed", e);
            }
        }
    }

    /** Sends a request without extra headers. */
    private static HttpResponse<String> send(HttpClient http, String method, String url, String body) {
        return send(http, method, url, body, Map.of());
    }

    /** Sends a request; a transport failure becomes a Selfauthority_Exception with status 0. */
    private static HttpResponse<String> send(HttpClient http, String method, String url, String body, Map<String, String> headers) {
        HttpRequest request = request(method, url, body, headers);

        try {
            return http.send(request, HttpResponse.BodyHandlers.ofString());
        }
        catch (IOException e) {
            throw new Selfauthority_Exception("Error during HTTPS call to " + url + ": " + e.getMessage(), 0, null, e);
        }
        catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new Selfauthority_Exception("Interrupted while calling " + url, 0, null, e);
        }
    }

    /** Builds a request with the timeout and the content type; logs the method and URL only. */
    private static HttpRequest request(String method, String url, String body, Map<String, String> headers) {
        HttpRequest.Builder builder = HttpRequest.newBuilder(URI.create(url))
                .timeout(TIMEOUT)
                .method(method, body == null || body.isEmpty()
                        ? HttpRequest.BodyPublishers.noBody()
                        : HttpRequest.BodyPublishers.ofString(body));

        boolean has_content_type = false;
        for (Map.Entry<String, String> h : headers.entrySet()) {
            builder.header(h.getKey(), h.getValue());
            if (h.getKey().equalsIgnoreCase("Content-Type")) has_content_type = true;
        }
        
        if (!has_content_type) builder.header("Content-Type", "application/json");

        LOG.log(Level.DEBUG, () -> method + " " + url);   // never the body or headers: they may carry tokens or keys
        return builder.build();
    }
    
    /** An HttpClient on the given TLS context, with the connect timeout. */
    private static HttpClient http(SSLContext context) {
        return HttpClient.newBuilder().sslContext(context).connectTimeout(TIMEOUT).build();
    }

    /** A TLS context; with no key managers, no client certificate is presented. */
    private static SSLContext ssl_context(KeyManager[] keys, TrustManager[] trust) {
        try {
            SSLContext context = SSLContext.getInstance("TLS");
            context.init(keys, trust, null);
            return context;
        } 
        catch (GeneralSecurityException e) {
            throw new IllegalStateException("Unable to initialize TLS", e);
        }
    }

    /** System trust store, plus any additional PEM CA certificates. */
    private static TrustManager[] trust_managers(List<Path> extra) {
        try {
            TrustManagerFactory system = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
            system.init((KeyStore) null);
            if (extra.isEmpty()) return system.getTrustManagers();

            KeyStore combined = KeyStore.getInstance(KeyStore.getDefaultType());
            combined.load(null, null);
            int i = 0;
            for (TrustManager tm : system.getTrustManagers())
                if (tm instanceof X509TrustManager x)
                    for (X509Certificate ca : x.getAcceptedIssuers()) combined.setCertificateEntry("system-" + i++, ca);

            CertificateFactory cf = CertificateFactory.getInstance("X.509");
            for(Path pem : extra) try (InputStream in = Files.newInputStream(pem)) {
                for (Certificate ca : cf.generateCertificates(in)) combined.setCertificateEntry("extra-" + i++, ca);
            }

            TrustManagerFactory tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
            tmf.init(combined);
            
            return tmf.getTrustManagers();
        }
        catch (IOException | GeneralSecurityException e) {
            throw new IllegalStateException("Unable to load the trust store", e);
        }
    }
}
