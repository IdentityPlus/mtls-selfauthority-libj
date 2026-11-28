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
import java.util.Enumeration;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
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
 * Java client for the identity + selfauthority v2 REST API.
 *
 * The agent identity comes from an {@link MTLS_ID_Wallet}; {@link #enroll(String)} obtains one if the
 * provider is empty. {@link #http_client()} and {@link #ssl_context()} make that identity available for
 * any other mTLS call, and follow rotations automatically.
 */
public final class Selfauthority implements AutoCloseable {
    public static final String DEFAULT_BROKER = "identity.plus";

    private static final System.Logger LOG = System.getLogger(Selfauthority.class.getName());
    private static final Duration TIMEOUT = Duration.ofSeconds(40);

    private final MTLS_ID_Wallet agent_wallet;
    private final String broker;

    private final Rotating_Key_Manager key_manager = new Rotating_Key_Manager();
    private final SSLContext secure_context;
    private final HttpClient secure_http;
    private final HttpClient insecure_http;

    private final List<Rotation_Listener> listeners = new CopyOnWriteArrayList<>();
    private ScheduledExecutorService rotation_scheduler;
    private MTLS_ID mtls_id = null;

    /** Agent identity only, default broker, publicly trusted servers. */
    public Selfauthority(MTLS_ID_Wallet agent) {
        this(agent, DEFAULT_BROKER, List.of());
    }

    /**
     * @param agent_wallet        provider of this worker's agent identity (required)
     * @param service_wallet      provider of the service identity; null if this worker does not manage one
     * @param broker       identity broker domain; null for {@value #DEFAULT_BROKER}
     * @param trust_store  additional PEM CA certificates to trust on top of the system ones; empty for none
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
    * Returns an agent with an ID: the one in the wallet, or a new one enrolled with the token.
    * The token source is only consulted when the wallet is empty.
    */
   public static Selfauthority provision(MTLS_ID_Wallet wallet, Supplier<String> token_supplier) {
       return provision(wallet, null, List.of(), token_supplier);
   }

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

    /** True once the client has an agent identity, loaded or enrolled. */
    public boolean has_id() { 
        return key_manager.has_id();
    }

    /**
     * Enrolls this agent with a single-use autoprovisioning token, saves the identity through the
     * provider and starts using it.
     */
    public MTLS_ID enroll(String autoprovisioning_token) {
        String body = Json.createObjectBuilder().add("autoprovisioning_token", autoprovisioning_token).build().toString();
        
        HttpResponse<String> response = send(insecure_http, "POST", endpoint() + "/agent/" + Identity_Plus_Utils.segment(agent_wallet.name()) + "/enroll?format=json", body);

        MTLS_ID identity = MTLS_ID.from_json(Identity_Plus_Utils.json(response.body()));
        if (!identity.issued()) throw new RuntimeException("Agent enrollment failed: " + identity.error());
        
        activate_agent(identity);
        return identity;
    }

    /** Renews the agent certificate unconditionally. */
    public MTLS_ID renew() {
        return rotate_agent_id("renew");
    }

    /**
     * Renews the agent certificate only if identity + considers it due.
     * @return the new identity, or null if no renewal was needed
     */
    public MTLS_ID update() {
        return rotate_agent_id("update");
    }

    /** Generates an autoprovisioning token another agent can enroll with. */
    public String assist_enroll(String service_name) {
        HttpResponse<String> response = mtls_http_call("POST", endpoint() + "/service/" + Identity_Plus_Utils.segment(service_name) + "/assist", "");

        if(response.statusCode() / 100 != 2) throw new Selfauthority_Exception("Unable to assist: " + service_name, response.statusCode(), response.body());

        JsonObject o = Identity_Plus_Utils.json(response.body());
        return o.getString("autoprovisioning_token", null);
    }

    // ------------------------------------------------------------------ automatic rotation

    /** Calls {@link #update()} periodically on a daemon thread. Failures are logged and retried next time. */
    public synchronized void enable_autorotation(Duration every) {
        if (rotation_scheduler != null) return;
        
        rotation_scheduler = Executors.newSingleThreadScheduledExecutor(r -> {
            Thread t = new Thread(r, "selfauthority-rotation");
            t.setDaemon(true);
            return t;
        });
        
        schedule_rotation(() -> {
            try {
                update();
            } 
            catch (RuntimeException e) {
                LOG.log(Level.WARNING, "Automatic certificate rotation failed, retrying in " + every, e);
            }
        }, every);
    }

    public synchronized void dsable_autorotation() {
        if (rotation_scheduler != null) rotation_scheduler.shutdownNow();
        rotation_scheduler = null;
    }

    public void on_rotation(Rotation_Listener listener) {
        listeners.add(listener);
    }

    @Override
    public void close() {
        dsable_autorotation();
    }

    void schedule_rotation(Runnable r, Duration every) {
        if(rotation_scheduler == null) throw new RuntimeException("Scheduler not started");
        rotation_scheduler.scheduleWithFixedDelay(r, every.toMillis(), every.toMillis(), TimeUnit.MILLISECONDS);        
    }
    
    // ------------------------------------------------------------------ calls returning the raw body, as in the CLI

    /** Tries mTLS first, falls back to a plain TLS connection. */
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

    public String agents(){
        HttpResponse<String> response = mtls_http_call("GET",  endpoint() + "/selfauthority/this/agents", null);
        return response.body();
    }
    
    public String revoke(String agent_name){ 
        HttpResponse<String> response = mtls_http_call("POST", endpoint() + "/agent/" + Identity_Plus_Utils.segment(agent_name) + "/revoke", "");
        return response.body();
    }
    
    public String lock(String agent_name){ 
        HttpResponse<String> response = mtls_http_call("POST", endpoint() + "/agent/" + Identity_Plus_Utils.segment(agent_name) + "/lock", "");
        return response.body();
    }
    
    public String clear(String agent_name){ 
        HttpResponse<String> response = mtls_http_call("POST", endpoint() + "/agent/" + Identity_Plus_Utils.segment(agent_name) + "/clear", "");
        return response.body();
    }
    
    // ------------------------------------------------------------------ mTLS for everyone

    /** An HttpClient that presents the agent identity, including future rotations. Safe to keep and share. */
    public HttpClient mtls_http_client() { 
        return secure_http; 
    }

    /** The SSLContext behind {@link #http_client()}, for other HTTP clients, gRPC, JDBC and so on. */
    public SSLContext mtls_context() { 
        return secure_context; 
    }

    // ------------------------------------------------------------------ internals

    public String endpoint() {
        return "https://selfauthority." + broker() + "/api/rest/v2";
    }

    public String broker() {
        return this.broker;
    }
    public HttpResponse<String> mtls_http_call(String method, String url, String body) {
        return mtls_http_call(method, url, body, Map.of());
    }
    
    public HttpResponse<String> mtls_http_call(String method, String url, String body, Map<String, String> headers) {
        if (!has_id()) throw new IllegalStateException("No agent identity: enroll first");
        return send(secure_http, method, url, body, headers);
    }

    public MTLS_ID mtls_id() {
        return mtls_id;
    }
    
    private MTLS_ID rotate_agent_id(String verb) {
        HttpResponse<String> response = mtls_http_call("POST", endpoint() + "/agent/this/" + verb + "?format=json", "");
        MTLS_ID identity = MTLS_ID.from_json(Identity_Plus_Utils.json(response.body()));

        if(!identity.issued()) {
            LOG.log(Level.INFO, "Agent ID was not rotated: " + identity.error());
            return null;
        }
        else activate_agent(identity);
        
        return identity;
    }

    /** Save first, then use: identity + revokes the previous certificate once the new one is used. */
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

    private static HttpResponse<String> send(HttpClient http, String method, String url, String body) {
        return send(http, method, url, body, Map.of());
    }

    private static HttpResponse<String> send(HttpClient http, String method, String url, String body, Map<String, String> headers) {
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

        HttpRequest request = builder.build();
        LOG.log(Level.DEBUG, () -> method + " " + url);   // never the body or headers: they may carry tokens or keys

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
    
    private static HttpClient http(SSLContext context) {
        return HttpClient.newBuilder().sslContext(context).connectTimeout(TIMEOUT).build();
    }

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
