# Identity Plus Selfauthority Client for Java

A Java client for the identity + v2 REST API. It gives a Java workload an identity of its own and
lets a Java service find out who its clients are, both through mutual TLS (mTLS) certificates
issued by identity +.

The library has two parts:

| Part | Class | Host it talks to | What it does |
|---|---|---|---|
| **Selfauthority** (the agent) | `identity.plus.Selfauthority` | `selfauthority.<broker>` | Identity lifecycle: enrolls this workload, keeps its ID rotated, makes it available for any mTLS connection, manages other agents |
| **Perimeter** (the service) | `identity.plus.Perimeter` | `perimeter.<broker>` | Access control: tells a service who a client is, handles clients that can only be identified through a redirect, binds local accounts; also manages the service ID |

A `Perimeter` always acts through a `Selfauthority`. A `Selfauthority` works on its own.

## What it does

**As an agent** (`Selfauthority`), the library:

- **provisions the workload**: enrolls it with a single-use token the first time, and reuses the stored ID afterwards ([Provisioning](#provisioning-an-agent));
- **keeps the agent ID rotated automatically**, saving each new ID before using it, so the workload never presents a revoked certificate ([Rotation](#rotation));
- **lends the agent ID to any mTLS client**: a `java.net.http.HttpClient` and an `SSLContext` that follow rotations without being rebuilt ([mTLS connections](#using-the-agent-id-for-other-mtls-connections));
- **manages other agents**: lists, revokes and locks them, and creates enrollment tokens for new ones ([Managing agents](#managing-agents)).

**As a service** (`Perimeter`), the library:

- **identifies clients by their certificate** and returns what identity + knows about them ([Journey 1](#journey-1-mtls-without-redirects));
- **caches identities**: most requests are answered without calling identity +, frequently used identities are refreshed in the background, and known identities keep working during an outage of the broker ([how the cache works](#journey-1-mtls-without-redirects), [the store](#the-key-value-store));
- **identifies clients without mTLS**, through a redirect to identity +, protected against login CSRF ([Journey 2](#journey-2-redirect-for-setups-without-mtls));
- **binds local accounts** to identities ([Binding](#binding-local-accounts));
- **manages the service ID** and the trust chain, with automatic rotation where the agent operates the endpoint ([The service ID](#the-service-id)).

**Built for deployment:** wallets and stores are interfaces (files, memory, Redis or anything else), several workers can share one store, and the only dependency is Jakarta JSON Processing.

---

## Contents

1. [Requirements](#requirements)
2. [Concepts](#concepts)
3. [Part I: Selfauthority (the agent)](#part-i-selfauthority-the-agent)
   - [Provisioning an agent](#provisioning-an-agent)
   - [Wallets: where the agent ID lives](#wallets-where-the-agent-id-lives)
   - [Rotation](#rotation)
   - [Using the agent ID for other mTLS connections](#using-the-agent-id-for-other-mtls-connections)
   - [Managing agents](#managing-agents)
4. [Part II: Perimeter (the service)](#part-ii-perimeter-the-service)
   - [Setting up a Perimeter](#setting-up-a-perimeter)
   - [The service ID](#the-service-id)
   - [The two client journeys](#the-two-client-journeys)
   - [Journey 1: mTLS, without redirects](#journey-1-mtls-without-redirects)
   - [Journey 2: redirect, for setups without mTLS](#journey-2-redirect-for-setups-without-mtls)
   - [Binding local accounts](#binding-local-accounts)
   - [The key-value store](#the-key-value-store)
5. [Errors and failure behaviour](#errors-and-failure-behaviour)
6. [Security rules](#security-rules)
7. [API reference](#api-reference)

---

## Requirements

- Java 17 or later.
- Jakarta JSON Processing: the API at compile time, an implementation at runtime. No other dependencies.

```xml
<dependency>
    <groupId>jakarta.json</groupId>
    <artifactId>jakarta.json-api</artifactId>
    <version>2.1.3</version>
</dependency>
<dependency>
    <groupId>org.eclipse.parsson</groupId>
    <artifactId>parsson</artifactId>
    <version>1.1.7</version>
    <scope>runtime</scope>
</dependency>
```

The library itself is `identity.plus:selfauthority-client` (build it with `mvn install`).

To run the end-to-end test suite against a live broker, see [TESTING.md](TESTING.md).

---

## Concepts

| Term | Meaning |
|---|---|
| **identity** | The permanent thing: a person, an organization, a workload. |
| **ID** | The short-lived document that points to an identity: an X.509 certificate with its private key (`MTLS_ID`). IDs are rotated; the identity stays. |
| **broker** | The identity + domain the library talks to, `identity.plus` by default. |
| **selfauthority** | The identity provider. It issues IDs. |
| **agent** | A workload holding its own ID and acting with it: one `Selfauthority` instance. Each worker of a service is a separate agent. |
| **service** | What clients connect to. A service has one **service ID** (for its endpoint, for example the load balancer) and any number of agents (its workers). |
| **wallet** | Where an ID is kept between uses (`MTLS_ID_Wallet`, `MTLS_Service_ID_Wallet`). |
| **profile** | What identity + knows about the identity behind a client certificate, as seen by the service (`Identity_Profile`). |
| **intent** | A short-lived, single-use reference used when the service cannot see the client certificate: the user is redirected to identity + to complete it. |

Two rules that the rest of this manual relies on:

- **Agents are independent.** Each agent enrolls, rotates and is revoked on its own, and **each agent name must be unique within the service** (`service-worker-1`, `service-worker-2`, ...). Two agents with the same name replace each other's IDs, and each rotation revokes the certificate the other is using.
- **Save before use.** identity + revokes the previous certificate as soon as the new one is used, so a new ID is always saved to its wallet before it is used. A wallet must therefore be durable.

---

# Part I: Selfauthority (the agent)

## Provisioning an agent

An agent needs an ID. The first time, it gets one by **enrolling** with an **autoprovisioning token**: a single-use token created in identity + (or by another agent, see [`assist_enroll`](#managing-agents)). The agent chooses its own name; the token does not fix it.

`Selfauthority.provision` does everything in one call: it uses the ID in the wallet if there is one, and otherwise enrolls with the token.

```java
import identity.plus.Selfauthority;
import identity.plus.selfauthority.util.Filesystem_ID_Wallet;

Selfauthority agent = Selfauthority.provision(
        Filesystem_ID_Wallet.agent(Path.of("/var/lib/my-service"), "my-service-worker-1"),
        () -> System.getenv("IDP_AUTOPROVISIONING_TOKEN"));   // called only if the wallet is empty
```

With a different broker, or extra certificate authorities to trust for the broker's servers (for example a test broker):

```java
Selfauthority agent = Selfauthority.provision(
        Filesystem_ID_Wallet.agent(Path.of("/var/lib/my-service"), "my-service-worker-1"),
        "my-broker.example",                                     // null for identity.plus
        List.of(Path.of("/etc/my-service/broker-ca.pem")),       // List.of() for none
        () -> System.getenv("IDP_AUTOPROVISIONING_TOKEN"));
```

Things to know:

- **Tokens are single use.** If a worker enrolled before with a wallet that did not survive (a container without a persistent volume, for example), it needs a new token. `provision` says so in its error message.
- Without a token and with an empty wallet, `provision` throws `IllegalStateException`.
- The step-by-step equivalent is `new Selfauthority(wallet)`, then `has_id()`, then `enroll(token)`.

## Wallets: where the agent ID lives

`Filesystem_ID_Wallet` keeps the ID in the same layout as the selfauthority CLI:

```
<folder>/<agent name>.p12        PKCS#12 bundle (certificate + private key)   0600
<folder>/<agent name>.password   its password                                 0600
<folder>/<agent name>.key        private key, PEM                             0600
<folder>/<agent name>.cer        certificate, PEM                             0644
```

Every file is written atomically (temporary file, then rename). Several agents may share a folder, as long as their names differ.

To keep IDs elsewhere (memory, an encrypted file, a secret store, Redis), implement `MTLS_ID_Wallet`:

```java
public interface MTLS_ID_Wallet {
    String name();                                    // the agent name, unique within the service
    MTLS_ID load() throws IOException;                // null if nothing is stored yet
    void save(MTLS_ID identity) throws IOException;   // must be durable when it returns
}
```

Rules for implementations:

- Store each agent's ID under its own key (in a shared store, key it by agent name), and only ever load it in that agent.
- `save` must be durable when it returns: the previous certificate is revoked once the new one is used.
- An `MTLS_ID` contains secret material. Its `toString()` redacts it; do not log its fields.

## Rotation

| Method | What it does | Returns |
|---|---|---|
| `agent.update()` | Renews the agent ID **only if identity + considers it due** | the new `MTLS_ID`, or `null` if no renewal was needed |
| `agent.renew()` | Renews the agent ID **now** | the new `MTLS_ID`, or `null` if none was issued |
| `agent.enable_autorotation(Duration every)` | Calls `update()` every `every`, on a daemon thread. Failures are logged and retried at the next run | |
| `agent.disable_autorotation()` | Stops it (and any service ID rotation that depends on it, see [The service ID](#the-service-id)) | |
| `agent.close()` | Stops all automatic rotation and its thread | |

```java
agent.enable_autorotation(Duration.ofHours(6));   // identity + decides when a renewal is due
```

On every rotation the library, in this order:

1. saves the new ID to the wallet;
2. starts presenting it, and drops cached TLS sessions (a resumed session would otherwise present the old certificate);
3. notifies the rotation listeners with `Rotation_Event.AGENT` or `Rotation_Event.SERVICE` and the new ID.

When a check issues no new ID, usually because no renewal is due, listeners are notified with `Rotation_Event.AGENT_NOOP` or `Rotation_Event.SERVICE_NOOP`. The `MTLS_ID` passed then holds no key material: `issued()` is false, and `error()` says why nothing was issued.

Connections that are already open keep the certificate they were opened with until they close. Rotations never overlap: scheduled and manual, agent and service, they run one at a time.

To react to a rotation, for example to reload a component that reads the ID from disk:

```java
agent.on_rotation((kind, id) -> {
    switch (kind) {
        case SERVICE      -> reload_tls_terminator();
        case AGENT_NOOP,
             SERVICE_NOOP -> log.debug(kind + ": " + id.error());   // not rotated, and why
        default           -> { }
    }
});
```

The library never revokes its own agent ID. Removing agents that are gone is the orchestrator's job (see `revoke` below).

## Using the agent ID for other mTLS connections

The agent ID can authenticate the workload anywhere mTLS is accepted. Both objects below present the newest ID after each rotation, without being rebuilt: keep them and share them.

```java
HttpClient http = agent.mtls_http_client();   // java.net.http.HttpClient
SSLContext tls  = agent.mtls_context();       // for OkHttp, gRPC, JDBC drivers, ...
```

For one-off calls with the agent ID:

```java
HttpResponse<String> r = agent.mtls_http_call("GET", "https://api.example.com/data", null);
HttpResponse<String> r = agent.mtls_http_call("POST", url, json_body, Map.of("X-Request-Id", id));
CompletableFuture<HttpResponse<String>> f = agent.mtls_http_call_async("GET", url, null);
```

These return the response whatever its status. They throw `Selfauthority_Exception` (status 0) only when no response was received, and `IllegalStateException` if the agent has no ID yet. Bodies and headers are never logged.

## Managing agents

These calls return the raw response body, as the selfauthority CLI prints it.

| Method | What it does |
|---|---|
| `agent.agents()` | Lists the agents of this agent's selfauthority |
| `agent.revoke(name)` | Revokes another agent's ID |
| `agent.lock(name)` / `agent.clear(name)` | Locks another agent, and clears the lock |
| `agent.assist_enroll(service_name)` | Creates a single-use autoprovisioning token for a new agent of this service, or of a service this agent's service has administrative rights on |
| `agent.connection_type()` | Asks identity + how it sees the connection (with the agent ID if there is one) |

---

# Part II: Perimeter (the service)

## Setting up a Perimeter

```java
import identity.plus.Perimeter;
import identity.plus.selfauthority.util.Filesystem_ID_Wallet;
import identity.plus.selfauthority.util.Mem_Perimeter_KV_Store;

Perimeter perimeter = new Perimeter(
        agent,                                                   // the Selfauthority to act through
        Filesystem_ID_Wallet.service(Path.of("/var/lib/my-service")),   // service ID in <dir>/service-id/
        new Mem_Perimeter_KV_Store(
                Duration.ofMinutes(5),    // risk window
                Duration.ofHours(2),      // async window
                Duration.ofHours(48)));   // retention
```

- The **service wallet** may be `null` if this worker does not manage the service ID.
- The **store** caches profiles and keeps intents. `Mem_Perimeter_KV_Store` is for a single worker; with several workers, use a shared store (see [The key-value store](#the-key-value-store)).

## The service ID

> [!NOTE]
> **Most workers do not need the service ID.** The service ID, and its rotation, are only needed by
> the agent that manages the server certificate of the service endpoint:
> - in stand-alone and peer-to-peer deployments, where the worker terminates TLS itself;
> - behind a load balancer, only if the agent operates the load balancer itself (for example an mTLS
>   gateway). Such an agent should be separate from the regular worker agents, with its own enrollment.
>
> Workers behind a load balancer they do not operate pass `null` as the service wallet, and never
> enable service ID rotation.

There is one service ID per service. It identifies the service endpoint (for example the load balancer), while each worker behind it has its own agent ID. The service name is configured in identity + and arrives with the issued ID, so the service wallet needs no name.

```java
MTLS_ID id = perimeter.update_service_identity();   // only if due; null otherwise
MTLS_ID id = perimeter.renew_service_identity();    // now
MTLS_ID id = perimeter.issue_service_identity("issue");

String pem = perimeter.get_trust_chain();           // the CAs that issue client IDs, saved to the wallet

perimeter.revoke_service_identity();                // this service's ID
perimeter.revoke_service_identity("other.example"); // a service this one has administrative rights on
```

`Filesystem_Service_ID_Wallet` stores the service ID as `service-id/<service name>.p12|.password|.key|.cer` and the trust chain as `service-id/identity-plus-root-ca.cer`. Rotation listeners are notified with `Rotation_Event.SERVICE`.

Automatic rotation of the service ID **requires the agent's automatic rotation**, and stops with it:

```java
agent.enable_autorotation(Duration.ofHours(6));
perimeter.enable_autorotation(Duration.ofHours(6));   // throws IllegalStateException if the agent's is off
```

A service ID is issued with the agent ID, so a service whose agent ID expires cannot rotate its service ID. If agents are rotated outside this library, rotate the service ID the same way. Rotate the service ID from **one** agent of the service only.

## The two client journeys

How a service learns who its client is depends on whether it can see the client's certificate.

- **Journey 1, mTLS.** The service (or its TLS terminator) receives the client certificate, so it reads the certificate's serial number and asks identity + about it. There are no redirects, and in most requests no call to identity + at all, thanks to the cache.
- **Journey 2, redirect.** The service cannot see the client certificate (for example behind a legacy proxy that does not do mTLS). It sends the user to identity +, which can, and reads the result when the user comes back.

The two journeys use different methods and must not be mixed up: `identity_profile` for journey 1, `create_intent` and `consume_intent` for journey 2.

## Journey 1: mTLS, without redirects

```mermaid
sequenceDiagram
    autonumber
    participant U as User (client certificate)
    participant S as Service (Perimeter)
    participant B as identity + (perimeter.{broker})

    U->>S: HTTPS request, mutual TLS
    S->>S: read the client certificate's serial number
    S->>S: look up the profile in the store
    alt cached and still usable
        S->>S: use the cached profile
    else not cached, or too old
        S->>B: GET profile for the serial (agent mTLS)
        B-->>S: Identity_Profile
        S->>S: store it
    end
    S-->>U: response, based on the profile
```

```java
// Servlet example: the container terminates mTLS and exposes the client chain
X509Certificate[] chain = (X509Certificate[]) request.getAttribute("jakarta.servlet.request.X509Certificate");
if (chain == null) { /* no client certificate: see journey 2 */ }

Identity_Profile profile = perimeter.identity_profile(chain[0].getSerialNumber());

switch (profile.outcome()) {
    case OK_0002_Subject_anonymous_certificate_valid_and_user_uid_associated ->
            log_in(profile.local_user_id());                            // a bound local account
    case OK_0001_Subject_anonymous_certificate_valid ->
            offer_to_bind_or_register(profile);                        // valid, not bound yet
    case PB_0003_Identity_Plus_anonymous_certificate_needs_validation ->
            response.sendRedirect(perimeter.create_intent(
                    request.getSession(true).getId(), Intent_Type.validate, false));   // see journey 2
    default ->
            deny(profile.outcome());                                   // revoked, expired, unknown, ...
}
```

If a TLS terminator in front of the service forwards the client certificate in a header instead, read the serial number from that header; the rest is the same.

**How `identity_profile` uses the store.** A profile can be:

| State | Condition | What happens |
|---|---|---|
| **hot** | younger than the risk window, or final (revoked, expired, unknown and similar), and not invalidated | served from the store |
| **warm** | privileged, younger than the async window, not invalidated | served from the store, and refreshed in the background, once across all workers |
| **stale** | anything else | fetched from identity + |
| **outage** | identity + gives no response or a 5xx | a privileged profile still in the store and not invalidated is served; otherwise the call throws |

A profile is **privileged** when it means something to the service: it has a bound local account (`local_user_id` or `local_user_name`), an `organizational_reference`, or `service_roles`. Privileged and final profiles are kept for the retention time; the others for the risk window. Error outcomes (`ER_...`) are never cached.

## Journey 2: redirect, for setups without mTLS

```mermaid
sequenceDiagram
    autonumber
    participant U as User (browser)
    participant S as Service (Perimeter)
    participant B as identity + (perimeter.{broker})
    participant A as identity + (selfauthority.{broker})

    U->>S: request (the service cannot see a client certificate)
    S->>B: create intent (agent mTLS)
    B-->>S: Intent_Reference
    S->>S: store the intent, bound to the user's session
    S-->>U: redirect to selfauthority.{broker}/{intent}
    U->>A: follow the redirect
    A->>A: check the certificate. If there is none, establish the identity (remote authorization, or device enrollment if the service requires a certificate)
    A-->>U: redirect to the service's configured URL ?identity-plus-intent={value}
    U->>S: return
    S->>S: take the intent from the store (same session, not expired, not used)
    S->>B: GET profile for the intent (agent mTLS)
    B-->>S: Identity_Profile
    S-->>U: response, based on the profile
```

The URL the user returns to is configured for the service in identity +; it is not sent with the intent.

```java
// 1. Start: redirect the user to identity +
String redirect = perimeter.create_intent(
        request.getSession(true).getId(),   // binds the intent to this session
        Intent_Type.discover,               // what identity + should do, see the table below
        false);
response.sendRedirect(redirect);

// 2. Return: the user comes back to the configured URL
try {
    Identity_Profile profile = perimeter.consume_intent(
            request.getSession(true).getId(),
            request.getParameter(Intent_Reference.INTENT_RESPONSE_PARAMETER));   // "identity-plus-intent"
    // same outcome handling as in journey 1
}
catch (Selfauthority_Exception e) {
    // status 404: the intent expired (10 minutes), was already used, or belongs to another session
}
```

**Session binding.** An intent can only be consumed by the session that created it. This prevents login CSRF, where an attacker's completed intent is fed to a victim's session (and, with `bind`, would attach the attacker's identity to the victim's account). The session ID works, provided that:

- the session exists before the redirect: create one for anonymous users (`getSession(true)`);
- its ID does not change until the intent is consumed: rotate the session ID after logging the user in, not before;
- the session cookie is **not** `SameSite=Strict`: the browser would not send it on the way back from identity +, and every intent would look expired. `SameSite=Lax` works.

Without a session, any per-browser value works, for example a random value in a short-lived `HttpOnly`, `Secure`, `SameSite=Lax` cookie. The store never holds the session ID itself, only a hash.

**Intent types** (`Intent_Type`):

| Type | identity + does |
|---|---|
| `validate` | validates the certificate and returns (the service could read it, but got PB_0003) |
| `discover` | checks whether the device has a certificate; nothing happens if it has none |
| `enroll` | has the device certified, connecting it or signing up if necessary, under the service's brand |
| `bind` | as `enroll`, and binds the local user to it |
| `assume_ownership` | service auto-registration, for plugin-based setups (WordPress, for example) |
| `befriend` | establishes a relationship with another person |
| `contract` | establishes a relationship with an organization |

The third argument of `create_intent`, `strict_mtls`, is `true` when the service reaches the user's session through the client certificate itself, so identity + does not need to return an intent reference.

## Binding local accounts

A service binds its own accounts to identities, so that later profiles carry `local_user_id`:

```java
Identity_Profile p = perimeter.bind("user-4711", serial_number);   // after the user logged in locally
Identity_Profile p = perimeter.unbind("user-4711");
```

Both return the updated profile (check its `outcome()`, for example `ER_0004` if the account is already bound to a different identity), and both update the store, so the next `identity_profile` call sees the change.

## The key-value store

`Perimeter_KV_Store` holds everything the perimeter needs to remember: cached profiles, invalidations, revalidation claims and pending intents. Everything specific to identity + is done by the library; an implementation only stores strings, with a time to live. Implement four methods:

| Method | Contract | Redis |
|---|---|---|
| `put(key, value, ttl)` | store, replacing any previous value; drop after `ttl` | `SET key value PX ttl` |
| `get(key)` | the value, or `null` if absent or expired | `GET key` |
| `consume(key)` | remove and return the value, **atomically**; `null` if absent or expired | `GETDEL key` |
| `put_if_absent(key, value, ttl)` | store only if absent or expired, **atomically**; `true` if stored | `SET key value NX PX ttl` |

A Redis implementation, using Jedis:

```java
public class Redis_Perimeter_KV_Store extends Perimeter_KV_Store {
    private final JedisPooled redis;

    public Redis_Perimeter_KV_Store(JedisPooled redis, Duration risk, Duration async, Duration retention) {
        super(risk, async, retention);
        this.redis = redis;
    }

    @Override public void put(String key, String value, Duration ttl) {
        redis.set(key, value, SetParams.setParams().px(ttl.toMillis()));
    }

    @Override public String get(String key) {
        return redis.get(key);
    }

    @Override public String consume(String key) {
        return redis.getDel(key);
    }

    @Override public boolean put_if_absent(String key, String value, Duration ttl) {
        return "OK".equals(redis.set(key, value, SetParams.setParams().nx().px(ttl.toMillis())));
    }
}
```

With several workers, a shared store is required for correct behaviour: invalidations, revalidation claims and intents must be seen by every worker, since a user may return from identity + to a different worker than the one that created the intent. Keys are prefixed with `idp:` or are certificate serial numbers.

Cached profiles include `user_secret` in plain text. If the store must not hold it that way, encrypt the values in `put` and decrypt them in `get`/`consume`.

---

## Errors and failure behaviour

All failed calls throw `Selfauthority_Exception`, which is unchecked:

| `status()` | Meaning |
|---|---|
| `0` | no response was received (network, TLS, timeout) |
| `5xx` | the broker (or a proxy in front of it) failed |
| other | identity + answered, but the call failed or the response could not be read |

- **Profile calls fail closed.** `identity_profile`, `consume_intent`, `bind` and `unbind` throw rather than return `null`. Status 0 and 5xx count as an outage, during which `identity_profile` may serve a cached privileged profile.
- **Nothing to do is not an error.** `update()` and `update_service_identity()` return `null` when no renewal is due.
- **Error outcomes are answers, not exceptions.** A profile with an `ER_...` outcome is returned; check `outcome().is_ok()`, `is_problem()`, `is_error()`.
- Requests time out after 40 seconds.
- `body()` holds the response body only where it is safe to keep it; profile responses are never attached.

## Security rules

1. **One name per agent**, unique within the service. Never share an agent ID between workers.
2. **Wallets must be durable** and private to their agent. Key material is written owner-only (0600).
3. **Never log** an `MTLS_ID`'s fields or a profile's `user_secret`. The library logs only method and URL, at DEBUG.
4. **Bind intents to the session** that created them, and do not use `SameSite=Strict` session cookies with intents.
5. **Use a shared store** when there is more than one worker.
6. **Rotate the service ID from one agent**, with the agent's rotation enabled.

---

## API reference

### `identity.plus.Selfauthority` (identity lifecycle, `selfauthority.<broker>`)

| Method | Returns | Notes |
|---|---|---|
| `provision(wallet, token_supplier)` | `Selfauthority` | default broker; enrolls only if the wallet is empty |
| `provision(wallet, broker, trust_store, token_supplier)` | `Selfauthority` | `broker` null for `identity.plus`; `trust_store` = extra PEM CA files |
| `new Selfauthority(wallet)` / `(wallet, broker, trust_store)` | | loads the ID from the wallet, if any |
| `has_id()` | `boolean` | |
| `mtls_id()` | `MTLS_ID` | the ID in use, or null |
| `enroll(token)` | `MTLS_ID` | throws if no ID is issued |
| `update()` / `renew()` | `MTLS_ID` or null | |
| `enable_autorotation(every)` / `disable_autorotation()` / `is_autorotating()` | | disabling also stops dependent service rotations |
| `on_rotation(listener)` | | `Rotation_Listener.rotated(Rotation_Event, MTLS_ID)`; `AGENT_NOOP` / `SERVICE_NOOP` when nothing was rotated |
| `close()` | | stops all rotation |
| `mtls_http_client()` / `mtls_context()` | `HttpClient` / `SSLContext` | follow rotations |
| `mtls_http_call(method, url, body[, headers])` | `HttpResponse<String>` | any status; throws on no response |
| `mtls_http_call_async(method, url, body)` | `CompletableFuture<HttpResponse<String>>` | |
| `agents()`, `revoke(name)`, `lock(name)`, `clear(name)`, `connection_type()` | `String` | raw response body |
| `assist_enroll(service_name)` | `String` | an autoprovisioning token |
| `endpoint()` / `broker()` | `String` | |

### `identity.plus.Perimeter` (access control, `perimeter.<broker>`)

| Method | Returns | Notes |
|---|---|---|
| `new Perimeter(agent, service_wallet, kv_store)` | | `service_wallet` may be null |
| `identity_profile(serial)` | `Identity_Profile` | journey 1; cached; throws if no profile can be used |
| `create_intent(session_id, type, strict_mtls)` | `String` | journey 2; the URL to redirect to |
| `consume_intent(session_id, returned_value)` | `Identity_Profile` | journey 2; status 404 if expired, used or foreign |
| `bind(local_id, serial)` / `unbind(local_id)` | `Identity_Profile` | update the store |
| `update_service_identity()` / `renew_service_identity()` / `issue_service_identity(verb)` | `MTLS_ID` or null | saved to the service wallet |
| `revoke_service_identity()` / `revoke_service_identity(domain)` | `String` | `"this"` = own service |
| `get_trust_chain()` | `String` (PEM) | validated, saved to the service wallet |
| `enable_autorotation(every)` / `disable_autorotation()` | | requires the agent's rotation |

### Types

| Type | Package | Purpose |
|---|---|---|
| `MTLS_ID` | `payloads` | an ID: PKCS#12 + password + PEM certificate and key; `serial_number()`, `not_after()`, `key_store()` |
| `Identity_Profile` | `payloads` | who a client is; `outcome()`, `local_user_id()`, `service_roles()`, `is_privileged()`, ... |
| `Outcome` | `payloads` | `OK_` / `PB_` / `ER_` result codes |
| `Intent_Type`, `Intent_Reference` | `payloads` | intents; `INTENT_RESPONSE_PARAMETER` = `identity-plus-intent` |
| `MTLS_ID_Wallet`, `MTLS_Service_ID_Wallet` | `selfauthority` | wallet interfaces |
| `Filesystem_ID_Wallet`, `Filesystem_Service_ID_Wallet` | `util` | wallets in the CLI layout |
| `Perimeter_KV_Store`, `Mem_Perimeter_KV_Store` | `selfauthority`, `util` | the store and its in-memory implementation |
| `Rotation_Listener`, `Rotation_Event` | `selfauthority` | rotation notifications (`AGENT`, `SERVICE`, `AGENT_NOOP`, `SERVICE_NOOP`) |
| `Selfauthority_Exception` | `selfauthority` | every failed call; `status()`, `body()` |

---

## License

Copyright (c) 2026 Identity Plus, Inc. Released under the [Clear BSD License](LICENSE)
(`BSD-3-Clause-Clear`): you may use, modify and redistribute this library, in source or binary
form, under the conditions in the [LICENSE](LICENSE) file. The license grants no patent rights.
