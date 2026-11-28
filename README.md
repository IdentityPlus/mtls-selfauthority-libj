# Identity Plus Selfauthority Client (Java 17)

Java client for the identity + selfauthority v2 REST API. One dependency: Jakarta JSON-P (API + Parsson).

## Quick start

```java
var agent  = File_Identity_Provider.agent(Path.of("/var/lib/my-worker"), "worker-17");
var client = new Selfauthority_Client(agent);

if (!client.has_identity())
    client.enroll(System.getenv("IDP_AUTOPROVISIONING_TOKEN"));   // single use

client.start_auto_rotation(Duration.ofHours(6));                  // optional: calls update() periodically

// mTLS to anything, with this worker's identity; follows rotations automatically
HttpClient http = client.http_client();
SSLContext tls  = client.ssl_context();                           // for OkHttp, gRPC, JDBC, ...
```

With a service identity (for sidecars or other TLS stacks that read files):

```java
var client = new Selfauthority_Client(
        File_Identity_Provider.agent(dir, "worker-17"),
        File_Identity_Provider.service(dir, "my-service.example.com"),  // dir/service-id/, as the CLI
        null,                                                            // broker: identity.plus
        List.of());                                                      // extra trusted CAs (PEM), dev only

client.on_rotation((kind, id) -> { if (kind == Selfauthority_Client.Identity_Kind.SERVICE) reload_sidecar(); });
client.issue_service_identity("renew");
```

## Identity storage

`Identity_Provider` is a three-method interface (`name`, `load`, `save`). The default `File_Identity_Provider`
uses the CLI's file layout (`<name>.p12`, `.password`, `.cer`, `.key`), writes atomically and keeps key
material owner-only (0600). Implement the interface to keep identities in memory, Redis or a secret store.
Identities are per worker and must never be shared.

## Rotation

`renew()` always issues a new certificate; `update()` only when identity + considers it due.
The new identity is **saved before it is used**, because identity + revokes the previous certificate once
the new one is used. Afterwards every `HttpClient` / `SSLContext` obtained from the client presents the new
certificate on its next connection; connections already open keep their certificate until they close.

The library never revokes its own identity. Cleanup is the orchestrator's job.

## API

| Method | Call | mTLS |
|---|---|---|
| `enroll(token)` | `POST /agent/{name}/enroll` | no |
| `connection_type()` | `GET /session/connection-type` | yes, falls back to no |
| `renew()` / `update()` | `POST /agent/this/{renew\|update}` | yes |
| `issue_service_identity(verb)` | `POST /perimeter/this/identity/{verb}` | yes |
| `assist_enroll()` | `POST /service/{broker}/assist` | yes |
| `list_devices()` | `GET /selfauthority/this/agents` | yes |
| `service_ui_details(locator)` | `GET /service/{locator}/ui-details` | yes |
| `trust_chain()` | `GET /perimeter/{broker}/trust-chain` | yes |
| `revoke(agent)`, `lock(agent)`, `clear(agent)` | `POST /agent/{agent}/...` | yes |
| `revoke_service_identity()` | `POST /perimeter/this/identity/revoke` | yes |
| `call(url, method, body)` | any URL | yes |

Calls the CLI prints as raw output return the response body as a `String`. Failures throw
`Selfauthority_Exception` (with `status()` and `body()`). Logging uses `System.Logger` at DEBUG and never
logs request or response bodies.
