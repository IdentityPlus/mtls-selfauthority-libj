# Running the end-to-end test suite

`testing.Identity_Journey` runs the library against a live identity + broker, step by step:
provisioning, agent and service ID rotation, agent management, client identification and caching,
binding a local account, serialization of cached profiles, and intents. It ends by running automatic
rotation every minute until you press Enter.

Each step prints its number, its result (or the error) and how long it took. A failing step does not
stop the run.

---

## 1. Prepare identity + (once)

You need two services in identity +: **service-a**, which the test agent belongs to, and
**service-b**, which service-a administers.

1. **Sign up** for identity + at [identity.plus](https://identity.plus). Signing up also gives this
   device its own client certificate, which the suite uses as the client to identify.
2. **Create an organization** at [platform.identity.plus](https://platform.identity.plus).
3. **Create a selfauthority** under the organization. This is **service-a**: the test agent enrolls
   into it.
4. In service-a's **Agents** menu, **create an autoprovisioning token**. It is single use: the first
   run consumes it.
5. **Create a second service**, **service-b**.
6. Copy **service-a's domain name**. In service-b's **Digital entities** section, add service-a as an
   **administrator** of service-b. This lets the agent create enrollment tokens for service-b.

## 2. Find your certificate's serial number

The suite identifies the client certificate identity + issued to your device. Its serial number is
shown in the certificate's details:

- **Chrome** (Windows, Linux): Settings → Privacy and security → Security → Manage certificates → your identity +
  certificate → Details → Serial number.
- **Windows**: run `certmgr.msc` → Personal → Certificates → open your identity + certificate →
  Details → Serial number.
- **macOS**: Keychain Access → My Certificates → your identity + certificate → Serial Number.

The serial number is hexadecimal. Colons are allowed (`3a:f2:...`); **remove spaces**, which Windows
shows between the bytes.

## 3. Choose a directory for the IDs

The suite keeps its IDs in a directory of your choice, in the selfauthority CLI layout:

```
<id_directory>/lib_j agent.p12, .password, .key, .cer               the agent ID
<id_directory>/service-id/<service name>.p12, .password, .key, .cer  the service ID (named by identity +)
<id_directory>/service-id/identity-plus-root-ca.cer                 the trust chain
```

Keep the directory between runs: the agent enrolls on the first run only, and the token cannot be
used again. If the directory is lost, create a new autoprovisioning token.

## 4. Parameters

The suite reads Java system properties:

| Property | Required | Meaning |
|---|---|---|
| `id_directory` | yes | the directory for the IDs (step 3) |
| `target_sn` | yes | your certificate's serial number, hexadecimal (step 2) |
| `enrollment_token` | first run | service-a's autoprovisioning token (step 1.4); ignored once the agent has an ID |
| `target_srv` | for the assist step | service-b's domain: the suite creates an enrollment token for it |
| `broker` | no | the identity + broker; `identity.plus` by default |

If `<id_directory>/service-id/identity-plus-root-ca.cer` exists, the suite also trusts it for the
broker's servers. This is only needed for brokers whose servers do not use publicly trusted
certificates.

## 5. Run it

**From the command line**, with Maven to build and to resolve the JSON-P dependencies:

```sh
mvn -q compile dependency:build-classpath -Dmdep.outputFile=cp.txt

java -cp "target/classes:$(cat cp.txt)" \
     -Did_directory=/path/to/ids \
     -Dtarget_sn=3a:f2:...:9c \
     -Denrollment_token=... \
     -Dtarget_srv=service-b.example.com \
     testing.Identity_Journey
```

On Windows, use `;` instead of `:` in the class path.

**From an IDE**, run `testing.Identity_Journey` as a Java application and put the `-D...` properties
in the run configuration's VM arguments (in Eclipse: Run Configurations → Arguments → VM arguments).

## 6. What to expect

| Step | Expected result |
|---|---|
| Getting agents | the agents of service-a, including `lib_j agent` |
| Getting trust chain | PEM certificates; `service-id/identity-plus-root-ca.cer` is written |
| Updating service id | `null` if no renewal is due (normal), otherwise the new ID |
| Renewing service id | a new service ID; the files in `service-id/` are replaced |
| Updating agent id | `null` if no renewal is due (normal) |
| Renewing agent id | a new agent ID; the agent files are replaced |
| Assisting a service enrollment | an autoprovisioning token for service-b |
| Checking connection type | how identity + sees the agent's connection |
| Validating a person's certificate | your profile, with an `OK_` outcome |
| Validating an invalid certificate | a profile with a `PB_` outcome (unknown certificate) |
| Testing caching | the same profile, noticeably faster: served from the cache |
| Binding a fake local account | your profile, with `local_user_id` set |
| Pulling profile again | the bound profile: the cache was updated |
| Validating profile serialization | `checked` (10,000 round trips through JSON) |
| Unbinding the fake local account | your profile, without the local account |
| Creating an intent | a URL on `selfauthority.<broker>`; open it in a browser to see the identification step |
| Autorotation | every minute, the listener prints `AGENT_NOOP` (no renewal due, with the reason) or `AGENT` and the rotated ID; press Enter to exit |

`MTLS_ID` values print with their secret fields redacted.

**Side effects on your account:** the suite renews the agent and service IDs of service-a, and binds
then unbinds the local account `xyz-fake-self-account-for-testing` to your identity on service-a. The
intent it creates is never consumed, and expires on its own.
