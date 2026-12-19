# Platform Configuration

This guide provides details about the configuration setup for the platform, including the logger, services , and server configurations.

The platform leverages [viper](https://github.com/spf13/viper) to help load configuration.

- [Platform Configuration](#platform-configuration)
  - [Deployment Mode](#deployment-mode)
    - [Service Negation](#service-negation)
  - [SDK Configuration](#sdk-configuration)
  - [Logger Configuration](#logger-configuration)
  - [Server Configuration](#server-configuration)
    - [DPoP Proof of Possession](#dpop-proof-of-possession)
    - [CORS Configuration](#cors-configuration)
      - [Additive Configuration](#additive-configuration)
      - [Programmatic Configuration](#programmatic-configuration)
    - [Custom Interceptors](#custom-interceptors)
    - [Crypto Provider](#crypto-provider)
    - [Tracing Configuration](#tracing-configuration)
  - [Database Configuration](#database-configuration)
  - [Security Configuration](#security-configuration)
  - [Services Configuration](#services-configuration)
    - [Key Access Server (KAS)](#key-access-server-kas)
    - [Authorization](#authorization)
      - [Shared Keys (v1 \& v2)](#shared-keys-v1--v2)
      - [Authorization v1 Only](#authorization-v1-only)
      - [Authorization v2 Only](#authorization-v2-only)
      - [Example: Authorization v1](#example-authorization-v1)
      - [Example: Authorization v2](#example-authorization-v2)
    - [Entity Resolution](#entity-resolution)
      - [Shared Keys (v1 \& v2)](#shared-keys-v1--v2-1)
      - [Entity Resolution v1 Only](#entity-resolution-v1-only)
      - [Entity Resolution v2 Only](#entity-resolution-v2-only)
      - [Example: Entity Resolution v1](#example-entity-resolution-v1)
      - [Example: Entity Resolution v2](#example-entity-resolution-v2)
      - [Composite resolver](#composite-resolver)
      - [Composite resolver: agent status](#composite-resolver-agent-status)
    - [Policy](#policy)
    - [Casbin Endpoint Authorization](#casbin-endpoint-authorization)
      - [Key Aspects of Authorization Configuration](#key-aspects-of-authorization-configuration)
      - [Configuration in opentdf-example.yaml](#configuration-in-opentdf-exampleyaml)
      - [Role Permissions](#role-permissions)
      - [Managing Authorization Policy](#managing-authorization-policy)
  - [Cache Configuration](#cache-configuration)

## Deployment Mode

The platform is designed as a modular monolith, meaning that all services are built into and run from the same binary. However, these services can be grouped and run together based on specific needs. The available service groups are:

- all: Runs every service that is registered within the platform.
- core: Runs essential services, including policy, authorization, and wellknown services.
- kas: Runs the Key Access Server (KAS) service.

### Service Negation

You can exclude specific services from any mode using the negation syntax `-servicename`:

- **Syntax**: `mode: <base-mode>,-<service1>,-<service2>`
- **Constraint**: At least one positive mode must be specified (negation-only modes like `-kas` will result in an error)
- **Available services**: `policy`, `authorization`, `kas`, `entityresolution`, `wellknown`

**Examples:**
```yaml
# Run all services except Entity Resolution Service
mode: all,-entityresolution

# Run core services except Policy Service  
mode: core,-policy

# Run all services except both KAS and Entity Resolution
mode: all,-kas,-entityresolution
```

| Field  | Description                                                                                                                                          | Default | Environment Variable |
| ------ | ---------------------------------------------------------------------------------------------------------------------------------------------------- | ------- | -------------------- |
| `mode` | Drives which services to run. Supported modes: `all`, `core`, `kas`. Use `-servicename` to exclude specific services (e.g., `all,-entityresolution`) | `all`   | OPENTDF_MODE         |

## SDK Configuration

The sdk configuration is used when operating the service in mode `kas`. When running in mode `core` or `all` an in-process communication is leveraged over an in-memory grpc server.

Root level key `sdk_config`

| Field                        | Description                                 | Default | Environment Variable             |
| ---------------------------- | ------------------------------------------- | ------- | -------------------------------- |
| `core.endpoint`              | The core platform endpoint to connect to    |         | OPENTDF_SDK_CONFIG_ENDPOINT      |
| `core.plaintext`             | Use a plaintext grpc connection             | `false` | OPENTDF_SDK_CONFIG_PLAINTEXT     |
| `core.insecure`              | Use an insecure tls connection              | `false` |                                  |
| `entityresolution.endpoint`  | The entityresolution endpoint to connect to |         |                                  |
| `entityresolution.plaintext` | Use a plaintext ERS grpc connection         | `false` |                                  |
| `entityresolution.insecure`  | Use an insecure tls connection              | `false` |                                  |
| `client_id`                  | OAuth client id                             |         | OPENTDF_SDK_CONFIG_CLIENT_ID     |
| `client_secret`              | The clients credentials                     |         | OPENTDF_SDK_CONFIG_CLIENT_SECRET |

## Logger Configuration

The logger configuration is used to define how the application logs its output.

Root level key `logger`

| Field    | Description                              | Default  | Environment Variable  |
| -------- | ---------------------------------------- | -------- | --------------------- |
| `level`  | The logging level.                       | `info`   | OPENTDF_LOGGER_LEVEL  |
| `type`   | The format of the log output.            | `json`   | OPENTDF_LOGGER_TYPE   |
| `output` | Stream output for logs, stderr or stdout | `stdout` | OPENTDF_LOGGER_OUTPUT |

Example:

```yaml
logger:
  level: debug
  type: text
  output: stderr
```

## Server Configuration

The server configuration is used to define how the application runs its server.

Root level key `server`

| Field                   | Description                                                                                                   | Default | Environment Variable                 |
| ----------------------- | ------------------------------------------------------------------------------------------------------------- | ------- | ------------------------------------ |
| `auth.audience`         | The audience for the IDP.                                                                                     |         | OPENTDF_SERVER_AUTH_AUDIENCE         |
| `auth.issuer`           | The issuer for the IDP.                                                                                       |         | OPENTDF_SERVER_AUTH_ISSUER           |
| `auth.policy`           | The Casbin policy for enforcing authorization on endpoints. Described [below](#casbin-endpoint-authorization) |         |                                      |
| `auth.cache_refresh`    | Interval in which the IDP jwks should be refreshed                                                            | `15m`   | OPENTDF_SERVER_AUTH_CACHE_REFRESH    |
| `auth.dpopskew`         | The amount of time drift allowed between when the client generated a dpop proof and the server time.          | `1h`    | OPENTDF_SERVER_AUTH                  |
| `auth.skew`             | The amount of time drift allowed between a tokens `exp` claim and the server time.                            | `1m`    | OPENTDF_SERVER_AUTH_SKEW             |
| `auth.public_client_id` | [DEPRECATED] The oidc client id. This is leveraged by otdfctl.                                                |         | OPENTDF_SERVER_AUTH_PUBLIC_CLIENT_ID |
| `auth.enforceDPoP`      | If true, DPoP bindings on Access Tokens are enforced.                                                         | `false` | OPENTDF_SERVER_AUTH_ENFORCEDPOP      |
| `cryptoProvider`        | A list of public/private keypairs and their use. Described [below](#crypto-provider)                          | empty   |                                      |
| `enable_pprof`          | Enable golang performance profiling                                                                           | `false` | OPENTDF_SERVER_ENABLE_PPROF          |
| `grpc.reflection`       | The configuration for the grpc server.                                                                        | `true`  | OPENTDF_SERVER_GRPC_REFLECTION       |
| `public_hostname`       | The public facing hostname for the server.                                                                    |         | OPENTDF_SERVER_PUBLIC_HOSTNAME       |
| `host`                  | The host address for the server.                                                                              | `""`    | OPENTDF_SERVER_HOST                  |
| `port`                  | The port number for the server.                                                                               | `9000`  | OPENTDF_SERVER_PORT                  |
| `tls.enabled`           | Enable tls.                                                                                                   | `false` | OPENTDF_SERVER_TLS_ENABLED           |
| `tls.cert`              | The path to the tls certificate.                                                                              |         | OPENTDF_SERVER_TLS_CERT              |
| `tls.key`               | The path to the tls key.                                                                                      |         | OPENTDF_SERVER_TLS_KEY               |

Example:

```yaml
server:
  grpc:
    reflection: true
  port: 8081
  tls:
    enabled: true
    cert: /path/to/cert
    key: /path/to/key
  auth:
    enabled: true
    audience: https://example.com
    issuer: https://example.com
  cryptoProvider:
    standard:
      keys:
        - kid: r1
          alg: rsa:2048
          private: kas-private.pem
          cert: kas-cert.pem
        - kid: e1
          alg: ec:secp256r1
          private: kas-ec-private.pem
          cert: kas-ec-cert.pem
```

### DPoP Proof of Possession

A token that carries a `cnf` claim must be presented with a DPoP proof (RFC 9449), whatever `auth.enforceDPoP` says; `auth.enforceDPoP` only decides whether a token without `cnf` is refused. `cnf` binds the token to a key in one of two forms:

- **`cnf.jkt`**, the RFC 7638 thumbprint of the key. The proof's `jwk` must have that thumbprint. This path is unchanged.
- **`cnf.jwk`**, the key itself (RFC 7800). The CWT verifier renders an RFC 8747 COSE_Key `cnf` (OKP/Ed25519 or EC2/P-256, integer labels) as `cnf.jwk`; a JSON JWT from a trusted issuer may carry `cnf.jwk` directly. A COSE_Key the verifier cannot render (another curve, private key material, a malformed key) stays in `cnf` as a marker, so the token is refused at the proof check instead of being accepted without one. A `cnf` that carries both `jkt` and `jwk` is refused.

A proof against `cnf.jwk` is key-bound, and additionally:

- its `jwk` must equal the `cnf` key, and it must be signed with the one algorithm that key type signs with: RS256 for RSA, ES256 for P-256, EdDSA for Ed25519. Any other key type is refused;
- its `jti` is single-use (at most 256 bytes);
- its `iat` may be up to `auth.skew` in the future, for devices whose clocks run ahead;
- it is refused once the access token is past its `exp` plus `auth.skew`.

EdDSA is an allowed DPoP algorithm on both paths. For a Connect call, `htu` is the RPC procedure path (for example `/kas.AccessService/Rewrap`); for REST, `htu` is built from the request's `Origin` header, or its `Host` and TLS state, which a reverse proxy can get wrong.

The KAS verifies a Signed Request Token (SRT) with the DPoP key's own algorithm, by the same mapping (RS256, ES256, EdDSA); the SRT header's `alg` is never consulted, and a key type outside that mapping is refused. A P-256 key on the `cnf.jkt` path now verifies its SRT with ES256, where before every SRT was verified as RS256.

Known limitations:

- The `jti` replay cache is per process and in memory. An entry is kept until its proof could no longer be accepted: `min(iat + auth.dpopskew, access token exp + auth.skew)`. With more than one replica, or across a restart, a captured proof can be replayed once per replica (or once more after a restart) within that window.
- The replay cache assumes the server's wall clock does not step backwards.
- On the `cnf.jkt` path an EdDSA proof, like an RS/ES/PS one, gets no algorithm-to-key check and no `jti` replay check; those apply only to the key-bound `cnf.jwk` path.

### CORS Configuration

Root level key `server.cors`

| Field                      | Description                                       | Default                                                                                                                                                                          | Environment Variable                         |
| -------------------------- | ------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | -------------------------------------------- |
| `enabled`                  | Enable CORS for the server                        | `true`                                                                                                                                                                           | OPENTDF_SERVER_CORS_ENABLED                  |
| `allowedorigins`           | List of allowed origins (`*` for any)             | `[]`                                                                                                                                                                             | OPENTDF_SERVER_CORS_ALLOWEDORIGINS           |
| `allowedmethods`           | List of allowed HTTP methods                      | `["GET","POST","PATCH","DELETE","OPTIONS"]`                                                                                                                                      | OPENTDF_SERVER_CORS_ALLOWEDMETHODS           |
| `allowedheaders`           | List of allowed request headers                   | `["Accept","Accept-Encoding","Authorization","Connect-Protocol-Version","Content-Length","Content-Type","Dpop","X-CSRF-Token","X-Requested-With","X-Rewrap-Additional-Context"]` | OPENTDF_SERVER_CORS_ALLOWEDHEADERS           |
| `exposedheaders`           | List of response headers browsers can access      | `[]`                                                                                                                                                                             | OPENTDF_SERVER_CORS_EXPOSEDHEADERS           |
| `allowcredentials`         | Whether credentials are included in CORS requests | `true`                                                                                                                                                                           | OPENTDF_SERVER_CORS_ALLOWCREDENTIALS         |
| `maxage`                   | Maximum age (seconds) of preflight cache          | `3600`                                                                                                                                                                           | OPENTDF_SERVER_CORS_MAXAGE                   |
| `additionalmethods`        | Additional methods to append to defaults          | `[]`                                                                                                                                                                             | OPENTDF_SERVER_CORS_ADDITIONALMETHODS        |
| `additionalheaders`        | Additional headers to append to defaults          | `[]`                                                                                                                                                                             | OPENTDF_SERVER_CORS_ADDITIONALHEADERS        |
| `additionalexposedheaders` | Additional exposed headers to append              | `[]`                                                                                                                                                                             | OPENTDF_SERVER_CORS_ADDITIONALEXPOSEDHEADERS |

#### Additive Configuration

The `additional*` fields allow operators to extend the default lists without replacing them entirely:

```yaml
server:
  cors:
    enabled: true
    # Add custom headers without copying all defaults
    additionalheaders:
      - X-Custom-Header
      - X-Another-Header
```

To completely replace defaults, use the base fields directly:

```yaml
server:
  cors:
    allowedheaders:
      - Authorization
      - Content-Type
      # Only these headers will be allowed
```

#### Programmatic Configuration

For applications embedding the OpenTDF platform, CORS can also be configured programmatically using functional options. These are applied after YAML/environment configuration and follow the same additive semantics:

```go
import "github.com/opentdf/platform/service/pkg/server"

err := server.Start(
    server.WithConfigFile("opentdf.yaml"),
    // Add custom headers for your application
    server.WithAdditionalCORSHeaders("X-Custom-Header", "X-App-Version"),
    // Add custom methods if needed
    server.WithAdditionalCORSMethods("CUSTOM"),
    // Expose additional response headers to browsers
    server.WithAdditionalCORSExposedHeaders("X-Request-Id", "X-Trace-Id"),
)
```

**Configuration Precedence:**

1. **Defaults** - Built-in default values
2. **YAML/Environment** - Operator configuration via `server.cors.*` fields
3. **Programmatic Options** - Developer overlays via `WithAdditionalCORS*` functions

All layers are additive. Deduplication is handled automatically (case-insensitive for headers per RFC 7230, case-sensitive for methods per RFC 7231).

### Custom Interceptors

Applications that embed the OpenTDF platform can inject custom [Connect interceptors](https://connectrpc.com/docs/go/interceptors/) into the server at startup. These interceptors run on every RPC after the built-in auth, validation, and audit interceptors.

Two option functions are available:

| Option | Description |
| --- | --- |
| `WithConnectInterceptors(interceptors ...connect.Interceptor)` | Appends server-side interceptors to all external Connect RPCs. |
| `WithIPCInterceptors(interceptors ...connect.Interceptor)` | Appends server-side interceptors to the in-process IPC server used by the SDK in `all`/`core` mode. |

Both options are variadic and additive: calling them multiple times accumulates interceptors in order.

```go
import (
    "connectrpc.com/connect"
    "github.com/opentdf/platform/service/pkg/server"
)

err := server.Start(
    server.WithConfigFile("opentdf.yaml"),
    // Add a logging interceptor to all external RPCs
    server.WithConnectInterceptors(loggingInterceptor),
    // Add a metrics interceptor to in-process IPC calls
    server.WithIPCInterceptors(metricsInterceptor),
)
```

### Crypto Provider

To configure the Key Access Server,
you must define a set of one or more public keypairs
and a method for loading and using them.

The crypto provider is implemented as an interface,
allowing multiple implementations.

Root level key `cryptoProvider`

Environment Variable: `OPENTDF_SERVER_CRYPTOPROVIDER_STANDARD='[{"alg":"rsa:2048","kid":"k1","private":"kas-private.pem","cert":"kas-cert.pem"}]'`

| Field                               | Description                                                               | Default    |
| ----------------------------------- | ------------------------------------------------------------------------- | ---------- |
| `cryptoProvider.type`               | The type of crypto provider to use.                                       | `standard` |
| `cryptoProvider.standard.*.alg`     | An enum for the associated crypto type. E.g. `rsa:2048`, `ec:secp256r1` or `mlkem:1024` |            |
| `cryptoProvider.standard.*.kid`     | A short, globally unique, stable identifier for this keypair.             |            |
| `cryptoProvider.standard.*.private` | Path to the private key as a PEM file.                                    |            |
| `cryptoProvider.standard.*.cert`    | (Optional) Path to a public cert for the keypair.                         |            |
| `cryptoProvider.standard.*.kms_key_id` | `mlkem:1024` only: an AWS KMS key ID, key ARN or alias that holds the private key. Set this or `private`, not both. |            |

#### ML-KEM-1024 keys

An `mlkem:1024` key unwraps `mlkem-wrapped` key access objects (pure ML-KEM-1024, FIPS 203).
Its private half is either a local PKCS#8 PEM file holding the 64-byte seed (`private`),
or an AWS KMS key with key spec `ML_KEM_1024` and key usage `ENCAPSULATE_DECAPSULATE` (`kms_key_id`).
`cert` is ignored for ML-KEM keys. The KAS serves them only when `kas.preview.mlkem_tdf_enabled` is on.

With the same flag on, a rewrap request may also carry an ML-KEM-1024 `clientPublicKey` (PEM SPKI, OID 2.16.840.1.101.3.4.4.3), as OpenTDFKit sends for `mlkem-wrapped` key access objects.
The KAS then returns each key in an `mlkem-wrapped` envelope encapsulated to that key, with no session public key.
ML-KEM-768 client keys are refused.

With `kms_key_id`, the private key never leaves KMS:

- The KAS uses the default AWS credential chain (environment, shared config, instance or task role).
  The region comes from the key ARN, otherwise from the AWS configuration.
- The identity it runs as needs `kms:GetPublicKey` and `kms:Decapsulate` on the key.
- At startup the KAS fetches and checks the public key. If KMS can't be reached, access is denied,
  or the key isn't ML-KEM-1024, the KAS logs a warning and still starts with its other keys;
  it retries the KMS key at most every 30 seconds, and until it loads, rewraps with it fail
  with a retryable `unavailable` error, not a `bad request`.
- Each rewrap makes one `Decapsulate` call, with a 5 second timeout, by the key ARN that
  `GetPublicKey` returned, so moving an alias later doesn't affect a running KAS.
- A rewrap request may carry at most `kas.max_mlkem_kaos_per_request` (default 128) `mlkem-wrapped`
  key access objects, summed across its policies; a request over the cap gets `invalid argument`
  and makes no KMS call. Decapsulate calls run one after another, so a request at the cap makes
  that many KMS calls before it answers.

```yaml
server:
  cryptoProvider:
    standard:
      keys:
        - kid: m1
          alg: mlkem:1024
          kms_key_id: arn:aws:kms:us-east-1:111122223333:key/0b9d3a4e-1111-2222-3333-444455556666
services:
  kas:
    preview:
      mlkem_tdf_enabled: true
    keyring:
      - kid: m1
        alg: mlkem:1024
```

ML-KEM keys are not served by the legacy public key endpoint, which returns no key ID,
and are not available when `kas.preview.key_management` is on.
With no `keyring`, a single ML-KEM key is served as the current one; with several, list the current one in the `keyring`.

### Tracing Configuration

Root level key `server.trace`

| Field                        | Description                     | Default | Environment Variable               |
| ---------------------------- | ------------------------------- | ------- | ---------------------------------- |
| `server.trace.enabled`       | Enable distributed tracing      | `false` | OPENTDF_SERVER_TRACE_ENABLED       |
| `server.trace.provider.name` | Tracing provider (file or otlp) | `otlp`  | OPENTDF_SERVER_TRACE_PROVIDER_NAME |

For file provider:
- `server.trace.provider.file.path`: Path to trace file output
- `server.trace.provider.file.prettyPrint`: Enable pretty-printed JSON
- `server.trace.provider.file.maxSize`: Maximum file size in MB
- `server.trace.provider.file.maxBackups`: Maximum number of backup files
- `server.trace.provider.file.maxAge`: Maximum age of files in days
- `server.trace.provider.file.compress`: Enable compression of trace files

For OTLP provider:
- `server.trace.provider.otlp.protocol`: Protocol to use (grpc or http/protobuf)
- `server.trace.provider.otlp.endpoint`: Endpoint URL for the collector
- `server.trace.provider.otlp.insecure`: Whether to use an insecure connection
- `server.trace.provider.otlp.headers`: Headers to include in OTLP requests

Example:

```yaml
server:
  trace:
    enabled: true
    provider:
      name: otlp
      otlp:
        protocol: grpc
        endpoint: "localhost:4317"
        insecure: true
```

## Database Configuration

The database configuration is used to define how the application connects to its database.

Root level key `db`

| Field                                  | Description                                   | Default     | Environment Variables                           |
| -------------------------------------- | --------------------------------------------- | ----------- | ----------------------------------------------- |
| `host`                                 | The host address for the database.            | `localhost` | OPENTDF_DB_HOST                                 |
| `port`                                 | The port number for the database.             | `5432`      | OPENTDF_DB_PORT                                 |
| `database`                             | The name of the database.                     | `opentdf`   | OPENTDF_DB_DATABASE                             |
| `user`                                 | The username for the database.                | `postgres`  | OPENTDF_DB_USER                                 |
| `password`                             | The password for the database.                | `changeme`  | OPENTDF_DB_PASSWORD                             |
| `sslmode`                              | The ssl mode for the database                 | `prefer`    | OPENTDF_DB_SSLMODE                              |
| `schema`                               | The schema for the database.                  | `opentdf`   | OPENTDF_DB_SCHEMA                               |
| `runMigration`                         | Whether to run the database migration or not. | `true`      | OPENTDF_DB_RUNMIGRATION                         |
| `connect_timeout_seconds`              | Connection timeout duration (seconds).        | `15`        | OPENTDF_DB_CONNECT_TIMEOUT_SECONDS              |
| `pool`                                 | Pool configuration settings.                  |             |                                                 |
| `pool.max_connection_count`            | Maximum number of connections per pool.       | `4`         | OPENTDF_DB_POOL_MAX_CONNECTION_COUNT            |
| `pool.min_connection_count`            | Minimum number of connections per pool.       | `0`         | OPENTDF_DB_POOL_MIN_CONNECTION_COUNT            |
| `pool.max_connection_lifetime_seconds` | Maximum seconds per connection lifetime.      | `3600`      | OPENTDF_DB_POOL_MAX_CONNECTION_LIFETIME_SECONDS |
| `pool.min_idle_connections_count`      | Minimum number of idle connections per pool.  | `0`         | OPENTDF_DB_POOL_MIN_IDLE_CONNECTIONS_COUNT      |
| `pool.max_connection_idle_seconds`     | Maximum seconds allowed for idle connection.  | `1800`      | OPENTDF_DB_POOL_MAX_CONNECTION_IDLE_SECONDS     |
| `pool.health_check_period_seconds`     | Interval seconds per health check.            | `60`        | OPENTDF_DB_POOL_HEALTH_CHECK_PERIOD_SECONDS     |




Example:

```yaml
db:
  host: localhost
  port: 5432
  database: opentdf
  user: postgres
  password: changeme
  sslmode: require
  schema: opentdf
  runMigration: false
  connect_timeout_seconds: 15
  pool:
    max_connection_count: 4
    min_connection_count: 0
    max_connection_lifetime_seconds: 3600
    min_idle_connections_count: 0
    max_connection_idle_seconds: 1800
    health_check_period_seconds: 60
```

## Security Configuration

Root level key `security`

| Field               | Description                                                                                     | Default |
| ------------------- | ----------------------------------------------------------------------------------------------- | ------- |
| `unsafe.clock_skew` | Platform-wide maximum tolerated clock skew for token verification (Go duration, use cautiously) | `1m`    |

> **Warning:** Increasing `unsafe.clock_skew` weakens token freshness guarantees. Only raise this value temporarily while you correct clock drift.

## Services Configuration

Root level key `services`

### Key Access Server (KAS)

Root level key `kas`

Environment Variable: `OPENTDF_SERVICES_KAS_KEYRING='[{"kid":"k1","alg":"rsa:2048"},{"kid":"k2","alg":"ec:secp256r1"}]'`

| Field                    | Description                                                                     | Default  |
| ------------------------ | ------------------------------------------------------------------------------- | -------- |
| `keyring.*.kid`          | Which key id this is binding                                                    |          |
| `keyring.*.alg`          | (Optional) Associated algorithm. (Allows reusing KID with different algorithms) |          |
| `keyring.*.legacy`       | Indicates this may be used for TDFs with no key ID; default if all unspecified. | inferred |
| `preview.ec_tdf_enabled` | Whether tdf based ecc support is enabled.                                       | `false`  |
| `preview.key_management` | Whether new key management features are enabled.                                | `false`  |
| `preview.mlkem_tdf_enabled` | Whether `mlkem:1024` keys, `mlkem-wrapped` rewraps and ML-KEM-1024 client session keys are enabled. See [ML-KEM-1024 keys](#ml-kem-1024-keys). | `false`  |
| `root_key`               | Key needed when new key_management functionality is enabled.                    |          |
| `enforce_dissem`         | Enforce each policy's `dissem` list against the requester's token `sub`, for every caller. See below. | `false`  |
| `max_mlkem_kaos_per_request` | Most `mlkem-wrapped` key access objects one rewrap request may carry, summed across its policies. `0` means the default; negative stops the server at startup. See below. | `128` |
| `takedowns.table`        | DynamoDB table of taken-down policy uuids. Empty or absent turns takedowns off. See [Takedowns](#takedowns). |          |
| `takedowns.region`       | AWS region of the table. Empty uses the AWS default configuration.              |          |
| `takedowns.refresh`      | How often the list is reloaded; at least `1s`. A number without a unit is refused. | `30s`    |
| `takedowns.stale_alarm`  | Age of the last successful load past which each failed reload logs an error; at least `1s`. | `300s`   |

`enforce_dissem` (environment variable `OPENTDF_SERVICES_KAS_ENFORCE_DISSEM`, which takes effect only when the key is present in the YAML file; the environment value must be `true` or `false`, and anything else stops the server at startup): when `true`, a policy whose `dissem` list is non-empty is released only when the list names the requesting entity's identifier, the verified access token's `sub`, exactly (case-sensitive, no trimming). An empty list, or no list, leaves the decision to ABAC alone, and the ABAC decision is always still required. A requester outside the list gets `forbidden` for every key access object of that policy, like an ABAC denial. When `false` (the default) the KAS keeps upstream's behaviour: `dissem` is logged as not enforced and ignored. Before enabling it, check which identifiers your TDFs put in `dissem`: a TDF that lists something other than its readers' token `sub` (a group name, an email address) becomes unreadable to them.

`max_mlkem_kaos_per_request` (environment variable `OPENTDF_SERVICES_KAS_MAX_MLKEM_KAOS_PER_REQUEST`, which takes effect only when the key is present in the YAML file; the value must be a decimal integer, and anything else stops the server at startup): each `mlkem-wrapped` key access object can cost a billed KMS `Decapsulate` call, made before the policy binding and access decision are checked, so this bounds what one request can spend. It does not limit how many requests a caller makes; add a rewrap check for that. Clients that split bulk rewraps (OpenTDFKit 6.0.1 sends at most 8 per request) are unaffected; the cap matters for clients that send a whole catalog in one request.

#### Takedowns

```yaml
services:
  kas:
    takedowns:
      table: prod-moderation-takedowns   # empty or absent: off
      region: us-east-1                  # optional
      refresh: 30s
      stale_alarm: 300s
```

With a table configured, key rewrap refuses to release a key whose policy uuid has been taken down. The check runs for each key access object after its policy binding is verified and before the access decision, on the uuid of that verified policy, compared in lowercase. A refused key access object fails on its own with `content_removed` (permission denied); other key access objects and policies in the same request are unaffected. A legacy single-object request is answered with that error, as for a denial.

The list is the table's items whose `state` is `active`, keyed by `policyUuid` (a lowercase hyphenated uuid; other values are skipped and logged). The KAS reads it with a filtered `Scan` that projects only `policyUuid` and `state`, so its AWS identity needs only `dynamodb:Scan` on that table, using the default AWS credential chain. The list is loaded in the background at startup and reloaded every `refresh`. A failed reload keeps the last list and logs a warning; once the last successful load is older than `stale_alarm`, each failure also logs the error `takedown list stale`. Startup does not wait for the first load, but until it succeeds every key access object is refused with `takedowns_unavailable` (unavailable, retryable). With no table, there is no check and no AWS client. The block is read at startup; changing it needs a restart.

Independently of the table, keys reserved for the licensed media key server are not released by key rewrap: such a key access object fails with `licensed_playback_only` (permission denied).

Each of these refusals (`content_removed`, `takedowns_unavailable`, `licensed_playback_only`) is written as a rewrap audit record with result `error`, like an access denial. The record's object id is the policy uuid, and its `eventMetaData` adds `reason` (the refusal word) and `keyAccessObjectID` to the usual `keyID`, `policyBinding`, `tdfFormat` and `algorithm`.

#### Rewrap checks

A program that starts the platform can add checks that the KAS runs on every rewrap request after the caller is authenticated and before any key is unwrapped, so before any KMS call: for example exfiltration volume, fraud signals or per-caller rate limits. A check implements `access.RewrapCheck` and is passed with `server.WithKASRewrapChecks(...)`. It sees the caller's `sub` and client id, the client public key, the policies and key access objects asked for, their counts, the peer address and the request headers. Checks run in order and the first refusal stops the request: `access.RefuseRewrap(reason)` answers `permission denied` ("forbidden", the reason is only logged), a `*connect.Error` is returned as it is (for example `resource exhausted` for a rate limit), and any other error fails the request closed with an internal error. No check is registered by default.

The diagram shows where the checks run in a rewrap request:

```mermaid
sequenceDiagram
    autonumber
    participant C as Client
    participant A as Auth interceptor
    participant K as KAS Rewrap
    participant R as Rewrap checks
    participant T as tdf3Rewrap
    participant D as KeyDelegator (KMS)
    participant P as Authorization (PDP)

    C->>A: Rewrap(signed request token, access token)
    A->>A: Verify access token and DPoP
    A->>K: Authenticated request
    K->>K: extractSRTBody (verify SRT signature)
    K->>K: getEntityInfo (sub, client id)
    opt One or more checks registered
        K->>R: runRewrapChecks(RewrapCheckRequest)
        loop Each check, in order
            R->>R: CheckRewrap(ctx, req)
        end
        alt A check refuses or fails
            R-->>K: RefuseRewrap / connect.Error / other error
            K-->>C: permission denied / that error / internal (fail closed)
        else Every check passes
            R-->>K: nil
        end
    end
    K->>T: tdf3Rewrap(requests, client public key, entity)
    T->>T: Count mlkem-wrapped KAOs
    alt More than max_mlkem_kaos_per_request
        T-->>C: invalid argument (no KMS call made)
    else Within the cap
        loop Each key access object
            T->>D: Decrypt(kid, wrapped key)
            Note over D: ML-KEM keys: one billed KMS Decapsulate each
            D-->>T: DEK
            T->>T: Verify policy binding
        end
        T->>P: canAccess(entity, policies)
        P-->>T: Permit or deny per policy
        T->>T: Rewrap permitted DEKs to client public key
        T-->>K: Results per policy and KAO
        K-->>C: RewrapResponse
    end
```

Example:

```yaml
security:
  unsafe:
    # Increase only when diagnosing clock drift issues
    # clock_skew: 90s

services:
  kas:
    keyring:
      - kid: e2
        alg: ec:secp256r1
      - kid: e1
        alg: ec:secp256r1
        legacy: true
      - kid: r2f
        alg: rsa:2048
      - kid: r1
        alg: rsa:2048
        legacy: true
```

### Authorization

Root level key `authorization`

> **Note:** Both Authorization v1 and v2 use the same configuration section, but some keys are version-specific. See below for details.

#### Shared Keys (v1 & v2)

| Field                                             | Description | Default | Environment Variables |
| ------------------------------------------------- | ----------- | ------- | --------------------- |
| *(none currently; all keys are version-specific)* |             |         |                       |

#### Authorization v1 Only

| Field        | Description              | Default                                | Environment Variables                     |
| ------------ | ------------------------ | -------------------------------------- | ----------------------------------------- |
| `rego.path`  | Path to rego policy file | Leverages embedded rego policy         | OPENTDF_SERVICES_AUTHORIZATION_REGO_PATH  |
| `rego.query` | Rego query to execute    | `data.opentdf.entitlements.attributes` | OPENTDF_SERVICES_AUTHORIZATION_REGO_QUERY |

#### Authorization v2 Only

| Field                                       | Description                                                    | Default | Environment Variables |
| ------------------------------------------- | -------------------------------------------------------------- | ------- | --------------------- |
| `entitlement_policy_cache.enabled`          | Enable the entitlement policy cache                            | `false` |                       |
| `entitlement_policy_cache.refresh_interval` | How often to refresh the entitlement policy cache (e.g. `30s`) |         |                       |

#### Example: Authorization v1

```yaml
services:
  authorization:
    rego:
      path: /path/to/policy.rego
      query: data.opentdf.entitlements.attributes
```

#### Example: Authorization v2

```yaml
services:
  authorization:
    entitlement_policy_cache:
      enabled: false
      refresh_interval: 30s
```

### Entity Resolution

Root level key `entityresolution`

> **Note:** Both Entity Resolution v1 and v2 use the same configuration section. All configuration keys are shared between v1 and v2, except `cache_expiration`, which is only used in v2.

#### Shared Keys (v1 & v2)

| Field                   | Description                                                                                    | Default    | Environment Variable                                    |
| ----------------------- | ---------------------------------------------------------------------------------------------- | ---------- | ------------------------------------------------------- |
| `mode`                  | The mode in which to run ERS (`keycloak` or `claims`). Leave it unset when `sources` selects the [composite resolver](#composite-resolver); setting both is a startup error | `keycloak` | OPENTDF_SERVICES_ENTITYRESOLUTION_MODE                  |
| `url`                   | Endpoint URL for the entity resolution service (specific to `keycloak` mode)                   | `""`       | OPENTDF_SERVICES_ENTITYRESOLUTION_URL                   |
| `clientid`              | Keycloak client ID for authentication (specific to `keycloak` mode)                            | `""`       | OPENTDF_SERVICES_ENTITYRESOLUTION_CLIENTID              |
| `clientsecret`          | Keycloak client secret for authentication(specific to `keycloak` mode)                         | `""`       | OPENTDF_SERVICES_ENTITYRESOLUTION_CLIENTSECRET          |
| `realm`                 | Keycloak realm for authentication (specific to `keycloak` mode)                                |            | OPENTDF_SERVICES_ENTITYRESOLUTION_REALM                 |
| `legacykeycloak`        | Enables legacy Keycloak compatibility (`/auth` as base endpoint) (specific to `keycloak` mode) | `false`    | OPENTDF_SERVICES_ENTITYRESOLUTION_LEGACYKEYCLOAK        |
| `inferid.from.email`    | Infer entity IDs from email addresses (specific to `keycloak` mode)                            | `false`    | OPENTDF_SERVICES_ENTITYRESOLUTION_INFERID_FROM_EMAIL    |
| `inferid.from.username` | Infer entity IDs from usernames (specific to `keycloak` mode)                                  | `false`    | OPENTDF_SERVICES_ENTITYRESOLUTION_INFERID_FROM_USERNAME |
| `inferid.from.clientid` | Infer entity IDs from client IDs (specific to `keycloak` mode)                                 | `false`    | OPENTDF_SERVICES_ENTITYRESOLUTION_INFERID_FROM_CLIENTID |

#### Entity Resolution v1 Only

| Field              | Description | Default | Environment Variables |
| ------------------ | ----------- | ------- | --------------------- |
| *(none currently)* |             |         |                       |

#### Entity Resolution v2 Only

| Field              | Description                                                                                                            | Default  | Environment Variable |
| ------------------ | ---------------------------------------------------------------------------------------------------------------------- | -------- | -------------------- |
| `cache_expiration` | Cache duration for entity resolution results (e.g., `30s`). Disabled if not set or zero. (specific to `keycloak` mode) | disabled |                      |

#### Example: Entity Resolution v1

```yaml
services:
  entityresolution:
    url: http://localhost:8888/auth
    clientid: "tdf-entity-resolution"
    clientsecret: "secret"
    realm: "opentdf"
    legacykeycloak: true
    inferid:
      from:
        email: true
        username: true
```

#### Example: Entity Resolution v2

```yaml
services:
  entityresolution:
    url: http://localhost:8888/auth
    clientid: "tdf-entity-resolution"
    clientsecret: "secret"
    realm: "opentdf"
    legacykeycloak: true
    inferid:
      from:
        email: true
        username: true
    cache_expiration: 30s
```


#### Composite resolver

The composite entity resolver (`service/entityresolution/composite/v2`) unions the direct entitlements of independently configured sources, each limited to the attribute definitions it owns, then applies constraints that only remove grants. It also reports what each device in a chain is; the rules for what a device allows are the policy file's ([devices in a chain](#composite-resolver-devices-in-a-chain)). A `sources` key under `entityresolution` selects it, for v2 only; setting `mode` as well is a startup error, and so is a config that fails validation. v1 authorization has no composite resolver.

On the token route (the KAS rewrap and licence decisions) it verifies each token as a CWT against its issuer's COSE key set (signature, issuer, audience, `exp`), runs the sources and constraints, and seals the result into the chain as `arkavo_evidence` (HMAC-SHA256 under `evidence.seal_key`). `ResolveEntities` turns a sealed entity into its representation without running the sources again. A token that is not a verified CWT, an unsigned JWT included, gets no grants. An unsealed claims chain counts only from a PEP on `evidence.claims_chain_peps`, and only `pep_assertable` sources read it. The authorization service must set `allow_direct_entitlements: true`.

| Field | Description | Default |
| --- | --- | --- |
| `deadline` | Time each source has to answer, as a duration string (`300ms`). A source that misses it, errors or panics contributes nothing. At least `1ms`: a bare number is read as nanoseconds, so `deadline: 300` is a startup error. | `300ms` |
| `evidence.issuers[]` | Token issuers: `issuer`, `cose_keys_url` and `audience`, all required. At least one; listing an issuer twice is a startup error. | |
| `evidence.seal_key` | HMAC key that seals and opens `arkavo_evidence`: standard base64 with padding, at least 32 bytes decoded (`openssl rand -base64 32`). Required; see below for how to supply it. | |
| `evidence.previous_seal_keys` | Keys that open but never seal, for rotating `seal_key`. Same format. | `[]` |
| `evidence.claims_chain_peps` | Client IDs of the PEPs whose unsealed claims chains are accepted. Empty accepts none. Each entry is the exact value the platform derives for the caller through `server.auth.policy.client_id_claim`; see below. | `[]` |
| `sources[].id` | Unique source name, used in outcomes, provenance and logs. | |
| `sources[].type` | `patreon-token`, `patreon-identity`, `token-claims` or `identity-claims`. A `device-class` source fails startup: a device never grants, see [devices in a chain](#composite-resolver-devices-in-a-chain). | |
| `sources[].issuer` | The one issuer (from `evidence.issuers`) whose tokens the source reads. | |
| `sources[].grants` | Attribute definition FQNs (`https://<namespace>/attr/<name>`) the source owns. A grant outside them is dropped, and two sources listing the same definition is a startup error. A `patreon-token` or `patreon-identity` source must list exactly `https://<entitlements_namespace>/attr/campaign` and `https://<entitlements_namespace>/attr/campaign-tier`. | |
| `sources[].actions` | Actions the source's grants may carry. | `[read]` |
| `sources[].subjects` | Subject kinds the source serves: `person`, `agent`, `device`. | all three |
| `sources[].pep_assertable` | Whether the source also reads an allowlisted PEP's claims chain. | `false` |
| `sources[].properties_key` | Key under which the source's properties appear in the entity representation (`patreon` keeps `.patreon.*` subject mappings). Unset drops them. Properties are not partitioned by capability: whatever a source puts under its key reaches every subject mapping that selects it, whatever definitions the source owns. So two sources sharing a key is a startup error. | |
| `sources[].deadline` | Replaces `deadline` for this source alone, as a duration string. Every other source keeps the global one. | `deadline` |
| `sources[].claim` | `token-claims` and `identity-claims` only: the claim holding attribute value FQNs. | |
| `sources[].entitlements_namespace` | `patreon-token` and `patreon-identity` only: namespace of the `campaign` and `campaign-tier` definitions. | `patreon.arkavo.com` |
| `sources[].infer_unknown_as_free` | `patreon-token` and `patreon-identity` only: give a subject with no `arkavo_patreon` claim the free `.patreon` view. | `false` |
| `identity_entities` | How a `patreon-identity` source reaches identity; see [Patreon from identity](#composite-resolver-patreon-from-identity). | |
| `constraints.agent_status` | Where to ask authnz-rs whether an agent is eligible; see [agent status](#composite-resolver-agent-status). Unset withholds every agent subject. | |

**Supplying `seal_key`.** With the default config loader, `OPENTDF_SERVICES_ENTITYRESOLUTION_EVIDENCE_SEAL_KEY` sets `evidence.seal_key`, but only when the key is present in the YAML file (an empty value is enough: `seal_key: ""`), as for every environment variable in this section. Otherwise set it in the config file or a mounted config. Keep it secret: `ResolveEntities` honours whatever a valid seal holds, so anyone with the key can forge evidence that grants any entitlement.

**Setting `claims_chain_peps`.** The resolver compares each entry with the client ID the platform derived for the caller through `server.auth.policy.client_id_claim`, so an entry must be exactly that value, not the PEP's name or account. In production the claim is `arkavo_account_id`, which for a PEP's `client_credentials` service token is `client:<id>`: record the catalog node's value in that form. Never list an account UUID: every token of that account carries it in `arkavo_account_id`, its agents' tokens included, so every one of them would be accepted as the PEP. A refused chain logs the client ID it saw, so a wrong entry shows in one line.

```yaml
services:
  entityresolution:
    evidence:
      issuers:
        - issuer: https://identity.arkavo.net
          cose_keys_url: https://identity.arkavo.net/.well-known/cose-keys
          audience: https://platform.arkavo.net
      seal_key: ""   # set via OPENTDF_SERVICES_ENTITYRESOLUTION_EVIDENCE_SEAL_KEY
      claims_chain_peps: ["client:<catalog node client ID>"]
    sources:
      - id: patreon
        type: patreon-token
        issuer: https://identity.arkavo.net
        grants:
          - https://patreon.arkavo.com/attr/campaign
          - https://patreon.arkavo.com/attr/campaign-tier
        properties_key: patreon
        pep_assertable: true
        infer_unknown_as_free: true
```

Complete configs: [`examples/config/opentdf-patreon-prod.yaml`](../examples/config/opentdf-patreon-prod.yaml) and [`examples/config/opentdf-arkavo-local-test.yaml`](../examples/config/opentdf-arkavo-local-test.yaml). What the `patreon-token` source grants: [`service/entityresolution/patreon/v2/README.md`](../service/entityresolution/patreon/v2/README.md).

**A creator's own content.** A creator with no Patreon campaign opens their own recordings and catalog metadata through `https://arkavo.net/attr/creator/value/<arkavo account id>`, which identity.arkavo.net mints into `arkavo_entitlements`. The policy declares the `creator` definition with no values (`values: []`), as for `campaign`, and a `token-claims` source owning it grants the value with the default action `read`. Set `pep_assertable: true` on that source, as on the `patreon` source: the catalog node opens a creator's catalog (`GET /v2/catalogs/<sub>`) by deciding on the claims chain it verified, so an allowlisted PEP is trusted for creator values exactly as for campaign values. Definitions combine as AND, so Creator tags a TDF with either the Patreon campaign attributes or the creator attribute, never both; the platform does not check this.

```yaml
      - id: creator
        type: token-claims
        issuer: https://identity.arkavo.net
        claim: arkavo_entitlements
        grants:
          - https://arkavo.net/attr/creator
        pep_assertable: true
```

**Catalog publishing.** The catalog node asks the platform whether a creator may `publish` a catalog under its envelope's one attribute (opentdf-platform#78). Two grants make the existing catalogs publishable:

- **Own `creator` value:** an `own-account` source owning `https://arkavo.net/attr/creator` grants a person `creator/value/<arkavo_account_id>` (a canonical UUID, lowercased) with its configured actions, `read` and `publish`; `publish` only for a subject that also holds `https://patreon.arkavo.com/attr/arkavo-creator/value/publish`, so a viewer holds no publishing grant and `publishing_status` is never asked about one. It replaces the `token-claims` source that granted the same value read-only from `arkavo_entitlements`. Its rules are those of the `purchase` source: exactly one definition (never `purchase`), only `read`/`publish`, persons only, no options.
- **Campaign value:** with `publish_own_campaign: true` on the `patreon-token` (or `patreon-identity`) source, a campaign's creator also gets `publish` on `campaign/value/<id>`, when `arkavo_patreon` says `role: creator` with that `campaign_id` **and** the value is in `arkavo_entitlements`. The role alone never grants. Like the own-value sources, it also needs `https://patreon.arkavo.com/attr/arkavo-creator/value/publish` (the paid creator entitlement): without it the campaign stays read-only, since owning a campaign is not paying Arkavo. The source's `actions` must include `publish`; its tier and member grants stay `read`.

While `constraints.publishing_status` withholds a creator, every grant carrying `publish` loses it and keeps its other actions; `arkavo-creator` values are dropped as before. arks is asked only when the decision's action is `publish`, or unknown (`GetEntitlements`, which names none): the PDP passes the action to the ERS (`action`, an Arkavo fork field on both ERS requests), and for any other action the publishing grants are removed without asking, so a creator's reads make no call and their sealed evidence carries no `publish` arks never cleared.

```yaml
      - id: creator
        type: own-account
        issuer: https://identity.arkavo.net
        grants:
          - https://arkavo.net/attr/creator
        actions: [read, publish]
        subjects: [person]
        pep_assertable: true
```

**Official account (fixed).** Content every signed-in person may open, from Arkavo's official account, is sealed to `https://arkavo.net/attr/official/value/<account id>` (the bare lowercase account UUID). The policy declares `official` with no values. A `fixed` source owning it grants every trusted person `read` on each configured value: a person (not an agent or device) whose claims are trusted (a verified token from the source's issuer, or a claims chain from a `claims_chain_peps` client when `pep_assertable`) and carry a canonical UUID `arkavo_account_id`. An account named in `publishers` also gets `publish` on its own value, only alongside `arkavo-creator/value/publish`, and loses it while `publishing_status` reports it suspended, as for `own-account`. The source reads no claim, and as the definition's only owner it is the only grantor: an `official` value carried in a token grants nothing. Its `grants` must be exactly one definition; `values` (at least one, lowercase, each one path segment) and `publishers` (each a lowercase account UUID among `values`) are its only options; `actions` must include `read` and include `publish` exactly when `publishers` is set; `subjects` only `person`. The same type with `read` alone serves fixed values that are not accounts, such as content categories. An unmet `official` value reads `denied`.

```yaml
      # Arkavo's official account 5c48ded9-a1ab-4888-8980-16d9a92092e2, the
      # `arkavo` user: did:webvh:QmPQfg3Dw3r8geAeWvZCXQ1PtwprZV9XXzt7ge4PsxpXme:identity.arkavo.net:dids:arkavo
      # (alias did:web:arkavo.arkavo.social). For people to check; no rule reads a DID.
      - id: official
        type: fixed
        issuer: https://identity.arkavo.net
        grants:
          - https://arkavo.net/attr/official
        values: [5c48ded9-a1ab-4888-8980-16d9a92092e2]
        publishers: [5c48ded9-a1ab-4888-8980-16d9a92092e2]
        actions: [read, publish]
        subjects: [person]
        pep_assertable: true
```

**Content categories (fixed).** A recording assessed on the creator's device carries `https://arkavo.net/attr/content-category/value/<category>` for each category found, or `none` when clean (opentdf-platform#58). The policy declares `content-category` with rule `allOf` and values `none`, `nudity` and `violence`, so a viewer needs every category the recording carries, ANDed with its audience (campaign, creator, purchase or official). A read-only `fixed` source grants the values; today every trusted person gets all three. Categories never open content alone. To gate by age later, narrow the source's `values` to `none` and grant `nudity` and `violence` from an age entitlement through another source; recordings need no change. An unheld category reads `denied`.

```yaml
      - id: content-category
        type: fixed
        issuer: https://identity.arkavo.net
        grants:
          - https://arkavo.net/attr/content-category
        values: [none, nudity, violence]
        actions: [read]
        subjects: [person]
        pep_assertable: true
```

**Sold content (purchase).** Content a viewer buys time-limited access to, outside Patreon, is sealed to `https://arkavo.net/attr/purchase/value/<creator account id>` (opentdf-platform#78), the creator's bare lowercase account UUID. The policy declares `purchase` with no values, as for `creator`. A `purchase` source owning it grants a person their own value, built from the token's `arkavo_account_id` when that is a canonical UUID: the own-account rule, by which a creator opens and publishes what they sell. As for `own-account`, `publish` is granted only alongside `arkavo-creator/value/publish`. Its `grants` must be exactly the `purchase` definition, its `actions` only `read` and `publish`, its `subjects` only `person`, and it reads no options; agents, devices and subjects with no trust get nothing. While `constraints.publishing_status` is set and arks does not answer that the creator is not suspended, the own value loses `publish` and keeps `read`, as `arkavo-creator` values are dropped. With `purchase_lookup` set, the source also grants **buyers** `read` (never `publish`) on each other value of `purchase` among the decision's requested resources, when identity answers `GET /accounts/<buyer>/purchases/<creator>` with 200 `{"expires_at": <unix seconds>}`. A 404 or any failure grants nothing. A yes is cached for at most `cache_ttl` (default and maximum 5 s) and never past `expires_at`, and the grant itself expires then too, so a refund or expiry takes effect within about 5 s, sealed evidence included. A no (404, or an `expires_at` already past) is cached for `cache_ttl` too, so a non-buyer's reads do not each call identity; **a new purchase therefore applies at most `cache_ttl` (5 s) after a no was cached**. A failure is never cached. At most 16 creators are looked up per decision, under the source deadline less 25 ms, so a slow identity denies the buyer but keeps the creator's own value. `GetDecision` passes its resources to the ERS on the token route and, in this fork, on the entity-chain route too (`ResolveEntitiesRequest.resources`), so the catalog node's claims chain and the KAS's token decide a buyer alike; `GetEntitlements` carries none, so it lists no bought values. The client must be on identity's `ENTITY_CLIENT_IDS` or `ADMIN_CLIENT_IDS`.

```yaml
      - id: purchase
        type: purchase
        issuer: https://identity.arkavo.net
        grants:
          - https://arkavo.net/attr/purchase
        actions: [read, publish]
        subjects: [person]
        pep_assertable: true
```

```yaml
    # services.entityresolution, beside sources:
    purchase_lookup:
      url: https://identity.arkavo.net
      client_id: opentdf-platform
      client_secret: ""   # a secret: supply it as the seal key is, never in a committed file
      # timeout: 3s      # at most 5s; the source deadline usually bounds it first
      # cache_ttl: 5s    # at most 5s
```

**Converting a `patreon` or `arkavo` mode config.** Those modes are gone: `mode: patreon` or `mode: arkavo`, in any case, is a startup error. So is any of their top-level keys below, with or without `sources`, and an `evidence` or `constraints` block without `sources` (it would otherwise start Keycloak). `cache_expiration` stays where it is.

| Old top-level key | In the composite |
| --- | --- |
| `trust_materialized_claims` | Removed. A source reads claims only from a verified CWT or, when `pep_assertable`, from a PEP on `evidence.claims_chain_peps`. |
| `trusted_issuer` | `evidence.issuers[].issuer` (with its `cose_keys_url` and `audience`), named by each source's `sources[].issuer`. |
| `infer_unknown_as_free` | `sources[].infer_unknown_as_free` on the `patreon-token` source. |
| `entitlements_namespace` | `sources[].entitlements_namespace` on the `patreon-token` source. |
| `agent_status` | `constraints.agent_status`. |
| `device_class_ceilings` | Removed. A device never grants, and what a device class is capped to is `caps` in the policy file's `device_rules`: see [devices in a chain](#composite-resolver-devices-in-a-chain). A config still setting a non-empty `constraints.device_class_caps`, or a source of `type: device-class`, fails startup and points there. |
| `client_id_claim` | Removed. The subject's account is always `arkavo_account_id`; a PEP's client ID is what the platform derives through `server.auth.policy.client_id_claim`. |
| `direct_entitlement_actions` | `sources[].actions`. |

#### Composite resolver: devices in a chain

A device narrows what a person keeps and never grants, and never becomes a co-subject: a device alone gets nothing. The composite resolver says what a device *is* (its class, app and app environment, and whether it belongs to the person); the rules for what that allows are the policy file's `device_rules`, not the resolver config.

`device_rules` presume the composite resolver, which writes the device marker itself. Under any other resolver no device is ever reported (the claims and multi-strategy resolvers drop a caller's `arkavo_device` and `arkavo_device_token`), so requirements deny the grants they guard and caps never apply.

A PEP sends a person's chain with each DeviceCheck device as a `CATEGORY_ENVIRONMENT` entity (the AuthZEN CWT profile; arks builds this chain).

- **The device is a signed token.** The entity's only claim is `arkavo_device_token`, the raw DeviceCheck CWT. The resolver verifies it with the verifier of the token's issuer, from any caller: the signature, not the caller, is trusted. A verified token that is a device token (`arkavo_npe.type: device`, or an `aud` naming `arkavo:devicecheck`) gives the device's class (`arkavo_npe.class`: `attested` or `managed`), app (`arkavo_npe.app_id_hash`, the lowercase hex SHA-256 of `<TeamID>.<BundleID>`) and app environment (`arkavo_npe.app_env`: `production` or `development`). `attested` means an App Attest assertion within `arkavo_npe.attestation_expiry`, which authnz-rs sets 15 minutes after the assertion while the token lasts an hour; once it has passed, or when the token carries none, the device reads as `managed`. A token that does not verify (a wrong audience, say), has expired, or is not a device token is a device of class `unverified` with no app, and it never binds, so the whole chain is denied (below). A verified token whose class is missing or unknown reads `unverified` too, though it can still bind and keep its app. A device token entity is never resolved by the sources and holds no grants. It must be a `CATEGORY_ENVIRONMENT` entity: one of any other category fails the request (`InvalidArgument`), on `GetDecision` and `GetEntitlements` alike.
- **Claims from a PEP carry no weight.** A device sent as plain claims, from a PEP on `claims_chain_peps` (`arkavo_npe.type: device`, or an `aud` naming `arkavo:devicecheck`), is still a device, but its class reads as `unverified` and it has no app, whatever the claims say. It is never bound, so a person's chain that carries one is denied (below).
- **Binding.** A device is bound to the person only if it is a verified token and its `iss` and `arkavo_account_id` equal those of every subject entity in the request. A subject's come from its PEP claims, or from its sealed evidence. A subject or device with either missing never binds, and an anonymous subject (claims from a caller not on `claims_chain_peps`) never binds. Binding counts subjects by entity ID, so the resolver and the PDP both refuse a chain in which two entities share an ID.
- **An unbound device denies.** The PDP keeps no grant for any subject of the chain, on `GetDecision` and `GetEntitlements` alike: ignoring the device would drop its cap and widen the person's grants. A chain with a device and no subject is denied too. This holds with or without `device_rules`.
- **A DeviceCheck token as the subject** (KAS rewrap from iOS) is a person plus its device. On the token route the resolver splits it: the person is resolved from the token's claims without `arkavo_npe`, `cnf` and the `arkavo:devicecheck` audience, as any person token; the device (class, app, environment) is sealed into the person's evidence. It binds as a chain's device does: only if the token carries `iss` and `arkavo_account_id` and every subject in the chain matches them, so in a chain of that subject alone it binds when the token carries both. Its `attested` class lapses at `attestation_expiry` as in a chain, though the evidence lasts until the token expires. Device rules then apply as in a chain. The token's class no longer grants anything: the old `device-class` source is gone.
- **Other environment entities** are still skipped: a claims entity (the node's `region`) after it resolves to no device, any other kind (a token's client ID) before the resolver sees it. `GetEntitlements` reports the subjects only.
- **Reserved:** the resolver hands the device to the PDP under the representation property `arkavo_device`, and the token travels under the claim `arkavo_device_token`. No source may use either as its `properties_key`.

#### Composite resolver: device rules

Device rules are a top-level `device_rules` section of the policy file (`services.authorization.policy_file`). Only the file store carries them; a database-backed policy has none, and with no rules devices change nothing but the binding and lone-device denials in [devices in a chain](#composite-resolver-devices-in-a-chain).

```yaml
device_rules:
  requirements:
    - grants:
        - https://patreon.arkavo.com/attr/arkavo-creator/value/publish
      device_classes: [attested]
      apps:                                  # optional; <TeamID>.<BundleID>
        - M8GS7ZT95Y.com.arkavo.Arkavo        # iOS
        - M8GS7ZT95Y.com.arkavo.ArkavoCreator # macOS
      app_envs: [production]                 # optional
  caps:
    - device_class: managed
      keeps:
        - https://patreon.arkavo.com/attr/campaign          # a definition FQN covers every value, synthetic ones included
        - https://patreon.arkavo.com/attr/campaign-tier
```

| Field | Description |
| --- | --- |
| `requirements[].grants` | Value FQNs (that value) or definition FQNs (every value under it) the requirement guards. |
| `requirements[].device_classes` | Classes (`attested`, `managed`, `unverified`) that meet the requirement. Required, not empty. |
| `requirements[].apps` | Optional. `<TeamID>.<BundleID>` of the apps that meet it (a 10-character Team ID, a dot, a bundle ID). The policy names apps readably; the loader hashes them and the token carries the hash. A device with no app never meets a requirement that sets `apps`. |
| `requirements[].app_envs` | Optional. `production` or `development`. A device with no known environment never meets a requirement that sets `app_envs`. |
| `caps[].device_class` | The class the cap applies to; at most one cap per class. |
| `caps[].keeps` | Value or definition FQNs a person keeps while a device of that class is in the decision. |

- **Requirement:** a guarded grant is kept only if the decision has at least one device that meets all of the requirement. A decision with no device drops it, on every route, including a direct `GetDecisionMultiResource` claims call that sends none.
- **Cap:** for each device whose class has a cap, the person keeps only what its `keeps` matches. Several devices intersect. A class with no cap narrows nothing.
- **Both apply:** a grant survives only if it passes every requirement and every cap.
- **Matching** is case-insensitive and exact: a value FQN matches that value, a definition FQN every value under it (campaign and tier values are synthetic, so they need definition matching). A hierarchy value does not cover the values below it.
- **Validation at load.** Any failure fails the policy load rather than load a rule that allows by accident. Every FQN must parse and name an attribute definition the file declares (a value FQN under a definition with declared values must name one of them), and no rule may name an attribute whose rule is `hierarchy`. `apps` and `app_envs` may be omitted, but a present and empty `apps: []` or `app_envs: []` fails the load rather than allow any app or environment. `device_rules` rejects keys it does not know, so a misspelled `app_envs` cannot widen a rule.
- **Logs.** When it loads the policy file, the authorization service logs at Info `device_rules loaded` with the number of `requirements` and `caps`, or that the file declares none. Each grant a rule drops is logged at Info (`device rules dropped grants`) with the entity and why: `unbound_device`, `requirement` or `cap`.

The requirement above is the one this was built for: publishing needs an attested device running a production Arkavo app. That blocks a re-signed app, a simulator and a direct API script. It does not detect a jailbroken device, and a locally signed macOS developer build reports `production`, so there it means signed by the Arkavo team. In the shipped Patreon configs the `identity-core` source is `pep_assertable: true` with `actions: [publish]`, so the catalog node's chain carries `publish` for its person (opentdf-platform#59). There the requirement is met only by the chain's device token, which arks forwards and which must bind to that person.

**Deployment preconditions.** Binding and verification fail closed, so check these before deploying the binary:

- PEP subject claims on the chain route must carry `iss` and `arkavo_account_id`. Without both, a device token never binds and the chain is denied.
- The DeviceCheck token's `aud` must include the `audience` of its issuer in `evidence.issuers[]`, the one the resolver's verifier for that issuer checks (the platform audience). authnz-rs adds the platform audience to the token only when its own platform audience is configured; otherwise the token fails verification, so the device is `unverified` and unbound and the whole chain is denied.
- arks must forward `arkavo_device_token` before this platform version deploys. arks forwards a device today as plain claims (`{sub, iss, aud, kid}`), which this version reads as an unbound PEP-claims device, so the whole decision denies.
- `policy.patreon.yaml` must declare `patreon.arkavo.com/attr/arkavo-creator`, with the value `publish`, before a rule names it; otherwise the policy load fails. The production example does not declare it yet.

**Rollout order.** YAML decoding is lenient, so a binary without this change silently ignores `device_rules`: a requirement such as publish-needs-attested would then fail open. Deploy in this order:

1. arks forwards the device token (`{arkavo_device_token: <CWT>}`) instead of the device's claims. This is a hard precondition for step 3, and is safe before it: the platform now deployed skips every environment entity.
2. authnz-rs mints `arkavo_npe.app_id_hash` and `arkavo_npe.app_env`. A binding made before that has no environment, so it fails an `app_envs` requirement until the device attests again.
3. The platform binary. Before any rule is written it changes three things: a DeviceCheck token at KAS rewrap is now a person plus a device, and with no rules that person keeps their own grants, which is wider than a capped device subject got but no wider than the same person's other tokens; a config setting a non-empty `device_class_caps`, or naming a `device-class` source, fails startup, so remove it in the same deploy; a chain whose device is plain PEP claims is denied.
4. Add `device_rules` to the policy file, declaring the `arkavo-creator` attribute and its `publish` value in the same change.
5. tdf-iroh-s3 sends the device token. Until it does, a device it sends in a chain as claims is `unverified` and unbound, which denies the whole chain, and its direct claims route has no device, so do not add the publish requirement before steps 2 and 5 ship, or publishing is denied.

The device-class source also granted `https://arkavo.ai/attr/classification` by class on the arkavo plane. Nothing grants it now; that waits on a device rule that can name a hierarchy attribute, designed with #63.

#### Composite resolver: Patreon from identity

A `patreon-identity` source grants what a `patreon-token` source grants (the `campaign` and `campaign-tier` values and the `.patreon` properties), but reads them from identity and not from the token: `GET /entities/arkavo:<arkavo_account_id>` on identity returns exactly the claims a token freshly minted for that account would carry (authnz-rs 0.26.0 or later). That lets tokens drop the Patreon data. It replaces the `patreon-token` source, since one source owns a definition, and takes the same options, `publish_own_campaign` included: a creator's own campaign still needs the paid creator entitlement to publish.

It covers only the two Patreon definitions. Every other `arkavo_entitlements` value is a `token-claims` source's, such as the creator publish entitlement (`arkavo-creator/value/publish`), and an [`identity-claims` source](#identity-claims) reads those from the same answer. While any source still reads a claim from the token, that claim must stay in tokens: with only the Patreon source reading identity and a token that carries no entitlement, a patron reads and a creator cannot publish.

The source reads nothing from the token, and there is no mode that reads both: the token's Patreon claims are neither compared with identity's answer nor a fallback for it. While identity is unavailable, the last answer for the account is served, up to `stale_max_age`. With no answer that young, the person gets nothing from this source until identity answers. Give the source its own `deadline` covering `identity_entities.timeout`: on a cold Patreon snapshot identity waits up to 3 s.

Only persons whose `arkavo_account_id` is an account UUID are looked up. On the chain route that is the account the PEP vouches for. Every other subject (an agent, a device, a service client, whose account ID is `client:<id>`) is resolved as one with no Patreon data: nothing in its token grants, and it gets the free `.patreon` view when `infer_unknown_as_free` is set.

| Field | Description | Default |
| --- | --- | --- |
| `identity_entities.url` | Identity's base URL. The service CWT is minted at `<url>/oauth/token` and sent in `X-Auth-Token`. https, or plain http on loopback. | |
| `identity_entities.client_id` | The client that mints the service CWT. It must be on identity's `ENTITY_CLIENT_IDS`, which allows only the read; do not put it on `ADMIN_CLIENT_IDS`, which also allows writing entitlements. | |
| `identity_entities.client_secret` | Its secret. Supply it with `OPENTDF_SERVICES_ENTITYRESOLUTION_IDENTITY_ENTITIES_CLIENT_SECRET`, keeping `client_secret: ""` in the file. | |
| `identity_entities.timeout` | Bound on each call to identity. A cold lookup costs identity an account read, up to 3 s of Patreon work, and a publishing-state read. The first lookup after a restart also mints the service CWT, so it may take twice this; the source's `deadline` still caps how long a decision waits, and the lookup finishes in the background and fills the cache. At most `10s`. | `4s` |
| `identity_entities.cache_ttl` | How long an answer is reused. At most `60s`; identity's own snapshot cache is 300 s. | `60s` |
| `identity_entities.stale_max_age` | How old an answer may be and still be served while identity is unavailable. At most `1h`, the longest a person token lives, so it is never staler than token claims are today. | `1h` |
| `identity_entities.failure_backoff` | How long a failed lookup is remembered. Meanwhile the account is served stale or, with nothing to serve, gets nothing at once instead of waiting out another timeout. At most `5m`. | `30s` |

One lookup per account is in flight at a time. A 404 with identity's body `Entity not found` (an account identity does not know) and a 200 without `arkavo_patreon` (no Patreon link) are answers, not failures. A 503 `patreon_unavailable` or `market_unavailable`, any other 5xx, a timeout, an answer naming another account, and any other 404 (a wrong `url`, a proxy) are failures. A 401 after one fresh mint and a 403 are logged at WARN as misconfiguration.

```yaml
services:
  entityresolution:
    identity_entities:
      url: https://identity.arkavo.net
      client_id: opentdf-platform
      client_secret: ""   # OPENTDF_SERVICES_ENTITYRESOLUTION_IDENTITY_ENTITIES_CLIENT_SECRET
    sources:
      - id: patreon
        type: patreon-identity
        deadline: 4s
        issuer: https://identity.arkavo.net
        grants:
          - https://patreon.arkavo.com/attr/campaign
          - https://patreon.arkavo.com/attr/campaign-tier
        properties_key: patreon
        pep_assertable: true
        infer_unknown_as_free: true
        # Keep whatever the patreon-token source it replaces has.
        publish_own_campaign: true
        actions: [read, publish]
```

##### identity-claims

An `identity-claims` source grants what a `token-claims` source grants (the values of its definitions listed in `claim`), from identity's answer for the person's account and not from the token. It replaces the `token-claims` source for those definitions and takes the same fields. It uses the same client and cache as the `patreon-identity` source, so one lookup per account serves every source.

For a person it reads nothing from the token: what identity's answer carries in the claim is what is granted, and while identity is unavailable with no answer young enough to serve, the person gets nothing from the source.

Only a person is asked about. An agent's `arkavo_account_id` is its owner's, so asking by it would hand the agent its owner's entitlements. An agent, a device and a service client are resolved from their own token, which is where an agent's delegated entitlements are, as is a person subject with no account UUID. That is a rule by kind of subject and not a fallback: identity is never asked about them, and a person with an account UUID is never read from the token.

Sources that read identity must all have the same `deadline`, and startup fails otherwise. They share one lookup, and with different deadlines a person whose lookup is slow would get one source's grants without the other's: the campaign to read without the entitlement to publish.

```yaml
      - id: identity-core
        type: identity-claims
        claim: arkavo_entitlements
        deadline: 4s        # the patreon-identity source's
        issuer: https://identity.arkavo.net
        grants:
          - https://patreon.arkavo.com/attr/arkavo-creator
        actions: [publish]
        pep_assertable: true
```

Cutover. It is one config change and a restart; a definition is never read from the token and from identity side by side.
1. Before it: identity must be 0.26.0 or later, with the client on `ENTITY_CLIENT_IDS` (the `purchase_lookup` client already is). Ask identity for a known patron and a known creator with that client, and check that each answer's `arkavo_entitlements` and `arkavo_patreon` are what their tokens carry.
2. Replace the `patreon-token` source with the block above. Keep its other options as they are; dropping `publish_own_campaign` or `publish` from `actions` stops creators publishing under their campaign. In the same change, make each `token-claims` source that reads `arkavo_entitlements` an `identity-claims` source with the same `deadline`.
3. After the restart, read as a known patron and publish as a known creator. `composite: identity lookup failed` at WARN means identity refuses the client: it is not on `ENTITY_CLIENT_IDS`, or its id or secret is wrong. A wrong `url` or an unreachable identity logs the same message at DEBUG only. In each case every person is getting nothing from these sources. To go back, restore the `patreon-token` and `token-claims` sources.
4. Tokens may then drop `arkavo_patreon` and `arkavo_entitlements`. That also waits on every other reader of them, the apps included.

#### Composite resolver: agent status

`constraints.agent_status` tells the composite resolver where to ask authnz-rs whether an agent identity (its `did:key`) is eligible and its token current. An agent subject gets no grants while it is not, and whenever `agent_status` is unset. Details, including the requirement that every sealed Arkavo TDF carry a data attribute, when the check runs and its scope: [`service/entityresolution/arkavo/v2/README.md`](../service/entityresolution/arkavo/v2/README.md#agent-status).

| Field | Description | Default | Environment Variable |
| --- | --- | --- | --- |
| `constraints.agent_status.url` | authnz-rs base URL (`https`; plain `http` only on loopback) | | OPENTDF_SERVICES_ENTITYRESOLUTION_CONSTRAINTS_AGENT_STATUS_URL |
| `constraints.agent_status.client_id` | `client_credentials` client listed in authnz-rs `AGENT_STATUS_CLIENT_IDS` | | OPENTDF_SERVICES_ENTITYRESOLUTION_CONSTRAINTS_AGENT_STATUS_CLIENT_ID |
| `constraints.agent_status.client_secret` | Secret for `client_id` | | OPENTDF_SERVICES_ENTITYRESOLUTION_CONSTRAINTS_AGENT_STATUS_CLIENT_SECRET |
| `constraints.agent_status.timeout` | Per-call timeout, at most `5s` | `3s` | OPENTDF_SERVICES_ENTITYRESOLUTION_CONSTRAINTS_AGENT_STATUS_TIMEOUT |

The environment variables only take effect when the same key is present in the YAML file (an empty value is enough).

### Policy

Root level key `policy`

| Field                        | Description                                            | Default | Environment Variables                              |
| ---------------------------- | ------------------------------------------------------ | ------- | -------------------------------------------------- |
| `list_request_limit_default` | Policy List request limit default when not provided    | 1000    | OPENTDF_SERVICES_POLICY_LIST_REQUEST_LIMIT_DEFAULT |
| `list_request_limit_max`     | Policy List request limit maximum enforced by services | 2500    | OPENTDF_SERVICES_POLICY_LIST_REQUEST_LIMIT_MAX     |
| `namespaced_policy`          | When enabled, new actions, subject mappings, subject condition sets, and registered resources require a namespace. When disabled (default), namespace fields are accepted but not enforced — objects may be created without a namespace (legacy behavior). Non-namespaced versions are deprecated and this flag will become the default in a future version. | `false` | OPENTDF_SERVICES_POLICY_NAMESPACED_POLICY          |

Example:

```yaml
services:
  policy:
    list_request_limit_default: 1000
    list_request_limit_max: 2500
    namespaced_policy: false
```

### Casbin Endpoint Authorization

OpenTDF uses Casbin to manage authorization policies. This document provides an overview of how to configure and manage the default authorization policy in OpenTDF.

#### Key Aspects of Authorization Configuration

2. **Username Claim**: The claim in the OIDC token that should be used to extract a username.
3. **Group Claim**: The claim in the OIDC token that should be used to find the group claims.
4. **Map (Deprecated)**: Mapping between policy roles and IdP roles.
4. **Extension**: Policy that will extend the builtin policy
4. **CSV**: The authorization policy in CSV format. This will override the builtin policy.
5. **Model**: The Casbin policy model. This should only be set if you have a deep understanding of how casbin works.

#### Configuration in opentdf-example.yaml

Below is an example configuration snippet from
opentdf-example.yaml:

```yaml
server:
  auth:
    enabled: true
    enforceDPoP: false
    # public_client_id: 'opentdf-public' # DEPRECATED
    audience: 'http://localhost:8080'
    issuer: http://keycloak:8888/auth/realms/opentdf
    policy:
      
      ## Deprecated
      ## Dot notation is used to access nested claims (i.e. realm_access.roles)
      claim: "realm_access.roles"

      ## Dot notation is used to access the username claim
      username_claim: "email"

      ## Dot notation is used to access the groups claim
      group_claim: "realm_access.roles"

      # Dot notation is used to access the claim the represents the idP client ID 
      client_id_claim: # azp
      
      ## Deprecated: Use standard casbin policy groupings (g, <user/group>, <role>)
      ## Maps the external role to the OpenTDF role
      ## Note: left side is used in the policy, right side is the external role
      map:
        standard: opentdf-standard
        admin: opentdf-admin

      ## Policy that will extend the builtin policy.
      extension: |
        p, role:admin, *, *, allow
        p, role:standard, policy:attributes, read, allow
        p, role:standard, policy:subject-mappings, read, allow
        g, opentdf-admin, role:admin
        g, alice@opentdf.io, role:standard

      ## Custom policy (see examples https://github.com/casbin/casbin/tree/master/examples)
      ## This will overwrite the builtin policy. Use with caution. 
      csv: |
        p, role:admin, *, *, allow
        p, role:standard, policy:attributes, read, allow
        p, role:standard, policy:subject-mappings, read, allow
        p, role:standard, policy:resource-mappings, read, allow
        p, role:standard, policy:kas-registry, read, allow
        p, role:unknown, entityresolution.EntityResolutionService.ResolveEntities, write, allow
        p, role:unknown, kas.AccessService/Rewrap, *, allow

      ## Custom model (see https://casbin.org/docs/syntax-for-models/)
      ## Avoid setting this unless you have a deep understanding of how casbin works. 
      model: |
        [request_definition]
        r = sub, res, act, obj
        
        [policy_definition]
        p = sub, res, act, obj, eft
        
        [role_definition]
        g = _, _
        
        [policy_effect]
        e = some(where (p.eft == allow)) && !some(where (p.eft == deny))
        
        [matchers]
        m = g(r.sub, p.sub) && globOrRegexMatch(r.res, p.res) && globOrRegexMatch(r.act, p.act) && globOrRegexMatch(r.obj, p.obj)
```

#### Role Permissions

- **Admin**: Can perform all operations.
- **Standard User**: Can read.
- **Public Endpoints**: Accessible without specific roles.

#### Managing Authorization Policy

Admins can manage the authorization policy directly in the YAML configuration file. For detailed configuration options, refer to the [Casbin documentation](https://casbin.org/docs/en/syntax-for-models).

## Cache Configuration

The platform supports a cache manager to improve performance for frequently accessed data. You can configure the cache backend and its resource usage.

Root level key `cache`

| Field                | Description                                  | Default |
| -------------------- | -------------------------------------------- | ------- |
| `ristretto.max_cost` | Maximum cost for the cache (e.g. 100mb, 1gb) | `1gb`   |

Example:

```yaml
cache:
  ristretto:
    max_cost: 1gb              # Maximum cost (i.e. 1mb, 1gb) for the cache (default: 1gb)
```

### Deny reasons (Arkavo fork)

`GetDecision` and `GetDecisionMultiResource` set `deny_reason` on a denied `ResourceDecision` when the action is `read` and the subject is a trusted person some composite source admitted; it is empty on a permit and for anyone else. The first that applies, in order:

| Reason | When |
|---|---|
| `unavailable` | A source could not answer for an unmet value: it failed, timed out, or (purchase) the lookup failed, timed out or was past the 16-creator cap. Retry; never offer to subscribe. |
| `denied` | Every value was held yet the decision denied (a rule or obligation), the unmet values span more than one attribute, or nothing below applies (an unknown attribute, a takedown, `purchase` while `purchase_lookup` is unset). |
| `device` | The person held the unmet value but the device rules dropped it. |
| `owner_only` | The unmet value is another account's `creator` value. |
| `patreon_membership` | The unmet values are Patreon `campaign` / `campaign-tier` values. |
| `subscription_available` | The only unmet value is `purchase/value/<C>` and identity answered 404 for this person and C. |

The composite records what its sources refused and could not answer under the reserved representation property `arkavo_reason_notes` (sealed with the evidence; other resolvers strip it). A reason never changes a decision.

