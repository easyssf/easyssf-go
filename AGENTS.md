# easyssf-go for coding agents

Read this first, then the [README](README.md) for what the library does. This file holds what is
not obvious from the code: what the repository is, how it relates to the Java original and the
.NET and Rust ports, the conventions it follows, and the commands that matter.

## What this is

Go building blocks for the OpenID Shared Signals Framework (SSF 1.0) with CAEP, RISC and SCIM
Events (RFC 9967): a **receiver** library on `net/http`, database stores on `database/sql`, and
an in-process test transmitter. The code sits in the authentication path of its users, so
correctness of verification beats convenience everywhere. A receiver, and since the branch
`poc/transmitter` a first cut of a transmitter, the core of the Java one, with its stores for a database.
Apache-2.0. Status: released as 0.9.0; `Unreleased` follows what easyssf 0.10.0 for Java changed
in `easyssf-core`, `easyssf-receiver` and `easyssf-receiver-jdbc`, and the transmitter the Java
library gained comes with 0.11.0 (branch `poc/transmitter`). The version
follows the Java library, pre-1.0, breaking changes are acceptable when the CHANGELOG says so.
A release is a signed-off "Release X.Y.Z" commit that moves the `Unreleased` section of the
CHANGELOG under the version, and an annotated tag `vX.Y.Z` on it; the `conformance` module is
not published and gets no tag.

This is a port of [easyssf for Java](https://github.com/easyssf/easyssf), following the playbook
of [easyssf-dotnet](https://github.com/easyssf/easyssf-dotnet) and
[easyssf-rust](https://github.com/easyssf/easyssf-rust). The Java code is the reference for
protocol behaviour, names and tests; the .NET code for options and the transmitter factory; the
Rust code is the most recent port and the closest in shape, port from it when in doubt. Local
checkouts are expected at `../easyssf`, `../easyssf-dotnet` and `../easyssf-rust`. On a protocol
matter the Java code and the specification win; on a Go matter this file wins.

One Go module, `github.com/easyssf/easyssf-go`. Packages, in dependency order:

| Package | Holds | Port of | Depends on |
|---|---|---|---|
| `ssf` | `Settings` (what receiver and transmitter of an application share: event families and aliases), and the vocabulary: SETs (`EventToken`, the builder `NewSET`), subjects (`Subject`, `SubjectIdentifier`, the builders `IssSub`, `Email`, `Complex`, ...), `DeliveryMethod`, `StreamRequest`, `StreamDelivery`, `StreamConfiguration`, `StreamStatus`, `TransmitterMetadata`, the events of all families (`Event`, `StreamEvent`, `GenericEvent`), the names of the protocol (`protocol.go`, `Profile`, `Version`), over `map[string]any`; the vocabulary of both sides, a transmitter reads strictly with the `Parse...` functions | `easyssf-core` | stdlib |
| `ssf/eventtypes` | The event type URIs of SSF, CAEP, RISC and SCIM Events, their families (`Family`: four constants and the ones of `RegisterFamily`, for an application or a draft profile such as WISE, with the event types `Family.RegisterEventTypes` names), the alias registry, `ResolveName` for the names of a configuration and `ResolveAll` for a list an application wrote, where the name of a family is its event types | `easyssf-core::event_types` | stdlib |
| `ssf/caep`, `ssf/risc`, `ssf/scim` | The typed events per family: kinds / operations, common and event-specific claims, the `scim` subject; the builders `caep.NewEvent`, `risc.NewEvent`, `scim.NewEvent` (`caep.NewPayload` for the payload alone) | `easyssf-core::{caep,risc,scim}` | `ssf` |
| `ssf/signing` | `Signer`: signs the claims of `ssf.NewSET` as a SET with an RSA, ECDSA or Ed25519 key, for tests and small senders; keeps go-jose out of `ssf` | none, Go only | `ssf`, `go-jose/v4` |
| `receiver` | The receiver: verification, what a receiver demands of a SET (`SETPolicy`, `SETMaxAgePolicy`), de-duplication, push, poll, stream management, typed handlers, revocation, session termination, metrics, `Config`, `Transmitter` and `Receiver` | `easyssf-receiver` incl. `config` and `receiver` | `ssf`, `go-jose/v4` |
| `transmitter` | A minimal transmitter: `Settings`, `Transmitter` and `Transmitters`, `StreamService`, `Dispatcher`, the outbox (`OutboxStore`, `OutboxDrainer`, `OutboxSETDelivery`, `PushDeliveryHandler`, `PollService`), `SETPusher`, `KeySigner`, `Metrics`, `ReceiverRegistration` and `ReceiverRegistrationStore`, `ReceiverSettings` (the receivers of a configuration), `Config` and `NewFromConfig`, `ReceiverAuthenticator`, OAuth 2.0 for receivers (`AccessTokenAuthenticator`, `IssuerTokens`, `IntrospectedTokens`, `JWTAccessTokenVerifier`, `JWTDPoPProofVerifier`, `OAuth2Settings`), `Endpoints` (an `http.Handler`); in memory unless given other stores | the core of `easyssf-transmitter` and its `auth.oauth2` | `ssf`, `ssf/signing`, `go-jose/v4` |
| `sqlcore` | What the database stores of both sides share: `Operations`, `Dialect`, `Error`, `Row`, the `Migrator` with `MigrationsFromScripts`, `Key`; no stores | `easyssf-core::jdbc` | stdlib |
| `transmitter/sqlstore` | The tables of the transmitter shared with Java: `StreamStore`, `StreamSubjectStore`, `OutboxStore`, `Lock`, `ReceiverRegistrationStore`, `Stores`, the schema and its migrations (`schema.go`), the statements (`statements.go`) | `easyssf-transmitter-jdbc` | `transmitter`, `sqlcore` |
| `ssftest` | `TestTransmitter`: signs SETs, serves metadata and JWK Set, issues tokens, emulates stream management and the poll endpoint, in-process over an `http.RoundTripper` | `easyssf-test` | `ssf`, `go-jose/v4` |
| `receiver/sqlstore` | The three tables shared with Java, .NET and Rust, on `database/sql`, with the `SQLite`, `PostgreSQL`, `MySQL` and `MariaDB` dialects, the version table and the migrator shared with Java (`migrator.go`), every statement in `StoreStatements` | `easyssf-receiver-sqlx`, `easyssf-receiver-jdbc`, `easyssf-core::jdbc` | `receiver` |
| `conformance` (module `github.com/easyssf/easyssf-go/conformance`, `replace`d to `../`) | The OpenID conformance suite started with testcontainers-go, the receiver under test that plays the scenarios and the transmitter under test (`transmitter.go`), four plan tests for each (`EASYSSF_CONFORMANCE_TESTS=true`) and `cmd/cts` for manual runs of the receiver | `easyssf-test-conformance`, `easyssf-receiver-spring-boot-conformance-tests`, `easyssf-test-conformance-transmitter`, `easyssf-transmitter-spring-boot-conformance-tests` | `receiver`, `transmitter`, `ssftest`, testcontainers-go |
| `transmitter-examples/*` | The ports of the Spring Boot examples of the transmitter: `example-transmitter` (a configuration, SQLite), `example-multi-tenant-transmitter`, `example-relay` (receiver and transmitter), `example-wise-transmitter` (the events of a draft profile, by a family of the configuration); in the main module, not published. The authorization server and its client are not ported: Go has no Spring Authorization Server | `easyssf-transmitter-spring-boot-examples/` | `transmitter`, `transmitter/sqlstore`, `receiver`, `ssftest`, modernc.org/sqlite |
| `receiver-examples/*` | The ports of the Spring Boot examples (`resource-server`, `oidc-client`, `scim-provisioning`) and the Keycloak compose setup (`keycloak/`, the same files as in the Java and Rust repositories), in the main module, not published | `receiver-examples/` | `receiver`, `ssftest` |

**No package per web framework.** `net/http` is the standard library, so `receiver.PushHandler`
is an `http.Handler` and `receiver.RevocationMiddleware` is `func(http.Handler) http.Handler`:
they mount on `net/http`, chi and gorilla/mux directly and on gin (`gin.WrapH`) and echo
(`echo.WrapHandler`) through their adapters. A framework that cannot wrap an `http.Handler`
calls `PushHandler.Handle(ctx, authorizationHeader, body)` and sends the returned status and
body, as the plain-Rust section of the Rust README describes. Session integrations
(gorilla/sessions, scs) may get sub-modules later so that their dependencies stay out of the
main module.

New protocol behaviour of a receiver goes into `receiver`, of a transmitter into `transmitter`,
new vocabulary into `ssf`, database code into `receiver/sqlstore` and `transmitter/sqlstore`, and
what the two share into `sqlcore`, which `receiver/sqlstore` hands on as aliases under the names
it had (`receiver/sqlstore/sqlcore.go`); the tests of `sqlcore` are still the ones of
`receiver/sqlstore`. `receiver` and `transmitter`
do not import each other; the tests of `transmitter` run the receiver against it.

## Build and test

```sh
go test -race ./...                      # everything, in-process, no network, no Docker
go test ./receiver -run TestRejects      # the negative verifier tests
go vet ./... && gofmt -l .               # CI fails on either
make lint                                # golangci-lint (.golangci.yml, includes staticcheck) and govulncheck; CI runs both
go run ./receiver-examples/resource-server        # against the Keycloak of receiver-examples/keycloak, see receiver-examples/README.md
go run ./transmitter-examples/example-transmitter # a transmitter of a configuration, see transmitter-examples/README.md
EASYSSF_DATABASE_TESTS=true EASYSSF_POSTGRES_URL=postgres://... EASYSSF_MYSQL_URL=user:pw@tcp(host:3306)/db EASYSSF_MARIADB_URL=user:pw@tcp(host:3307)/db go test -p 1 ./receiver/sqlstore ./transmitter/sqlstore
cd conformance && go test ./...            # the scenarios against the test transmitter, no Docker
cd conformance && EASYSSF_CONFORMANCE_TESTS=true go test -run Plan -timeout 60m -v .   # the suite in Docker, minutes per plan
```

- The database tests of both sides run on the same databases and drop the version table they
  share: run the two packages one after the other (`-p 1`).
- The tests need no network and no Docker: `ssftest.TestTransmitter` answers in-process through
  the `*http.Client` it hands out (`transmitter.Client`), whose transport routes the
  transmitter's host to its handler and refuses every other host; `ssftest.ClientFor(a, b)`
  routes to several. The sqlstore tests run on SQLite (`modernc.org/sqlite`, no cgo, one
  connection per in-memory database) and, opted in with `EASYSSF_DATABASE_TESTS=true`, on
  PostgreSQL (pgx), MySQL and MariaDB (go-sql-driver); those three drivers are test dependencies
  only.
- Time-dependent tests use `ssftest.Eventually` and `ssftest.During` with short intervals, and a
  `Clock` moved by hand where a store measures time.
- The conformance module is a nested Go module: `go test ./...` from the root does not include
  it, CI runs its Docker-free tests separately and the `Conformance` workflow runs the plans
  nightly and on demand. Run the plans only when a change touches stream management, polling,
  verification or the harness, and say so; the transmitter plans (`-run 'TestTransmitter.*Plan'`)
  when a change touches package `transmitter`; the suite images are pinned by digest in
  `conformance/settings.go`, the same as in the other repositories.
- `ssftest.SharedKey()` is one 2048 bit RSA key per process: generating one takes long enough that
  the tests would crawl otherwise. `ssftest.GenerateKey` always makes a fresh key, for SETs the
  receiver must reject.
- `scratch/` is ignored by git: put plans, notes and throwaway scripts there, not into the tree.
- Do not commit, push, tag or publish unless asked.

## Porting

- The Java module maps to the package, the Java package to a file of it: `org.easyssf.receiver.set`
  is `receiver/set.go` (plus `jwks.go`, `dedup.go`, `processor.go` where one file would be too
  long). Go discourages many small packages and the Java packages would form import cycles
  (`set` needs `event`, `push` needs `set`), so the receiver is one package.
- Port a Java type with its tests, the negative tests (the SET that must be rejected) before the
  positive ones, and keep the test names as sentences, `TestRejectsSETSignedWithUnknownKey` for
  `rejects_set_signed_with_unknown_key`, so that the four suites can be compared. Tests live in
  the external test package (`package receiver_test`) unless they need internals.
- The `Ssf` prefix of the Java names is the package name here: `ssf.Subject`, `receiver.Verifier`,
  `receiver.PushHandler`. `ssf.SsfSubject` would stutter, which Go style forbids, and
  `receiver.Verifier` greps as well as `SsfSetVerifier` once you know the rule. Type names
  otherwise follow Java: `JTIDedupStore`, `TokenRevocationStore`, `MetadataResolver`.
- `schema.sql`, `schema-mysql.sql`, `schema-mariadb.sql` and `migration/*.sql` of
  `receiver/sqlstore` are copies of the Java files, byte for byte; CI compares them. Change them
  in the Java repository first. The Java library has variants of a migration for Oracle
  Database and SQL Server (`V1__baseline.oracle.sql`), which are not ported and which CI
  leaves aside.

## Code conventions

- **Raw claims are `map[string]any`** (`ssf.Claims`), decoded with `json.Decoder.UseNumber`, so
  numbers arrive as `json.Number` and the accessors (`ssf.Int64`, `ssf.StringMember`,
  `ssf.ObjectMember`) read both those and the `float64` of a plain `json.Unmarshal`. Typed
  accessors sit on top. Go maps have no order: where the Rust port keeps the order received,
  `Subject.Members` and `Context.EventTypes` iterate in alphabetical order, which is at least
  deterministic.
- **Lenient factories return nil** (`EventTokenFromClaims`, `SubjectIdentifierFrom`), no panics
  in library code for input that does not fit; their strict counterparts are named `Parse...` and
  return an error (`ParseEventToken`, `ParseStreamRequest`, whose `*StreamRequestError` names the
  member). **Builders are chained** like `NewSET` and end in `Build() (X, error)` with
  `MustBuild()`: an argument a builder refuses is an error of `Build`, not a panic. Open
  enumerations that are strings use the zero value for "none of them" (`Version("")`,
  `StreamState("")`). Errors are typed: `*RejectedError` carries the RFC
  8935 code, `*TransmitterUnavailableError` is temporary, `ErrInProgress`, `*HandlingError`,
  `*StoreError`; callers use `errors.As`/`errors.Is`, never string matching. Enumerations the
  specification may extend (`ErrorCode`, `caep.Kind`) are open: do not switch over them
  exhaustively, implement the typed handler interfaces instead.
- **`encoding/json` replaces an escaped surrogate without its pair by U+FFFD**, where Java keeps
  it in the `String`. Whatever must tell runs `ssf.IsUnicodeJSON` on the bytes before decoding
  (the verifier does, on header and payload). The poller has to send such a `jti` back as it
  came: `internal/wtf8` reads and writes JSON strings without the loss, the surrogate kept in the
  Go string as invalid UTF-8, and the poll request body is written by hand for that reason. The
  jti of `PendingAck`, of the test transmitter's queue and of `ssftest.JTIOf` is such a string.
  An acknowledgement whose `jti` a database does not keep (longer than `MaxJTILength`, not
  UTF-8, U+0000) never reaches a `PollAckStore`: `Poller.record` keeps it in memory.
- **Identifiers are compared exactly in the database.** `sqlstore.PrepareTable` probes each table
  and refuses one that takes two identifiers for one; it never rebuilds a table, `Migrate` does.
  Text shared with the rows of the Java library is measured and hashed as UTF-16
  (`sqlstore/keys.go`), so that both write the same `KIND` and SHA-256 for a revocation.
- **Interfaces are small and take a `context.Context` first**: `Verifier`, `JWKSetSource`,
  `JTIDedupStore`, `TokenRevocationStore`, `PollAckStore`, `SessionTerminator`, `TokenProvider`,
  `Handler`. Every interface has an in-memory implementation and, where it holds state that must
  survive a restart, a sqlstore one. The HTTP client is `*http.Client`; tests swap its transport.
- **Options structs with exported fields** (`VerifierOptions`, `ProcessorOptions`,
  `PollerOptions`), built from a `Default...()` function and read when the work is done.
  `Receiver` is built with functional options (`WithHandler`, `WithHTTPClient`, ...) over a
  `Config` that is a plain struct with `json`/`yaml`/`mapstructure` tags in kebab-case, the keys
  of the Java starter and the .NET options; `Duration` binds from `"30s"`. `Config.Validate`
  reports every failure at once with its key.
- **go-jose checks the signature only.** The header is read by hand first so that `typ`, `alg`
  and `kid` failures carry our error codes, then `jose.ParseSignedCompact` is restricted to the
  one algorithm the header names and `Verify` is given the one key selected from the JWK Set.
  Every claim rule and every error code of RFC 8935 is in `JWTVerifier.validateClaims`, because a
  SET has no `exp` and a JWT library's claim validation would reject every SET. `ES512` is
  accepted in addition to the Rust list; jsonwebtoken lacked it, go-jose has it.
- **A dropped request must not cancel the handlers.** `PushHandler.ServeHTTP` runs `Handle` with
  `context.WithoutCancel(r.Context())`; a panic in a handler is recovered by the processor,
  counted as a failed handler and becomes a 500, and the dedup store releases the claim.
- **Background work runs in goroutines bound to a context**: `Start(ctx)` returns at once,
  `Stop(ctx)` cancels and waits (`StreamRegistrar`, `Poller`, `Transmitter`, `Receiver`,
  `sqlstore.Cleanup`). Stores take a `Clock` (`func() time.Time`) the tests move by hand; no
  `time.Sleep` in tests of time-dependent behaviour.
- **Calls to the transmitter go through `exchange`/`send` in `transmitter.go`**: a per-call
  timeout from the context (`DefaultHTTPTimeout`, `easyssf.receiver.http.timeout`; a long poll
  gets its hold plus `LongPollMargin`), the `Authorizer` of the transmitter (the bearer token of
  its `TokenProvider` plus `easyssf.receiver.headers`; the endpoint is in the context,
  `EndpointOf`), retries per `RetryOptions` on connection errors and 408/429/5xx (not for poll
  requests), and one more try after a 401 when the authorizer implements `TokenInvalidator` and
  authorizes the request differently afterwards: a token that did not change is not sent twice. Redirects go through `URIPolicy.CheckRedirect` on a shallow copy of the
  client: same origin only (scheme, host, effective port), scheme per policy. The default client has no `Timeout` of its own, so
  that a long poll can outlast the other calls.
- **A transmitter speaks for its own issuer only.** `Context.SubjectIssuers` are the `iss` of the
  SET and what `subject-issuers` adds; a handler that acts on users, sessions or tokens checks
  `IsSubjectIssuer` for a subject that names an issuer and matches within the issuers for one that
  names none (`SubjectMatchesWithin`). The signature of a SET proves who sent it, not that the
  sender is responsible for the subject. `SessionTerminator.TerminateSessions` takes the issuers
  as an argument, where Java has a default method: Go has none, and the argument cannot be
  overlooked.
- **The unverified issuer of a SET is not kept anywhere.** A metric tag, a log attribute that
  becomes a label: only after `Processor.knownIssuer` (the optional `KnowsIssuer` of a
  `Verifier`) said it is a transmitter of the receiver.
- **`Config.Validate` is pure.** It reports, it changes nothing: aliases are checked with
  `eventtypes.CheckAlias` and registered by `receiver.New` after the whole configuration
  passed. Keep it that way, a failed validation must not leave anything behind in the process.
- **`Transmitter` is a plain struct with exported fields** that `Receiver.New` fills from the
  configuration and `WithTransmitterCustomizer` may replace; the Rust builder and the .NET
  factory in one. `Receiver` keeps them in configuration order, `default` first.
- **Logging** is `log/slog` with attributes (`jti`, `transmitter`, `event` as alias); a nil logger
  means discard. Metrics are the `Metrics` interface under the Java names, `NoopMetrics` by
  default; an OpenTelemetry implementation is a separate package or module.
- **Protocol facts carry their source.** Doc comments cite the specification and section
  (`SSF 1.0 8.1.4.1`, `RFC 9967, section 2.4`) and name the real-world deviation they tolerate.
  Keep that habit.
- **Strict by default, lenient by configuration.** The receiver rejects what the specification
  forbids and tolerates older drafts or known transmitter quirks only behind an explicit mode
  (`ssf.Legacy`, `allow-insecure-http`).
- **Handlers are idempotent** and a SET that any handler fails on is delivered again. State that
  must survive a restart belongs in a store interface with an in-memory and a sqlstore
  implementation.
- Every exported identifier has a doc comment that starts with its name; `go vet`, `gofmt`,
  golangci-lint with `.golangci.yml` (which includes staticcheck) and govulncheck are clean. A
  `//nolint` carries its reason. No cgo.

## Where things are

The Java test classes and their Go files, so that the four suites can be compared:

| Java tests | Go file |
|---|---|
| `NimbusSsfSetVerifierTests`, `SsfTransmitterMetadataResolverTests` | `receiver/set_test.go`, `receiver/transmitter_test.go` |
| `InMemorySsfJtiDedupStoreTests`, `SsfSetProcessorTests`, `SsfPushHandlerTests` | `receiver/dedup_test.go`, `receiver/processor_test.go`, `receiver/push_test.go` |
| `SsfStreamManagementTests`, `SsfStreamVerificationTests` | `receiver/stream_test.go` |
| `SsfPollerTests`, `SsfPollerRateLimitTests` | `receiver/poll_test.go` |
| `SsfTransmittersTests`, the hosting tests of .NET | `receiver/transmitter_test.go`, `receiver/receiver_test.go` |
| `ClientCredentialsSsfTransmitterTokenProviderTests`, `ClientAuthenticationEndToEndTests` | `receiver/transmitter_test.go` |
| `SsfEventContextTests`, `SsfTokenRevocationTests` | `receiver/processor_test.go` |
| `PerTransmitterPushEndpointIntegrationTests` of the Spring Boot starter | `receiver/receiver_test.go` |
| `SsfSessionTerminationEventHandlerTests`, `SsfSubjectClaimsMatcherTests` | `receiver/session_test.go` |
| The policy tests of `NimbusSsfSetVerifierTests`, `SsfSetPoliciesTests`, `SsfSetMaxAgeEnvironmentTests` and `SsfSetPolicyCompositionTests` of the starter | `receiver/policy_test.go`, `receiver/receiver_test.go` |
| `SsfCaepEventHandlerTests`, `SsfRiscEventHandlerTests`, `SsfScimEventHandlerTests` | `receiver/typed_handlers_test.go`, `ssf/{caep,risc,scim}/*_test.go` |
| `AbstractJdbcSsfStoresTests`, `AbstractJdbcSharedReceiversTests` | `receiver/sqlstore/stores_test.go`, `receiver/sqlstore/shared_receivers_test.go` |
| `SsfJdbcScriptsTests`, `SsfJdbcKeysTests`, `JdbcSsfSchemaProbeTests`, the schema, version and identifier tests of `AbstractJdbcSsfStoresTests` | `receiver/sqlstore/schema_test.go`, `receiver/sqlstore/keys_internal_test.go` |
| `SsfStreamRequestTests`, `SsfStreamStatusTests`, `SsfEventTests`, `SsfEventTokenTests`, `SsfTransmitterMetadataTests`, `SsfUnicodeTests`, `SsfUrisTests`, `SsfHttpClientTests`, `SsfDeliveryProtocolTests` | `ssf/stream_test.go`, `ssf/event_test.go`, `ssf/metadata_test.go`, `ssf/unicode_test.go`, `ssf/uri_test.go`, `ssf/protocol_test.go`, `internal/wtf8/wtf8_test.go` |
| `SsfEventTypesTests` (families, their event types and `resolveAll`), `SsfSettingsTests`, the builder tests of the families | `ssf/eventtypes/family_test.go`, `ssf/settings_test.go`, `ssf/{caep,risc,scim}/builder_test.go` |
| The tests of `SsfGenericEvent.builder` in `SsfEventTypesTests` | `ssf/event_test.go` |
| `ExampleWiseTransmitterApplicationTests` | `transmitter-examples/example-wise-transmitter/main_test.go` |
| `SsfTransmitterEndpointsTests`, `SsfTransmitterReceiverTests` | `transmitter/endpoints_test.go`, `transmitter/receiver_test.go` |
| `SsfUrlsInMessagesTests`, a Go test for what is taken out of the words of a JWK parser | `transmitter/urls_test.go`, `transmitter/signer_internal_test.go` |
| `SsfStreamRulesTests`, `SsfStreamAdministrationTests`, `SsfSubjectExclusionTests`, `SsfStreamSubjectStoreTests`, `SsfStreamEventFilterTests`, `SsfPushEndpointPolicyTests`, `SsfLocalTransmitterTests`, `SsfSecretStoreTests`, `SsfEventStreamTests` | `transmitter/stream_test.go` |
| `SsfPushDeliveryTests`, `JdkSsfSetPusherTests`, `SsfIdempotentPublishTests`, `SsfTransactionIdTests`, `SsfMaxSetSizeTests`, `SsfOutboxDrainerTests`, `SsfOutboxBackoffTests` | `transmitter/delivery_test.go` |
| `SsfTransmittersTests`, `SsfTransmitterSettingsTests`, `SsfSetSignerRotationTests`, `SsfSetRoundTripTests`, `SsfReceiverAuthenticatorTests`, `SsfReceiverAccessTests` | `transmitter/transmitters_test.go` |
| `IssuerSsfReceiverAuthenticatorTests`, `NimbusSsfAccessTokenVerifierTests`, `NimbusSsfDpopProofVerifierTests`, `IntrospectionSsfReceiverAuthenticatorTests`, the issuer tests of `SsfOAuth2ReceiversTests` | `transmitter/oauth2_test.go`, `oauth2_jwt_test.go`, `dpop_test.go`, `introspection_test.go` |
| `SsfReceiverRegistrationStoreTests`, the registration tests of `SsfReceiverAccessTests`, `SsfStreamRulesTests` and the OAuth 2.0 tests | `transmitter/registration_test.go` |
| `SsfReceiverSettingsTests`, `SsfOAuth2ReceiversTests` | `transmitter/receiversettings_test.go` |
| `SsfTransmitterAutoConfigurationTests` of the starter, as far as Go has the settings | `transmitter/config_test.go` |
| `SsfTransmitterMetricsTests`, with a recording `Metrics` where Java has Micrometer | `transmitter/metrics_test.go` |
| `SsfLegacyProfileTests` | `transmitter/legacy_test.go` |
| `SsfTransmitterAuthorizerTests` | `transmitter/authorizer_test.go` |
| The health tests of the starter, Go tests for `PollResponder` and the identifiers of SETs | `transmitter/health_test.go` |
| `SsfPushAuthorizerTests`, `SsfTransmitterObservationsTests` with a tracer of the test where Java has Micrometer | `transmitter/pushauthorizer_test.go`, `transmitter/observations_test.go` |
| `SsfSubjectMapperTests`, the subject matcher tests of `SsfTransmitterEndpointsTests` | `transmitter/mapping_test.go` |
| `JdbcSsfOutboxStoreTests`, `JdbcSsfStreamStoresTests`, `JdbcSsfTransmitterTests`, `SsfTransmitterJdbcStatementsTests` | `transmitter/sqlstore/stores_test.go`, `schema_test.go`, `transmitter_test.go` |
| `ConformanceSuiteModulesTests`, `ConformanceRunLocalTransmitterTests`, the four plan tests | `conformance/modules_test.go`, `conformance/run_test.go`, `conformance/plans_test.go` |
| `AbstractTransmitterConformanceTest`, `SpringTransmitterConformanceTest`, the four transmitter plan tests | `conformance/transmitter.go`, `conformance/transmitter_test.go`, `conformance/transmitter_plans_test.go` |

Go only, no counterpart in the other ports: `receiver.Authorizer` (every transmitter call goes
through one; `TokenProvider`s are Authorizers), `RetryOptions` for management, metadata and JWK
Set calls (the poller does not retry, it has its interval), `ssf.NewSET` and `ssf/signing`,
`scim.NewSubject`, `internal/wtf8`. Where Java has a default method, Go has an optional interface:
`AuthenticationRequirer` next to `SessionTerminator`, as `KnowsIssuer` next to `Verifier`, and
`StorableIssuerChecker` next to `JTIDedupStore` and `PollAckStore`. Where the Java verifier has
`addPolicy`, `removePolicy` and `getPolicies` and `SsfSetPolicies.apply` adds each policy a
verifier lacks, by `equals`, the Go verifier has its policies in its options, which do not change:
`buildTransmitter` gives the verifier none, and `receiver.New` applies the age limits of the
configuration and the policies of `WithSETPolicy` once, after the customizers
(`ApplySETPolicies`, which copies a `JWTVerifier` and wraps any other verifier). A `SETPolicy`
may be a function, and functions cannot be compared. Where
Java kept the signatures of 0.9.0 as deprecated overloads (`createStream(SsfStreamConfiguration)`),
Go changed them and says so in the CHANGELOG; `ssf.PushStream` and `ssf.PollStream` are
deprecated and go after 0.10.0, the lists `session-event-types` and `user-event-types` with
0.11.0, as in Java. `easyssf.receiver.event-actions` is at the top level, as in Java, and not under
`session-termination`: an action is not about sessions, and the events of workloads (the WISE
profile) have none; `log` and `ignore` work for every receiver, the three session actions and the two
defaults only with session termination on. A key
of the configuration that names an event type is read with `Config.eventTypeNamed`, which knows
the aliases of `event-aliases` before they are registered and finds an alias whatever its case
is: viper lowers every key, and so does an environment variable. The `SsfEventAction` beans are
`WithEventAction`, the `SsfSetPolicy` beans `WithSETPolicy`. Not ported, as there is nothing to port them to:
`SsfReceiverThreads` (goroutines have no factory), the HTTP types (`*http.Client`),
`oauth2.client-registration` (a Spring Security registration), SQL Server and Oracle.
Client authentication without a secret is in `receiver/clientauth.go`
(`NewPrivateKeyJWTTokenProvider`, `NewClientAssertionTokenProvider`,
`NewTLSClientAuthTokenProvider` for the Java `with...` factories). Where the Java starter has
settings Go cannot honour, there are none: no `oauth2.private-key-jwt.private-key-password` (the
standard library does not decrypt PKCS #8) and no `http.ssl.bundle` (the client certificate of
mutual TLS is the one of the `*http.Client` of `WithHTTPClient`). Mutual TLS needs a handshake,
which the in-process client of `ssftest` does not have: `TestTransmitter.StartTLS` serves on a
loopback port for those tests, with `NewTLSIdentity` for the certificates. `Receiver.PushEndpoints`
is the Spring `SsfPushEndpoint` with `push.endpoints`: one handler that routes by path.
Subject formats that RFC 9493 dropped (`jwt_id`, `saml_assertion_id`) are not supported on
purpose: nothing in production sends them.

The transmitter is one package, as the receiver is: the Java packages `stream`, `delivery`,
`outbox`, `auth`, `http`, `set`, `settings`, `registry` are the files `stream.go` and
`streamservice.go`, `dispatcher.go` and `delivery.go`, `outbox.go` and `drainer.go`, `auth.go`,
`endpoints.go`, `signer.go`, `settings.go`, `transmitter.go`; `auth.oauth2` is `oauth2.go`,
`oauth2_jwt.go` (the verifier and the metadata of an authorization server), `introspection.go`
and `dpop.go`. Where Java has the abstract `AccessTokenSsfReceiverAuthenticator` with a
subclass per kind of token, Go has one `AccessTokenAuthenticator` over an `AccessTokenSource`
(`IssuerTokens`, `IntrospectedTokens`), and `OAuth2Settings` is given to the constructors
where Java has setters: an authenticator does not change after it was made, the tests make a
new one. The JWT verifier keeps the keys of an issuer itself (five minutes, read again for an
unknown `kid` every 30 seconds at most), as Nimbus does for Java, and does not use the JWK Set
cache of `receiver`, which it must not import. Its stores name the issuer in
every operation, as the Java ones do, so that the tables of `easyssf-transmitter-jdbc` can be
shared later. Where Java has builders it has options structs (`Options`,
`StreamServiceOptions`, `OutboxSettings`) and `Settings` with exported fields that `New`
validates and copies; where Java takes an `Executor`, `Options.Execute` runs the ticks the
outbox is woken for, which the tests use to push when they say so.

`transmitter/sqlstore` runs the statements of `SsfTransmitterJdbcStatements` as they are, with
the two PostgreSQL has of its own (`ON CONFLICT DO NOTHING`, the claim that skips locked rows).
Its `schema.sql` and `migration/*.sql` are copies of the Java files, byte for byte, and CI
compares them; Oracle Database and SQL Server are not ported, on neither side:
`JdbcSsfIdentifiers`, which makes trailing spaces count on SQL Server, has no counterpart.
`SsfJdbcDatabase` and `SsfJdbcOperations.withDatabase` have none either, as nothing here reads
the name a driver reports: an application names the `sqlcore.Dialect` itself
(`sqlcore.NewOperations(db, sqlcore.PostgreSQL)`), also for a database that is compatible
with one of them. The statements cannot be replaced
one by one yet, as `StoreStatements` of the receiver can. go-sql-driver/mysql counts the rows a
statement changed, not the ones it found, where the JDBC driver counts the ones it found: an
update that writes what is there returns 0, so "update, else insert" has to cope with a
duplicate, and the lock reads the row before it says no. The key of a subject is the SHA-256 of
its JSON with sorted names and without the HTML escaping of `encoding/json`, which is what
Nimbus writes; names are sorted by bytes, where Java sorts by UTF-16 code units, which differs
for names outside of the Basic Multilingual Plane only.

A `ReceiverRegistration` is a struct with exported fields where Java has a builder, made with
`NewReceiverRegistration`, as the zero value of `Access` is no access; what is optional in
Java is a pointer (`MinVerificationInterval`, `InactivityTimeout`, `VerifyStreamAfterCreation`)
or the zero value (`DefaultStreamStatus`, `VerificationRegardlessOfStatus`). A store keeps and
hands out copies (`Normalized`).
The row of `EASYSSF_RECEIVER` is the JSON of the Java library, with the names of its
enumerations, and Java refuses a row without a profile. `PushEndpointPolicy` takes a
`PushEndpointContext` with the registration, and the event types a stream gets whatever its
status are a `StatusIndependentEventTypes` function, asked for a stream that is not enabled
only, as in Java.

`ReceiverSettings` is a struct with exported fields where Java has a builder, and a text that
is blank is one that is not set, as the Java builder has it. `SsfReceiverSettings.register`,
`validate` and `fixedTokenAuthenticators` are the functions `RegisterReceivers`,
`ValidateReceivers` and `FixedTokenAuthenticators`, `SsfOAuth2Receivers.authenticators` is
`OAuth2ReceiverAuthenticators` with an options struct, all in `receiversettings.go`.
`ReceiverSetting` has two values Java has not, `ReceiverSettingName` and
`ReceiverSettingRegistration`: what a Java builder refuses when a registration is built is
found here when the receivers are checked. `ValidateReceivers` refuses a receiver of a profile
that is not among the `Settings.Profiles` of the transmitter.

`transmitter.Config` is the `SsfTransmitterProperties` of the Spring Boot starter and
`NewFromConfig` its auto-configuration, in `config.go`: one function where Spring has beans,
with `ConfigOptions` for what an application declares as a bean there. It follows
`receiver.Config`: kebab-case tags, `DefaultConfig` to bind over, a `Validate` that is pure
and reports every failure with its key, `ErrDisabled`. An enumeration is a string in the
configuration and `""` is its default, as a receiver of a map is bound onto a zero value and
not onto defaults. What the library refuses of a receiver (`*ReceiverSettingsError`) gets its
key in `failures.receiver`; a new `ReceiverSetting` needs its key there. `ssf.Duration` and
`ssf.ByteSize` are in `ssf`, as `transmitter` does not import `receiver`. Keys of the starter
that Go cannot honour are left out and listed in the README, not bound and ignored.

`transmitter.Metrics` is `SsfTransmitterMetrics` with the methods of the Java interface and no
implementation but `NoopMetrics`, as `receiver.Metrics`; `PushMetric` is its `PushOutcome`,
under another name as `PushOutcome` is what a `SETPusher` answers. The outcomes and reasons
are strings with the values the Java meters have as tags. `TransmitterStarted` is told by
`New` and `TransmitterStopped` by the first `Stop`. A SET that is given up is counted by a
listener of the outbox that goes before the one of the application (`withDeadLetters`), and
one a receiver reports an error for by the `PollService`, which the drainers do not see.

The profile of the drafts (`ssf.ProfileSSECAEP`) is in four places, as in Java: the metadata
(`Transmitter.SSEMetadata`, served at `SSEWellKnownPath` by `Endpoints.resolve`), the names of
the delivery methods a stream may use (`StreamService.checkDelivery`), the shape of a SET
(`legacySET` in `dispatcher.go`, where Java has `SsfSetFactory.create(profile, ...)`) and
`ValidateReceivers`. The dispatcher asks for the profile of a receiver through
`DispatcherOptions.Profile`, which a transmitter that speaks SSF 1.0 alone leaves nil, so that
it reads no registration for it. Not ported: `SseTransmitterMetadataProvider` as something an
application replaces, and the `subjectCompatibilityMode` of `SsfSetFactory`, which puts the
subject into the event for receivers of SSF 1.0 as well.

`SubjectMapper`, `EventMapper` and `SubjectMatcher` are in `mapping.go` (the Java package
`stream` has them). `SsfSubjectMapper.fromReceiver` is a default method there and the optional
interface `SubjectFromReceiverMapper` here; `EventMapper` and `SubjectMatcher` are function
types, and a nil one is the identity or no matcher, so that a transmitter without mappers
makes no `MappingContext`. The context takes a `context.Context` where it reads the
registration of the receiver, which a store may answer with an error.

`transmitter.Authorizer` is `SsfTransmitterAuthorizer`, in `authorizer.go`. Java wraps the
administration service in one that asks (`AuthorizedSsfStreamAdministrationService`) and marks
the thread for `asSystem`; Go has the methods of `StreamService` that name no receiver ask
themselves (`allowed`, `existing`) and marks the context (`AsSystem`, `IsSystem`), so that what
is handed to another goroutine with that context is the application's as well. A method that
calls another of them after it was allowed goes on with `AsSystem`, so that an operation is
asked once.

`Observations` (`observations.go`) is `SsfTransmitterObservations`. Where the Java methods are
generic over what the observed action returns, the Go ones take a function that is run once
with a context, which is how a Go tracer hands on its span, and the caller keeps the result in
a variable of its own; `Push` is told the outcome as a word. `setMetadata` and `carriedOf` in
`outbox.go` are `SsfOutboxSetMetadata`, with the same members, so that a push by either
library is linked to a publication by the other. The registration of a receiver is read for a
push only where something is traced or a `PushAuthorizer` asks for it
(`PushRequest.Registration`, `PushContext.ReceiverRegistration`). `PushAuthorizer` is a function
over `*http.Request`, `*http.Client` and `*http.Response` where Java has its own HTTP types;
a request is sent again with `request.GetBody`.

`Endpoints.CORSDisabled` is `setCorsEnabled(false)`: a field whose zero value is the default,
where Java has a setter and `setDefaultCorsEnabled` for the starter, which Go does not need, as
`NewFromConfig` makes the endpoints itself. `PermitsCrossOrigin` takes a context, as it asks
the `Resolver`, and is false where that fails. go-jose does not keep the `key_ops` of a JWK:
`signerOf` reads them from the JSON to refuse a key that does not sign, and `KeySigner` keeps
what a published key says by key id (`publishedOperations`, the `published` of
`NimbusSsfSetSigner`) and writes it into the JWK Set itself. `KeySigner.Rotate` and `Publish`
take a `signing.Signer`, a key without a JWK around it, so what Java refuses of a key it
rotates to is refused here where a key is read, and such a key says nothing of what it is
for. An Ed25519 key signs, which the Java library refuses
since it makes its signers by the type of the key (Nimbus needs Google Tink for one).
What Java does for SQL Server, queries that pass over locked rows
(`SsfJdbcDialect.passingOverLockedRows`, `outboxRead`), has no counterpart: the databases
with stores here read what was committed, which
`TestLookThroughTheOutboxDoesNotWaitForATransactionThatQueuedASet` holds them to.

`OutboxHealth` is `SsfOutboxHealth` (`health.go`), `PollResponder` is `SsfPollService`, which
`Options.Polls` replaces, and `Options.NewID` and `NewTransactionID` are the generators of
`SsfSetFactory`.

Not ported, as Go has no place for them: `SsfTransmitterMetadataProvider` and
`SseTransmitterMetadataProvider` as something an application replaces (`Endpoints` serves the
endpoints at fixed paths below the issuer, and the metadata names those),
`SsfSetFactory.setSubjectCompatibilityMode`, `SsfTransmitterCustomizer` and
`SsfReceiverAuthenticatorContribution` (beans of the starter; `ConfigOptions` takes their
place), `SsfTransmitterThreads`, and the Micrometer implementations. Not ported yet: the
transmitter plans on PostgreSQL, and an implementation of `Metrics` and `Observations` for a
library. A poll request is answered at
once, as in Java: long polling is optional (RFC 8936, section 2.2). A SET is queued in a transaction of the caller with the
context of `sqlstore.InTransaction(ctx, tx)`, where Java has the transaction of the thread:
`sqlcore.Operations` runs every statement with that context in the transaction
(`sqlcore.InTransaction`), the reads of a publication as well, which would wait for a
connection the caller holds otherwise. `database/sql` tells nobody of a commit, so the
`afterCommit` executor of Java is `transmitter.InTransaction`, whose `committed` function the
application calls after its commit: the delivery wakes the drainer and `Dispatcher.settle`
looks at the stream through `AfterCommit`, which runs at once without a transaction. Never
hand a context of a transaction to a goroutine that outlives it. `ClaimDue` is
refused in a transaction, the one of the context or of a store over an `*sql.Tx`
(`Operations.InTransaction`), so that no drainer pushes through one. A SET that is queued to
be pushed for a stream that is polled by now is put off by `PushDeliveryHandler` and handed
over by `OutboxSETDelivery.handOver` (`NoLongerPushed`), as in Java: the drainer may find it
before the look at its stream moved it. `ChangeKind` leaves an entry a tick holds to that
tick, as a push may be under way for it and the SET would be delivered both ways otherwise;
`HandOver` of the outbox store takes it with the others, for the tick that holds it itself. A
test of each store holds both. After a push that failed or was put off, the handler looks at the
stream once more and hands the SET over if it is polled by now (`unlessPolledNow`), without an
attempt counted. The SQL store claims an entry by its id only while it is of the kind of the
tick (`outboxClaim`). Four things go further than the Java library, found in a review of the
hand-over: a stream that cannot be read before a push puts the SET off as after one, without an
attempt counted (`PushDeliveryHandler.Prepare`); `Hold` leaves an entry a tick holds to that
tick as `ChangeKind` does, where the Java test `resultForAnEntryThatWasHeldMeanwhileIsDropped`
has the claim end, so that a SET pushed while its stream is paused is not delivered again;
the SQL store gives up an entry for its age only while it is of the kind it was read with
(`outboxExpire`); and `OutboxDrainer.Wake` neither waits for a tick that is running nor asks
the executor while it runs, as that tick may be the one that wakes and an executor may run a
tick where it is asked for: the tick is followed by another (`inTick`, `again`). A tick claims the
entries of a batch before it delivers the first, so `Hold` leaves entries to it that it has not
begun with: the handler that finds one for a stream that is paused has it held with the others
(`NoLongerPushed`, `OutboxStore.HoldClaimed`), so that it is due at once when the stream is
enabled, and what the registration of a receiver says of a stream that is not enabled costs no
attempt when it cannot be read. `NoLongerPushed` returns an error where the Java one
throws: the SET is put off then as well, the attempt is not counted, and the entry says so with
the type of the error.
`StreamService.SetStatus` for the status a stream has tells the delivery again, where Java
returns at once: the status is stored before the delivery is told, and setting it again is
how whoever operates the transmitter has that done after it failed. `MatchingSubjects` goes
through `Subject.Members`, the members a subject is resolved to, not through `MemberNames`,
which has the session member of `ssf.AllSessions` and members that are no identifiers.
`Dispatcher.reconcile` says that the delivery was told only if `StreamChanged` or
`StreamDeleted` returned no error, and `Transmitter.Start` reads the streams until it could.

`eventtypes.Family` is an `int` where Java has a class: the four constants are 1 to 4, a
registered family is the next number, and the zero value is still no family, so that it stays
comparable and a key of a map. Families and aliases are under the one lock of the registry, as
in Java, so that a name cannot become both. Their names are compared with `strings.EqualFold`,
the names of aliases in `ResolveName` as well, where Java has `equalsIgnoreCase`: the two
differ for a few letters (the dotted capital I is i for Java only, the Kelvin sign k for both),
what counts is that a family and an alias are compared in the same way. `ssf.Settings` is a
struct with the keys of a configuration where Java has `SsfSettings` and the `SsfProperties` of
the starters; it applies its entries by name, as a Go map has no order. A setting both sides
share goes there, with a value of `ssf.Setting` when it can be refused. A family of it is an
`ssf.EventFamily`, which reads the namespace alone as well, as the starter binds either.
`Family.RegisterEventTypes`, `EventType` and `AliasOf` return an error where Java throws, and
so does `ResolveAll`, for a family without event types: a builder and a `Validate` hand it on,
and what returns no error (`ssf.PushRequest`, `Settings.Supports`,
`ReceiverRegistration.EventsOutOf`) takes such a family for no event types
(`listedEventTypes` in `transmitter/settings.go`). The words of a name are ASCII letters and
digits, as `\p{Alnum}` of Java is. `ssf.NewGenericEventBuilder` is `SsfGenericEvent.builder`;
what the Java builder refuses with an exception is an error of `Build`.

`ssf.URLForMessage` and `ssf.TextForMessage` are `SsfUris.forMessage`: a URL of the
configuration goes into a message or a log through one of them, on both sides. A URL the other
side provides is not named at all (the poll endpoint, the endpoints of the metadata, the JWK
Set, a delivery endpoint), and text of somebody else is not quoted: where a message is logged
or kept (`Poller.LastPollError`, `StreamRegistrar.LastError`, the last error of an entry of the
outbox), an error goes through `reasonOf` of its package, never through `err.Error()` or
`"error", err`. `ssf.ReasonOf` is `SsfUris.reasonOf` and `ssf.HTTPError` is `SsfHttpException`.
Java tells by the first frame of the stack trace whether easyssf made an exception of easyssf;
a Go error has no stack trace, so the errors a package made itself carry a mark that only the
package sets: the unexported `ownError` of `said(cause, format, ...)`, and the field `own` of
`TransmitterUnavailableError`, `StreamError` and `PollError`, which `unavailable`, `streamCall`
and `pollFailed` set and the exported `Unavailable` does not. A new error that is to be shown
is made with one of those, and its message ends with `reasonOf` of its cause, not with the text
of it. That is also what `SsfTransmitterTokenProvider.reasonOf` comes to: the provider of
easyssf makes marked errors, any other is named by its type. Where Java names something by its
type whatever the type, what a secret store or a delivery handler returns, the transmitter has
`typeOf`. The error of an `http.Client` is a `*url.Error` that quotes the URL of the request,
which Java has no counterpart of: `ssf.RequestFailed` is `SsfHttpClient.send` and names what is
underneath by its type, where a request is sent (`send` in `receiver/transmitter.go`,
`readFrom` in `transmitter/oauth2_jwt.go`), and keeps the cause for `errors.Is`.
`ssf.KnownErrorCode` is `SsfDeliveryProtocol.knownErrorCode`; a new error code of the endpoints
or of the receiver goes into its list, which a test of each side holds. `ssf.PushDelivery` and
`StreamDelivery.WithEndpointURL` return no error, so an endpoint with user information is left
out there, and refused by `StreamRequestBuilder.Build`, `ParseStreamDelivery` and
`Config.Validate`. `HTTPJWKSetSource` never had the flag of `NimbusSsfSetVerifier` for keys
that cannot be had: a fetch that failed is tried again with the next SET of an unknown key.
`EndpointRequest` and `AuthenticationRequest` are structs without a `String`, where Java left
the query out of `toString`: do not print them.
`SsfEventHandler.forEvents` throws for a type the receiver makes no events of; `ForEvents`
returns a `Handler` and no error, so its handler says it when asked (`CheckHandler`), which
`receiver.New` does. `go-sql-driver/mysql` counts the rows a statement changed, which is what
Connector/J does with `useAffectedRows`: the store tests on MySQL and MariaDB are the Java
test for that.

Not included, on purpose, as in the other ports: an OpenTelemetry `Metrics`
implementation (a separate module when it comes), session integrations for gorilla/sessions or
scs (`receiver-examples/oidc-client/sessions.go` shows the few lines they need).

## Documentation that changes with the code

- `README.md` is the user document. A new setting, alias, subject format or handler is documented
  there in the same change.
- `CHANGELOG.md` follows Keep a Changelog; add to the `Unreleased` section in the voice of the
  existing entries.
