# Changelog

All notable changes to this project will be documented in this file. The format is based on
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/); the version follows the Java library.

## [Unreleased]

### Changed

- The examples moved from `examples/` to `receiver-examples/`, to leave room for the examples of
  a transmitter: `go run ./receiver-examples/resource-server`, and the Keycloak setup is in
  `receiver-examples/keycloak`. The applications themselves did not change.

### Fixed

- A poller no longer fetches a backlog again and again while no SET of it can be handled. After a
  response with `moreAvailable` the next request was sent although none of the SETs had been
  acknowledged or reported, so the transmitter returned the same ones (RFC 8936, section 2.4)
  and the handlers that failed were called again, up to 100 times in one poll. More is now only
  asked for after a request that settled at least one SET, as the Java poller does; the rest
  comes with the next poll.
- `Poller.Stop` does not send the pending acknowledgements while the transmitter asked to wait
  with `Retry-After`. They stay in the `PollAckStore` and are sent with the next poll.

## [0.9.0] - 2026-12-20

A release for receivers with several transmitters, and for authorization servers that take no
client secret, at parity with easyssf 0.9.0 for Java. The events of a transmitter only take
effect on the sessions and access tokens of the issuers it is responsible for: **a transmitter
that is not the issuer of the tokens and sessions has to be given that issuer with
`subject-issuers`, its events are ignored otherwise, and `SessionTerminator.TerminateSessions`
takes the issuers as an argument.** Every transmitter can have a push endpoint of its own. The
receiver authenticates at the token endpoint with `private_key_jwt`, with a client assertion of
its platform or with its TLS client certificate. SETs may be signed with more algorithms than
`RS256` by default, a poll response has to be one (RFC 8936, section 2.3), and the fixes of the
code reviews of the Java receiver that apply here are in: the acknowledgements a poller sends
when it stops, verification requests that were never answered, and an `Authorization` header
that could reach the log.

### Security

- The events of a transmitter only take effect on the sessions and access tokens of the issuers it
  is responsible for: its own, the `iss` of its SETs, and the ones the receiver is told besides.
  The signature of a SET proves who sent it, not that the sender is responsible for the subject,
  and before a transmitter was trusted for every subject it named. Where an application has
  several transmitters, the identity providers of its tenants for instance, the one of a tenant
  could end the sessions and revoke the tokens of the users of another: with an `iss_sub`
  identifier that names the other issuer, or with an identifier that names none (`email`,
  `phone_number`, `opaque`, `scim`, a session without issuer), which matched the sessions of the
  users of every issuer.
  - `SessionTerminationHandler` and `TokenRevocationHandler` ignore an event whose subject names
    an issuer the transmitter is not responsible for, with a warning.
  - Subjects that name no issuer are matched within the issuers of the transmitter:
    `SubjectMatchesWithin` only matches claims whose `iss` is one of them.
  - **Breaking:** `SessionTerminator.TerminateSessions` and `SessionTerminatorFunc` take the
    issuers as a third argument, `TerminateSessions(ctx, subject, issuers)`; pass them to
    `receiver.SubjectMatchesWithin`. The Java library added a default method instead, which
    keeps an implementation that ignores the issuers compiling; Go has none, and an
    implementation that ignores them matches subjects without issuer across issuers.
  - **Changed behaviour:** a transmitter that is not the issuer of the tokens and sessions, an SSF
    service next to the identity provider for instance, has to be given that issuer:
    `easyssf.receiver.subject-issuers` (`easyssf.receiver.transmitters.<name>.subject-issuers`),
    `Transmitter.SubjectIssuers` or `ProcessorOptions.SubjectIssuers`. Its events were applied
    without before and are ignored otherwise. A session of a login that does not tell its issuer,
    without an `iss` claim, is not matched within issuers.
  - New API: `Context.SubjectIssuers()`, `Context.IsSubjectIssuer`,
    `NewContextWithSubjectIssuers`, `ProcessorOptions.SubjectIssuers`,
    `Transmitter.SubjectIssuers`, `TransmitterConfig.SubjectIssuers` and `SubjectMatchesWithin`.
- The `transmitter` tag of `Metrics.SetReceived` took the `iss` of a rejected SET as it was, which
  is not verified at that point: whoever could reach the push endpoint could create a meter per
  request with made-up issuers. A rejected SET now counts for the transmitter `""` unless its
  `iss` is a transmitter of the receiver. A `Verifier` tells with the new optional interface
  `KnowsIssuer`, which `JWTVerifier` and `IssuerRoutingVerifier` implement; a verifier of one's own
  that wraps one of them should pass it on, or all rejected SETs count for no transmitter.
- The `Authorization` header of the push endpoint could end up in the log and in the health
  details (`streamRegistrationError`): the message of a `StreamError` carried the response body of
  the transmitter, and a transmitter that echoes the rejected stream configuration returns the
  `authorization_header` with it. The message now ends with the error code and description of an
  error document only (`err`, `error`, `description`, `error_description`), with the header
  replaced where a description quotes it.

### Added

- The receiver can authenticate at the token endpoint with a JWT signed with its private key,
  `private_key_jwt` (OpenID Connect Core 1.0, section 9; RFC 7523):
  `receiver.NewPrivateKeyJWTTokenProvider` for an RSA or EC key, with
  `ClientCredentialsOptions.ClientAssertionAlgorithm` and `ClientAssertionAudience`. In the
  configuration: `easyssf.receiver.oauth2.client-authentication-method = private-key-jwt` and
  `easyssf.receiver.oauth2.private-key-jwt.*` (`private-key`, `key-id`, `algorithm`, `audience`).
  The key is a PEM file or the PEM content (`receiver.LoadPrivateKey`,
  `receiver.ParsePrivateKeyPEM`); there is no `private-key-password` as in the Java starter,
  encrypted keys are not supported, as Go's standard library does not decrypt PKCS #8.
- The receiver can authenticate with a JWT it is given instead of one it signs (RFC 7523, section
  2.2), for platforms that issue a token for the workload, such as the projected service account
  token of a Kubernetes pod: `receiver.ClientAssertionProvider`, the interface to obtain the
  assertion, `receiver.NewFileClientAssertionProvider`, which reads it from a file for every token
  request, and `receiver.NewClientAssertionTokenProvider`, where the client id is optional. In the
  configuration: `client-authentication-method = client-assertion` with
  `easyssf.receiver.oauth2.client-assertion.file` or `receiver.WithClientAssertionProvider`.
- The receiver can authenticate with its TLS client certificate, OAuth 2.0 Mutual-TLS Client
  Authentication (RFC 8705, `tls_client_auth` and `self_signed_tls_client_auth`):
  `receiver.NewTLSClientAuthTokenProvider`, which sends `client_id` and no secret, and
  `client-authentication-method = tls-client-auth`, which needs no `client-secret`. The
  certificate is the one of the `*http.Client` given with `WithHTTPClient`, which also calls the
  transmitter, so certificate-bound access tokens (RFC 8705, section 3) work at the stream
  management and poll endpoints. There is no `easyssf.receiver.http.ssl.bundle` as in the Java
  starter: Go has no counterpart of Spring's SSL bundles.
- `OAuth2Config.AuthenticationMethod()` and the constants `ClientSecretBasic`, `ClientSecretPost`,
  `PrivateKeyJWT`, `ClientAssertion` and `TLSClientAuth`; the method names are accepted with `-`
  or `_`.
- A push endpoint per transmitter, next to the one for all of them.
  `easyssf.receiver.push.endpoints = per-transmitter` gives every transmitter that delivers by
  push an endpoint at the endpoint path followed by its name, `/ssf/push/default` and
  `/ssf/push/<name>`; `both` keeps the shared endpoint as well, and `shared`, the default, changes
  nothing. `Receiver.PushEndpoints()` is the `http.Handler` that serves what the setting asks for,
  `Receiver.PushHandlerFor(name)` the endpoint of one transmitter. The endpoint of a transmitter
  checks the `expected-auth-header` of that transmitter before it reads the body, which the
  shared endpoint of a receiver with several transmitters cannot, and rejects a valid SET of
  another transmitter of the receiver with `invalid_issuer`. A name that is not the one of a
  transmitter that pushes is answered with `404`. In the handler: `PushHandler.AuthenticateFor`,
  `HandleFor` and `ForTransmitter`.
- `PushHandler.Authenticate` checks the `Authorization` header of a push request before its body
  is read. `PushHandler.ServeHTTP` calls it first, so a caller without the expected header no
  longer makes it read a body of up to 256 KiB. With several transmitters the expected header
  depends on the issuer of the SET and the body is still read first.
- `StreamVerification.PendingStateLifetime` (`DefaultPendingStateLifetime`, 5 minutes) and
  `MaxPendingVerificationStates`: how long, and for how many at a time, the answer to a
  verification request is waited for, see Fixed.
- `PollerOptions.AllowEmptyResponse` and `easyssf.receiver.poll.allow-empty-response`, see
  Changed.
- `receiver.DefaultAcceptedAlgorithms`, `receiver.MaxJTILength`, `receiver.FlushTime`,
  `VerifierOptions.Log`, `ClientCredentialsOptions.Log` and `InMemoryTokenRevocationStore.Size`.
- `ssftest`: `TestTransmitter.PushAuthorizationHeader(streamID)` returns the `Authorization`
  header the receiver set for a stream, which the stream configurations the test transmitter
  returns do not contain; `PublishJWKs` publishes keys of any type; `RequirePrivateKeyJWT`,
  `RequireClientAssertion` with `SignClientAssertion`, and `RequireClientCertificate` make the
  token endpoint authenticate a client without a secret, `RequireClientSecret` restores the
  default and `ClientAuthenticationFailures()` tells why a client was refused. For mutual TLS,
  `NewTLSIdentity` makes self-signed certificates and `TestTransmitter.StartTLS` serves the
  transmitter over TLS on a loopback port, with `TLSServer.Client(identity)` for the receiver;
  the access token is then bound to the certificate (RFC 8705, sections 2 and 3). With them the
  receiver is tested from the token request to an acknowledged SET with the three methods.

### Changed

- The default of the JWS algorithms accepted for SETs is `RS256`, `RS384`, `RS512`, `PS256`,
  `PS384`, `PS512`, `ES384` and `ES512` (was `RS256` only): the CAEP Interoperability Profile no
  longer asks for `RS256` and 2048-bit keys, so a transmitter may sign with another algorithm. The
  keys still come from the JWK Set of the transmitter only. Set
  `easyssf.receiver.set-validation.accepted-algorithms = [RS256]`
  (`VerifierOptions.AcceptedAlgorithms`) for the former behaviour. The minimum RSA key size stays
  at 2048 bits.
- Algorithms on 256-bit elliptic curves, which draft-jones-jose-update-alg-recommendations
  deprecates for JOSE, are logged with a warning where they are used: `ES256` or `EdDSA` in the
  accepted algorithms for SETs, which still have to be configured, and a client assertion
  (`private_key_jwt`) signed with a key of the curve P-256.
- A SET whose `jti` is longer than 255 characters is rejected as `invalid_request`
  (`receiver.MaxJTILength`). The stores of `receiver/sqlstore` keep the `jti` in a column of that
  length, so such a SET could neither be remembered nor acknowledged and was delivered again for
  good.
- A poll response has to be one: a JSON object with a `sets` member that is a JSON object, empty
  if there are no SETs (RFC 8936, section 2.3), see Fixed. An answer with status `200` and an
  empty body, another document, no `sets` or a `sets` that is an array or a string fails the poll
  like a failed request, where it was taken for "no SETs" before. For a transmitter that answers
  a poll without SETs with an empty body or without `sets`, against the RFC, set
  `easyssf.receiver.poll.allow-empty-response = true` (`PollerOptions.AllowEmptyResponse`); the
  first such answer is logged with a warning. A `sets` that is not a JSON object fails the poll in
  any case.
- A stream the receiver manages with push delivery and an `Authorization` header
  (`easyssf.receiver.push.expected-auth-header`) is updated at the transmitter on every start,
  unless the transmitter returns that very header in the stream configuration, see Fixed.
  Transmitters keep the header to themselves as a rule, so expect one `PATCH` of the stream per
  start where the stream was only looked up before.
- A `401` from the stream management or poll endpoint is answered with a second request only when
  the `Authorizer` of the transmitter authorizes the request differently after `Invalidate`. A
  configured access token was sent twice before, to be refused twice.
- A user event of `TokenRevocationHandler` (`easyssf.receiver.revocation.user-event-types`) whose
  subject only names a session revokes that session, where it revoked nothing before; with a
  user in the subject it revokes all tokens of the user as before.
- A SET of a poll response that cannot be processed for a reason nobody expected, a store that
  fails for instance, shows in `Poller.LastPollError()` (`pollError` of the health) although the
  poll succeeded; it is left unacknowledged and the SETs that came with it are processed, as
  before.
- `InMemoryTokenRevocationStore` removes expired revocations at most once a minute, or once per
  `ttl` if that is shorter, see Fixed. They are no longer answered from the moment they expire,
  as before, and do not count for a revocation of the same subject that follows.
- The token request of a client with a secret is unchanged; `client_secret_basic` already
  form-urlencoded client id and secret (RFC 6749, section 2.3.1), and
  `easyssf.receiver.oauth2.token-uri` already had to pass the URI policy, which the Java library
  does as of 0.9.0.
- The conformance tests run `release-v5.3.5` of the OpenID conformance suite (was
  `release-v5.3.2`), pinned by digest in `conformance/settings.go`, the same as in the Java
  repository. The SSF receiver tests of the suite did not change between the two releases.

### Fixed

- A poll endpoint that answers with something else than a poll response no longer looks healthy.
  A `200` with `{"sets": []}`, with `{}` or without a body counted as a poll that found no SETs:
  the time of the last successful poll moved on, the health stayed healthy and the metrics
  counted a success, while the transmitter delivered nothing. Such an answer now fails the poll
  with a message that names RFC 8936, shows in `Poller.LastPollError()` and counts as a failure.
  The acknowledgements the request carried stay pending and are sent again, as nothing tells that
  the transmitter took them.
- `Poller.Stop` sends all pending acknowledgements, not only the first batch. A request carries
  at most `MaxAckBatch` of them, 1000 by default, and the flush on stop made one request, so with
  more pending the rest was lost with an in-memory store and the transmitter delivered those SETs
  again. The poller now sends batch after batch, for `receiver.FlushTime` (5 seconds) at most and
  no longer than the context of `Stop` allows, which also bounds every request, and stops when a
  request fails or leaves as many pending as before.
- With long polling, a SET that could not be handled (a failing handler, another instance at work
  on it) made the poller send the next request at once, again and again, as the transmitter
  returns such a SET immediately. The poller now waits the interval unless a SET was acknowledged
  or reported.
- A changed `easyssf.receiver.push.expected-auth-header` did not reach an existing stream: the
  registrar reused a stream with the desired delivery and events without sending the header, the
  transmitter went on sending the former one and every push was answered with `401`.
- A verification SET that was delivered again, after a handler failed on it or as a duplicate, was
  rejected with `invalid_state` when another verification was pending or
  `RejectUnrequestedState` was set: its state was used up by the first delivery. An answered
  state is now accepted again for the lifetime of a verification request.
- A verification request that was never answered made `StreamVerification` reject every later
  verification event with another `state` as `invalid_state`, until the application was
  restarted. With several instances that is the rule rather than the exception, as the answer may
  be pushed to another instance than the one that asked. A request is now forgotten after 5
  minutes, and at most 100 are waited for at a time.
- `InMemoryTokenRevocationStore` no longer goes through all revocations with every new one, which
  made a burst of revocations take quadratic time, seconds for some ten thousand.

Not ported, as the Go receiver did not have the fault: SETs rejected with `invalid_key` while the
JWK Set cannot be retrieved (`HTTPJWKSetSource` reports the outage for every SET), the timeout
that ended with the head of a response (the deadline of a call covers its body), and a `Stop`
that fails with the acknowledgement store (the stores return errors, which the flush drops).
Spring Session, the session index of the starter and Spring Boot 4.2 have no counterpart here.

## [0.8.0] - 2026-12-05

A release of maintenance, at parity with easyssf 0.8.0 for Java: the dependencies are current,
the protocol behaviour, the API, the settings and the database tables are those of 0.7.0.

### Changed

- The module requires go-jose 4.1.9 (was 4.1.6). That version deprecates `jose.ParseSigned` in
  favour of `ParseSignedCompact` and `ParseSignedJSON`; the receiver parsed SETs with
  `ParseSignedCompact` already, the examples now do so for the ID token and the access token.
- The database drivers the SQL stores are tested with are pgx 5.13.0 (was 5.9.2), the MySQL driver
  1.10.2 (was 1.9.3) and modernc.org/sqlite 1.63.0 (was 1.39.0). `receiver/sqlstore` imports none
  of them, but the module's `go.mod` requires them: an application that uses one of these drivers
  gets at least this version.

### Fixed

- `TestRegistrarTellsItsListenersOnceTheStreamIsRegistered` no longer fails on a fast machine: it
  asked whether the registrar runs after a registration that had completed already. The test
  changed, the registrar did not.

## [0.7.0] - 2026-10-30

A release of hardening, at parity with easyssf 0.7.0 for Java. A host name like
`127.attacker.example` no longer passes for loopback, the poll endpoint is held to the URI policy
before every request that carries the access token, and responses from the transmitter fail above
a configurable maximum, 4 MiB by default. A polled SET must be listed under its own `jti`, and
every stream configuration the transmitter returns has its issuer checked, not only a created
one. Stopping and starting a poller, a registrar or the whole receiver again no longer leaves a
goroutine, a stale registration or a stream at the transmitter behind. Go 1.26 is the minimum.

### Security

- The acknowledgements `Poller.Stop` sends with a last request went to the poll endpoint without
  the URI policy check of the other poll requests, so a poll endpoint that the stream had moved
  to plain `http` meanwhile would have received the access token. The check now sits in the one
  method every poll request passes.
- A response body larger than the maximum was cut off at 4 MiB and failed later as invalid JSON;
  it now fails the call with `receiver.ErrResponseTooLarge`, from the `Content-Length` where the
  transmitter sends one, and is not tried again. The maximum is configurable as
  `easyssf.receiver.http.max-response-size` (`"4MB"`, the units of Spring's `DataSize`), as in the
  Java library.

### Added

- `receiver.DefaultMaxResponseSize`, `receiver.ErrResponseTooLarge`, `receiver.ByteSize` (binds
  from `"4MB"`), `Config.HTTP.MaxResponseSize` and a `MaxResponseSize` next to the `Timeout` of
  `MetadataResolver`, `HTTPJWKSetSource`, `StreamClient`, `PollerOptions` and
  `ClientCredentialsOptions`.
- `StreamRegistrar.StopTimeout` (`receiver.DefaultStreamStopTimeout`, 5 seconds): how long `Stop`
  waits for a registration in flight, and no longer than its context allows. It waited without
  limit before.
- `ssftest.TestTransmitter.SetSeveralStreamsAllowed`, as in the Java library.
- The README describes stream management with several instances, and that
  `stream.delete-on-shutdown` is for a single one.
- `receiver.ErrRegistrationSuperseded`: what `StreamRegistrar.Register` returns when a later
  `Start` or `Stop` overtook the registration, or its context ended, so that the stream it
  registered was not published; `errors.Is` tells it from a failure at the transmitter.

### Changed

- The poller checks that a SET of a poll response is listed under its own `jti` (RFC 8936,
  section 2.3: the member name in `sets` is the `jti` of the SET). A SET listed under another
  name is not handled and is reported under that name as `invalid_request`, so that the
  acknowledgement never clears a different SET at the transmitter. The Java library does the
  same now.
- `StreamClient` checks the issuer of every stream configuration the transmitter returns, not
  only of a created one: `Stream`, `Streams`, `UpdateStream` and `ReplaceStream` return an
  `IssuerMismatchError` as `CreateStream` did, as the SETs of a stream with another issuer would
  not verify. `StreamRegistrar` deletes a stream it created with the wrong issuer, also on a
  direct `Register`, and leaves an existing one alone; it fails without retrying either way.
- `Poller.Stop` logs a warning when the polling goroutine is still handling a SET after five
  seconds; it ends once the handlers return.
- The error of a metadata resolution that failed keeps the errors of each location, for
  `errors.Is` and `errors.As`; the message reads `could not resolve SSF transmitter metadata:
  <url>: <error>; ...`.
- Go 1.26 is the minimum. The `conformance` module required it since 0.6.0 while the main module
  said 1.25; the Go 1.25 leg of CI only passed because the toolchain of the conformance module was
  downloaded on the fly, which `actions/setup-go` v6 and later forbid (`GOTOOLCHAIN=local`). Both
  modules and CI now agree on 1.26.
- The README says to decode the configuration strictly (`KnownFields`, `DisallowUnknownFields`,
  `ErrorUnused`): `Config.Validate` cannot see a misspelt key the decoder dropped.

### Fixed

- `receiver.IsLoopback`, which lets a transmitter use `http` without `allow-insecure-http`, took
  every host name that starts with `127.` for a loopback address: `http://127.attacker.example`
  passed as an issuer, an endpoint of the metadata or a poll endpoint of the stream, and the
  receiver's token and the keys it trusts could have gone over plain http to a host resolved by
  DNS. The host is now parsed as an IP address (`net/netip`): `127.0.0.0/8`, `::1` and the
  IPv4-mapped forms of those are loopback, as are `localhost` and the names under it; a name is
  not. The Java and Rust libraries have the same check; .NET and Python parse the address already.
- `Transmitter.Start` added a listener to the stream registrar, to wake the poller after the
  registration, on every call: a receiver stopped and started again, or started again after the
  context of its first start ended, woke the poller once per start and kept a closure per start.
  The listener is added once.
- `StreamRegistrar.Start` and `Poller.Start`, called right after the context of the earlier start
  was cancelled, found the earlier goroutine still on its way out and did nothing; it then
  cleared the state on its way out, and nothing registered or polled any more. Both now start
  the new goroutine when the earlier context is done, whether or not its goroutine ended yet;
  the earlier goroutine leaves the new state alone. `Receiver.Start` after a cancelled context
  therefore restarts the receiver reliably. A registration that a later `Start` or `Stop`
  superseded, or whose context ended, publishes nothing, neither the stream it registered nor
  the failure it ran into, so that it cannot overwrite the stream or the state of the later
  start; the check is made under the lock the lifecycle moves under.
- A stream that a superseded registration created was left behind at the transmitter. With
  `DeleteOnShutdown` it is deleted now; if the registrar was started again meanwhile, it is left
  to the new registration, which adopts it if it finds it and deletes it once it publishes
  another one, and `Stop` deletes what is left. A stream whose deletion is under way is not
  adopted. `Stop` deletes only a stream published since the last `Stop`, not again the one an
  earlier `Stop` deleted, and `Start` waits for a `Stop` under way, its deletes included. As in
  the Java library.
- The conformance tests start again on GitHub's current Ubuntu runners: their MongoDB is 9.0.4 now,
  pinned by digest. MongoDB 8.0 and newer exit at startup on a Linux kernel from 6.19 up to 7.0.13,
  and before 9.0.4 they took Ubuntu's 7.0 kernels for 7.0.0 (SERVER-121912, SERVER-131779), so the
  suite found no database and the nightly run failed since the runner image of 2026-10-18.

## [0.6.0] - 2026-10-15

The first release: the complete port, at feature parity with easyssf 0.6.0 for Java and
passing the four receiver test plans of the OpenID conformance suite.

### Added

- `ssf`: the vocabulary of SSF 1.0 ported from `easyssf-core` of the Java library: `EventToken`,
  `Subject` and `SubjectIdentifier` with the subject builders (`IssSub`, `Email`, `Opaque`,
  `Complex`, ...), `DeliveryMethod`, `StreamConfiguration`, `StreamStatus`,
  `TransmitterMetadata`; `ssf/eventtypes` with the event type URIs and the alias registry.
- `ssf/caep`, `ssf/risc`, `ssf/scim`: the typed events of CAEP 1.0, RISC 1.0 and SCIM Events
  (RFC 9967) with their kinds and operations, the common and event-specific claims
  (`credential_type`, `current_level`, `reason`, `new-value`, `data`, `attributes`, ...) and the
  `scim` subject (`uri`, `id`, `externalId`, resource type).
- `receiver`: `JWTVerifier` on go-jose with the JWK Set cache `HTTPJWKSetSource` and its
  rate-limited refresh, `IssuerRoutingVerifier`, `MetadataResolver` with `URIPolicy` and the two
  well-known locations, `JTIDedupStore` with the lease and claim renewal and
  `InMemoryJTIDedupStore`, `Processor` with critical subject members, claim renewal and panic
  recovery, `PushHandler` as `http.Handler` and by issuer, `Context`, `Handler`, `HandlerFunc`,
  `ForEvent`, `TokenRevocationStore` with `InMemoryTokenRevocationStore`,
  `TokenRevocationHandler` and `RevocationMiddleware`, `Metrics` with `NoopMetrics`.
- `receiver`: stream management (SSF 1.0, section 8.1): `StreamClient` for the configuration,
  status, subject and verification endpoints with a token refresh on 401, `ReceiverStream`,
  `StreamRegistrar` that reuses, updates or creates the stream in the background with retries
  and deletes it on shutdown when asked, `StreamVerification` with `InvalidState`; `StreamError`
  and `IssuerMismatchError`.
- `receiver`: poll delivery (RFC 8936): `Poller` with short and long polling, acknowledgements
  and error reports riding on the next request, `Retry-After` and the rate limit fallback, a
  flush on stop and a wake-up when the stream is registered; `PendingAck`, `PollAckStore` and
  `InMemoryPollAckStore`; `TokenProvider` with `NoToken`, `FixedToken` and
  `ClientCredentialsTokenProvider` (client credentials grant, basic or post authentication, a
  cache with a safety window) and `TokenInvalidator`.
- `receiver`: session termination: `SessionTerminator` over the subject of the event,
  `SessionTerminationHandler`, and `SubjectMatches` / `SubjectMatchesWith` that match the subject
  of an event with the claims of a logged-in user, including `scim` subjects by configurable
  attribute-claim pairs; `WithSessionTerminator` and `easyssf.receiver.session-termination`.
- `receiver`: the typed handlers `CaepHandler`, `RiscHandler` and `ScimHandler` with the
  embeddable `Noop...` implementations, the `Caep`, `Risc` and `Scim` adapters and the
  `Dispatch...Event` functions.
- `receiver`: `Config`, the options of the Spring Boot starter and the .NET port in kebab-case
  with `json`, `yaml` and `mapstructure` tags, `DefaultConfig` and `Validate` reporting every
  failure at once, including `data` and `session-termination`; `Receiver`, which assembles the
  transmitters with their verifier, token provider, stream client, registrar and poller, the
  processor, the push handler and the stores from it, with functional options; `Transmitter`
  with `Start`/`Stop`; `Health` with the status and detail of every transmitter; `Metrics`
  gained `PollCompleted` and `PendingAcksChanged`.
- `receiver/sqlstore`: the three stores on `database/sql` in the tables shared with Java, .NET
  and Rust (`JTIDedupStore`, `TokenRevocationStore`, `PollAckStore`), `Operations` with the
  `SQLite`, `PostgreSQL` and `MySQL` dialects (placeholders rewritten for PostgreSQL), the
  schema check and creation with the upgrades of older releases, `Cleanup`, and `Stores` built
  from `easyssf.receiver.data`; `schema.sql` and `migration/*.sql` are the files of the Java
  library byte for byte.
- `receiver`: `URIPolicy.CheckRedirect`: a redirect of any call to the transmitter is followed
  only within the origin of the request (`SameOrigin`: scheme, host and effective port) and
  only where the policy allows the scheme, whatever the
  `http.Client`'s own `CheckRedirect`; an https endpoint cannot send the receiver and its
  credentials to http or elsewhere. The poll endpoint of a registered stream, `oauth2.token-uri`
  and `poll.endpoint-url` are checked against the policy like the other endpoints.
- `ssf/eventtypes`: `CheckAlias`, the check of `RegisterAlias` without the registration.
  `Config.Validate` uses it and changes nothing any more; `receiver.New` registers the aliases
  once the whole configuration passed.
- `receiver`: `Poller`, `StreamRegistrar` and `Receiver` clear their running state when the
  context of `Start` is cancelled, so that `IsRunning` is accurate and `Start` works again;
  `Stop` still sends the acknowledgements owed and deletes the streams configured for it.
- `receiver`: `Authorizer`, what every call to the transmitter goes through: `BearerToken` over
  a `TokenProvider`, `StaticHeaders`, `EndpointHeaders` by `Endpoint` (`EndpointOf(ctx)`),
  `AuthorizerFunc` and `Authorizers` to chain them; `NewStreamClient` and `NewPoller` take one
  (every `TokenProvider` of the library is one); `MetadataResolver` and `HTTPJWKSetSource`
  accept one too; `easyssf.receiver.headers` sends fixed headers with every call.
- `receiver`: `RetryOptions` and `easyssf.receiver.http.retry`: management, metadata and JWK
  Set calls that fail with a connection error or 408, 429, 500, 502, 503 or 504 are tried
  again with exponential backoff, honouring `Retry-After`; two retries by default.
- `ssf`: `NewSET`, a builder for the claims of a SET (`JTI`, `IssuedAt`, `Audience`, `Subject`,
  `Txn`, `Event` resolving aliases, `Claim`), `NewJTI`; `ssf/signing` with `Signer` over RSA,
  ECDSA and Ed25519 keys, `Sign` (typ `secevent+jwt`), `SignTyped`, `PublicJWK` and `JWKSet`;
  `caep.NewPayload` for the common claims of a CAEP event; `TestTransmitter.Signer`.
- `ssftest`: `TestTransmitter` with the signing key, the JWK Set, the metadata at both
  locations, the token endpoint, the stream management, status, subject and verification
  endpoints and the poll endpoint with long polling, `QueueSet`, `AcknowledgedSets`,
  `ReportedErrors`, `Streams`, `ExpireAccessTokens`, `SetAvailable`, `ClientFor` for several
  transmitters, `Eventually` and `During`.
- `examples/resource-server`, `examples/oidc-client` and `examples/scim-provisioning`: the ports
  of the Spring Boot examples, and `examples/keycloak`, the Docker Compose setup with the
  `ssf-demo` realm of the Java repository.
- `conformance`, a module of its own: the OpenID conformance suite started with testcontainers-go
  (`Suite`, `APIClient`), the receiver under test that plays the scenarios (`Run`, `Runner`,
  `Handler`, `cmd/cts`), the plans with the expected outcome of every module (`RunPlan`), the
  suite configurations, TLS material and `run-plan.sh` of the Java harness, and the nightly
  `Conformance` workflow.
- golangci-lint with `.golangci.yml` and govulncheck, run by `make lint` and CI; CI tests on
  the minimum Go of `go.mod` and the latest stable release.
- Tests ported from the Java and Rust suites: the verifier, the dedup store, the processor, the
  push handler, stream management and verification, the poller and its rate limiting, the
  transmitters, the configured receiver, session termination and the subject matcher, the typed
  handlers, the stores on SQLite (PostgreSQL and MySQL with `EASYSSF_DATABASE_TESTS=true`) and
  two receiver instances on one database.

[Unreleased]: https://github.com/easyssf/easyssf-go/compare/v0.9.0...HEAD
[0.9.0]: https://github.com/easyssf/easyssf-go/compare/v0.8.0...v0.9.0
[0.8.0]: https://github.com/easyssf/easyssf-go/compare/v0.7.0...v0.8.0
[0.7.0]: https://github.com/easyssf/easyssf-go/compare/v0.6.0...v0.7.0
[0.6.0]: https://github.com/easyssf/easyssf-go/releases/tag/v0.6.0
