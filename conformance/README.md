# easyssf conformance tests

Runs easyssf-go against the [OpenID conformance suite](https://gitlab.com/openid/conformance-suite),
the port of `easyssf-test-conformance` and `easyssf-receiver-spring-boot-conformance-tests` of the
Java library. A module of its own (`github.com/easyssf/easyssf-go/conformance`, `replace`d to the
library next to it), so that the Docker client it needs stays out of the library. It consists of

- the **receiver under test** (`Run`, `Runner`, `Handler`, and `cmd/cts` to run it by hand): a
  small application that acts as the SSF receiver the suite tests with its
  `openid-ssf-receiver-caep-test-plan` and `openid-ssf-receiver-test-plan`. The suite emulates a
  transmitter and an authorization server; the receiver plays the stream operations the tests
  expect and accepts the events they deliver. Every test of the suite emulates a transmitter with
  new signing keys under the same issuer, so every test run gets a fresh receiver assembled from
  the `receiver` package (see `Run`): token, verifier, de-duplication and stream are per run.
- the **automated conformance tests** (`plans_test.go`): four tests of a few lines that run the
  plans against that receiver. `Suite` starts the suite with
  [testcontainers-go](https://golang.testcontainers.org), `RunPlan` creates a plan, runs every
  module as a subtest and asserts the result the suite reports.
- the **scenarios against the test transmitter** (`run_test.go`), which run with `go test` like
  any other test and need no Docker.
- the **transmitter under test** (`TransmitterUnderTest`, `transmitter.go`) and its four plan
  tests (`transmitter_plans_test.go`), the port of `easyssf-test-conformance-transmitter` and
  `easyssf-transmitter-spring-boot-conformance-tests`: package `transmitter` served over https
  where the suite reaches it, see [The transmitter plans](#the-transmitter-plans).

## The transmitter plans

The suite plays the receiver for `openid-ssf-transmitter-test-plan` and
`openid-ssf-transmitter-caep-test-plan`, each with poll and push delivery, a fixed access token
(`ssf_auth_mode=static`) and the metadata found from the issuer
(`ssf_server_metadata=discovery`). `RunTransmitterPlan` creates the plan and runs every module as
a subtest.

```sh
cd conformance
EASYSSF_CONFORMANCE_TESTS=true go test -run 'TestTransmitter.*Plan' -timeout 60m -v .
```

| Test | Plan | Variant |
|---|---|---|
| `TestTransmitterSSF10PollPlan` | `openid-ssf-transmitter-test-plan` | `ssf_delivery_mode=poll`, `ssf_profile=default` |
| `TestTransmitterSSF10PushPlan` | `openid-ssf-transmitter-test-plan` | `ssf_delivery_mode=push`, `ssf_profile=default` |
| `TestTransmitterCaepInterop10PollPlan` | `openid-ssf-transmitter-caep-test-plan` | `ssf_delivery_mode=poll` |
| `TestTransmitterCaepInterop10PushPlan` | `openid-ssf-transmitter-caep-test-plan` | `ssf_delivery_mode=push` |

`TransmitterUnderTest` is package `transmitter` with what the suite needs and an application
would not have:

- It listens on the port of the system under test (`CTS_RECEIVER_PORT`, 9444) with the TLS
  identity of the receiver under test; the suite accepts any certificate. Its issuer is
  `https://host.testcontainers.internal:9444`.
- Every module gets a transmitter without streams, with the same issuer and the same signing
  key (`Reset`), so that what one module leaves behind does not reach the next.
- It pushes with a client that trusts the certificate of the suite.
- The module `openid-ssf-transmitter-stream-caep-interop` asks for a verification event and then
  waits for somebody to trigger CAEP events at the transmitter; the suite calls nothing for
  that. The transmitter under test publishes one of each when a verification is requested
  (`transmitter.Options.VerificationListener`).
- A receiver has one stream, so the module
  `openid-ssf-transmitter-poll-endpoint-url-unique-per-stream`, which asks for a second, may
  end as skipped.

It keeps its streams and its outbox in memory; the Java tests can run the plans on PostgreSQL as
well, which is not ported.

## Automated tests

The plan tests are skipped unless `EASYSSF_CONFORMANCE_TESTS=true`; a plan takes a few minutes, as
each module waits for the receiver to deliver, verify and fall idle.

```sh
cd conformance
EASYSSF_CONFORMANCE_TESTS=true go test -run Plan -timeout 60m -v .     # all four plans
EASYSSF_CONFORMANCE_TESTS=true go test -run TestCaepInterop10PushPlan -timeout 60m -v .
```

| Test | Plan | Variant | Suite configuration |
|---|---|---|---|
| `TestSSF10PushPlan` | `openid-ssf-receiver-test-plan` | `ssf_delivery_mode=push` | `suite-config/receiver-ssf1.0-push.json` |
| `TestSSF10PollPlan` | `openid-ssf-receiver-test-plan` | `ssf_delivery_mode=poll` | `suite-config/receiver-ssf1.0-poll.json` |
| `TestCaepInterop10PushPlan` | `openid-ssf-receiver-caep-test-plan` | `ssf_delivery_mode=push` | `suite-config/receiver-ssf1.0-caepiop1.0-push.json` |
| `TestCaepInterop10PollPlan` | `openid-ssf-receiver-caep-test-plan` | `ssf_delivery_mode=poll` | `suite-config/receiver-ssf1.0-caepiop1.0-poll.json` |

All plans use `ssf_auth_mode=dynamic` and `client_auth_type=client_secret_basic`. A test names its
`PlanDefinition`, `RunPlan` creates it in the suite and runs one subtest per module of the plan, so
the modules follow the suite version in use. `ExpectationForModule` maps a module to the scenario
the receiver plays (see [Scenarios](#scenarios)) and the status its run has to end with; a failed
module fails with the failures and warnings the suite logged, the receiver's log and the link to the
suite's log page.

### The suite

The suite is started with testcontainers-go (MongoDB, the suite and its nginx, like
`docker-compose-prebuilt.yml` of the suite's repository), so Docker is all that is needed. The suite
has to know its own URL before it starts, so nginx is bound to a fixed host port
(`https://localhost:18443`, where the suite's UI shows the plans while the tests run), and the suite
reaches the receiver on the Docker host as `host.testcontainers.internal` (through the port
forwarding sidecar of testcontainers-go).

| Environment variable | Default | |
|---|---|---|
| `CTS_SUITE_IMAGE` | `registry.gitlab.com/openid/conformance-suite@sha256:…` (`release-v5.3.5`, pinned by digest) | the suite image |
| `CTS_SUITE_NGINX_IMAGE` | `registry.gitlab.com/openid/conformance-suite/nginx@sha256:…` (`release-v5.3.5`, pinned by digest) | its nginx image |
| `CTS_SUITE_MONGODB_IMAGE` | `mongo@sha256:…` (`9.0.4`, pinned by digest; the suite itself runs 6.0.13 in production, older 8.x and 9.x releases do not start on current Ubuntu kernels) | its MongoDB image |
| `CTS_SUITE_PORT` | `18443` | host port of the Testcontainers-started suite |
| `CTS_RECEIVER_PORT` | `9444` | port of the receiver under test |
| `CTS_RECEIVER_PUSH_URL` | `https://host.testcontainers.internal:<receiver port>/ssf/push` | the push URL the receiver registers |

The images are the ones `settings.go` names, the last suite release pinned by digest, the same as
in the Java, .NET and Rust repositories: the single place to change them.

The receiver under test serves `https` with the certificate in `tls/` (issued by `test-ca.pem` for
`localhost`, `host.testcontainers.internal`, `host.docker.internal` and `127.0.0.1`); the suite only
accepts `https` push endpoints and does not check the certificate. The receiver trusts the suite's
self-signed certificate, read from the nginx container and pinned as such: it names its host in
the Common Name only, which Go does not match against the host name.

## Manual runs

Against a suite of your own, for example the [local
suite](https://gitlab.com/openid/conformance-suite/-/wikis/Developers/Build-&-Run) at
`https://localhost.emobix.co.uk:8443`:

1. Create a test plan in the suite from `suite-config/easyssf-receiver.json` (alias
   `easyssf-receiver-go-test`), with the authentication variant `dynamic` and client authentication
   `client_secret_basic`.
2. Save the suite's certificate so that the receiver trusts it:
   `./fetch-suite-certificate.sh` writes `certs/conformance-suite.pem`.
3. Start the receiver under test: `go run ./cmd/cts` (port 9443, `-listen` changes it). It takes
   its settings from `CTS_*` variables: `CTS_TRANSMITTER_ISSUER` (the test instance,
   `https://localhost.emobix.co.uk:8443/test/a/easyssf-receiver-go-test` by default),
   `CTS_DELIVERY` (`push` or `poll`), `CTS_PUSH_URL` (`https://localhost:9443/ssf/push`),
   `CTS_AUTH_MODE`, `CTS_CLIENT_ID`, `CTS_CLIENT_SECRET`, `CTS_CLIENT_AUTH`, `CTS_ACCESS_TOKEN`,
   `CTS_SUITE_CERTIFICATE`, `CTS_TRUST_ALL`, `CTS_TLS_CERTIFICATE` / `CTS_TLS_KEY` for a certificate
   of your own (mkcert), `CTS_RUN_IDLE_TIMEOUT`.
4. Start a test module in the suite; it waits for the receiver.
5. Start the run the module expects: `curl -sk -X POST https://localhost:9443/cts/runs/auto`. The
   receiver asks the suite which module waits and plays the scenario of that module against the
   module's test instance with the delivery method of its variant. With no waiting module it is a
   `404`, with several a `409` that lists them (`?issuer=<issuer>` picks one).
   `curl -sk https://localhost:9443/cts/suite/modules | jq` shows what runs in the suite.
   To choose the scenario yourself: `curl -sk -X POST 'https://localhost:9443/cts/runs?scenario=caep-interop'`,
   with `&issuer=…&delivery=poll` for another test instance or delivery method than configured.
6. Watch it: `curl -sk https://localhost:9443/cts/runs/current | jq`. The run logs every step and
   every SET, and ends by deleting the stream once no SET arrived for the idle timeout (30
   seconds, long enough for the pauses the tests make).

Starting a run stops the previous one; `POST /cts/runs/current/stop` ends a run early.
[`run-plan.sh`](run-plan.sh) does steps 4 to 6 for every module of a plan (it needs `curl` and
`jq`): `./run-plan.sh -c suite-config/receiver-ssf1.0-caepiop1.0-push.json` creates the plan and
runs it module by module, `./run-plan.sh -a 10 <plan id>` continues automatically.

### Scenarios

| Scenario | What the receiver does | Test modules |
|---|---|---|
| `caep-interop` (default) | create stream, check its issuer, read configuration and status, verify (rejecting a wrong state or stream and requesting again), accept events, delete | all modules of the CAEP interop plan; in the default plan everything except the three below |
| `create-delete` | create and delete only | `stream-create-delete` |
| `stream-management` | as `caep-interop`, plus update and replace the stream | `happypath` (default plan) |
| `status-update` | as `caep-interop`, plus pause and enable the stream after the verification | `stream-status-update` (default plan) |
| `remove-subject` | as `caep-interop`, plus remove the configured subject after the verification | `removed-subject-event` (default plan) |

The `stream-issuer-mismatch` module passes with any scenario: the receiver refuses the stream the
suite created with a foreign `iss`, deletes it and ends the run as `REFUSED_STREAM`. Which module
gets which scenario is defined in `ScenarioForModule`, used by `POST /cts/runs/auto` and by the
automated tests alike.

## Endpoints

| | |
|---|---|
| `POST /cts/runs/auto?issuer=…` | starts the run the test module waiting in the suite expects |
| `GET /cts/suite/modules?issuer=…` | the test modules running in the suite, with the scenario the receiver plays for each |
| `POST /cts/runs?scenario=…&issuer=…&delivery=…` | starts a run |
| `GET /cts/runs/current` | the current run: status, stream, log, received SETs |
| `POST /cts/runs/current/stop` | stops the current run and deletes its stream |
| `POST /ssf/push` | the push endpoint the suite delivers to; each run expects its own `Authorization` header, registered with the stream |
