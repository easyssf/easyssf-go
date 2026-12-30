# Examples

An application that is an SSF transmitter and nothing else; an application with a transmitter
for each of its tenants; and an application that is a receiver and a transmitter, which passes
on what it hears to the services behind it. They are the Go port of the
[Spring Boot examples](https://github.com/easyssf/easyssf/tree/main/easyssf-transmitter-spring-boot-examples)
of the Java transmitter. No Docker, no Keycloak: Go programs on one machine. Not published:
they live in the main module for `go run`, nothing imports them.

| | Port | |
|---|---|---|
| [`example-transmitter/`](example-transmitter) | 9003 | The place to start: `transmitter.NewFromConfig` with a configuration, one receiver and a database. Stands on its own, see [Just a transmitter](#just-a-transmitter). |
| [`example-multi-tenant-transmitter/`](example-multi-tenant-transmitter) | 9002 | One application, a transmitter for each tenant, added and removed while it runs. Stands on its own, see [Several tenants](#several-tenants). |
| [`example-relay/`](example-relay) | 9004 | A receiver and a transmitter in one: it hears from `example-transmitter` and tells the services behind it. See [Receiver and transmitter in one](#receiver-and-transmitter-in-one). |

Not ported: `example-authorization-server` and `example-oauth2-client` of the Java examples.
They show a Spring Authorization Server that is a transmitter for its own clients, and Go has
no authorization server to put in its place; a transmitter whose receivers are clients of
*another* authorization server is configuration, see
[Receivers with OAuth 2.0 access tokens](../README.md#receivers-with-oauth-20-access-tokens).

## Just a transmitter

`example-transmitter` is what `transmitter.NewFromConfig` makes of a configuration: an issuer,
the events it supports and one receiver under `easyssf.transmitter` in
[`config.json`](example-transmitter/config.json), and two routes in
[`main.go`](example-transmitter/main.go), which stand for whatever in an application knows that
something happened to a user and calls `Transmitter.Publish`. Streams and SETs that were not
delivered are kept in a SQLite file in the temporary directory, with the stores of
`transmitter/sqlstore`.

```sh
go run ./transmitter-examples/example-transmitter
```

A receiver finds the transmitter, creates a stream it will poll, and fetches what happens:

```sh
T=http://localhost:9003
curl -s $T/.well-known/ssf-configuration | jq '{issuer, configuration_endpoint, delivery_methods_supported}'

# the receiver "demo" of the configuration, with its token
STREAM=$(curl -s -X POST $T/streams -H 'Authorization: Bearer demo-token' -H 'Content-Type: application/json' \
  -d '{"delivery":{"method":"urn:ietf:rfc:8936"},"events_requested":["https://schemas.openid.net/secevent/caep/event-type/session-revoked"]}')
POLL=$(echo "$STREAM" | jq -r .delivery.endpoint_url)

# something happens to a user
curl -s -X POST $T/users/alice/revoke-sessions | jq

# the receiver fetches the SET and looks into it
SETS=$(curl -s -X POST "$POLL" -H 'Authorization: Bearer demo-token' -H 'Content-Type: application/json' -d '{}')
echo "$SETS" | jq -r '.sets[]' | cut -d. -f2 \
  | jq -R 'gsub("-";"+") | gsub("_";"/") | (. + "==="[0:((4 - (length % 4)) % 4)]) | @base64d | fromjson'

# and acknowledges it
JTI=$(echo "$SETS" | jq -r '.sets | keys[0]')
curl -s -X POST "$POLL" -H 'Authorization: Bearer demo-token' -H 'Content-Type: application/json' \
  -d "{\"ack\":[\"$JTI\"]}" | jq

# what the outbox holds
curl -s $T/health | jq
```

Stop the application and start it again: the stream is still there
(`curl -s $T/streams -H 'Authorization: Bearer demo-token' | jq`), and so is a SET that was not
fetched yet; `-db ""` keeps everything in memory instead. For a stream that is pushed to, give
`delivery` the method `urn:ietf:rfc:8935` and an `endpoint_url`. A transmitter pushes over https
only; this example lets it push to any `http` URL (`insecure-push-endpoint-urls: http://*`),
which is for trying things out. A push that failed is tried again after 2 s, 10 s and a minute,
as `outbox` says. The key is generated when the application starts, with a warning: a
transmitter that is to keep its key names it with `signing.jwk-location` or
`signing.jwk-set-location`.

The configuration is JSON because the standard library reads it; `transmitter.Config` has the
tags for YAML and for viper and koanf as well. `${NAME:default}` in the file is the example's
own, a few lines in `main.go`.

## Several tenants

`example-multi-tenant-transmitter` is one application whose tenants are each a transmitter: an
issuer below a path of its own, a signing key of its own, receivers of its own. The tenants are
no configuration. They are kept in the
[`TenantDirectory`](example-multi-tenant-transmitter/tenants.go), which is the two things
`transmitter.NewEndpoints` asks with the issuer of a request:

- `transmitter.Resolver`: which transmitter is that? A tenant is served from the moment it is
  in the directory, and no longer when it is gone. No route is added for it.
- `transmitter.ReceiverAuthenticator`: which receiver **of that tenant** is calling? The token
  of a receiver of one tenant is no token at another.

The transmitters share their stores, their outbox and their pusher; each of these is asked with
the issuer, so the tenants do not meet in them.

```sh
go run ./transmitter-examples/example-multi-tenant-transmitter
```

It starts with the tenants `acme` and `globex`, whose receivers have the tokens `acme-token` and
`globex-token`.

```sh
B=localhost:9002

# every tenant is a transmitter of its own
curl -s $B/.well-known/ssf-configuration/tenants/acme | jq '{issuer, jwks_uri, configuration_endpoint}'
curl -s $B/.well-known/ssf-configuration/tenants/globex | jq .issuer

# the receiver of acme creates its stream; at globex its token is refused
STREAM=$(curl -s $B/tenants/acme/streams -H 'Authorization: Bearer acme-token' \
    -H 'Content-Type: application/json' -d '{"delivery":{"method":"urn:ietf:rfc:8936"}}' | jq -r .stream_id)
curl -s -o /dev/null -w '%{http_code}\n' $B/tenants/globex/streams -H 'Authorization: Bearer acme-token'   # 401

# something happens to a user of acme: the receivers of acme learn of it, signed with the key of acme
curl -s -X POST $B/admin/tenants/acme/users/alice/revoke-sessions | jq .
curl -s $B/tenants/acme/poll/$STREAM -H 'Authorization: Bearer acme-token' \
    -H 'Content-Type: application/json' -d '{}' \
    | jq '.sets[] | split(".")[1] | gsub("-";"+") | gsub("_";"/") | (. + "==="[0:((4 - (length % 4)) % 4)]) | @base64d | fromjson'

# a tenant is added while the application runs, and is a transmitter at once
curl -s -X POST $B/admin/tenants/initech | jq .          # shows the token of its receiver, once
curl -s $B/.well-known/ssf-configuration/tenants/initech | jq .issuer

# and removed: its streams go with it, its endpoints are gone
curl -s -X DELETE $B/admin/tenants/initech
curl -s -o /dev/null -w '%{http_code}\n' $B/.well-known/ssf-configuration/tenants/initech           # 404
```

`/admin/tenants` is open to everybody and the first two tokens can be guessed, because this is
a demo. An application would keep the tenants in a database, look them up there in `Resolve`
(and cache them, it is called for every request), and authenticate the receivers of a tenant
with what that tenant has for them, OAuth 2.0 clients for example.

## Receiver and transmitter in one

`example-relay` is an application between a transmitter and the services behind it. Towards the
transmitter it is a receiver with one stream there; towards its services it is a transmitter
with an issuer of its own, and they are its receivers:

```
 example-transmitter ── SETs, pushed ──▶ example-relay ── SETs, pushed or polled ──▶ services
    iss: :9003                      receiver and transmitter     iss: :9004
```

That is for services the first transmitter does not know, cannot reach, or is not to be asked
for a stream each: the application has the one stream there, and decides what the services
behind it hear. Each half has its configuration in [`main.go`](example-relay/main.go), a
`receiver.Config` for upstream and a `transmitter.Config` for downstream, and the one piece of
SSF code is `relay`, a `receiver.Handler` that publishes every event of a verified SET again:

```go
sets, err := tx.PublishWith(ctx, event, subject.Raw(), transmitter.Publication{IdempotencyKey: received.IdempotencyKey()})
```

A service gets a new SET: issued and signed by the application, with a `jti` of its own, about
the subject the first transmitter named. An application whose services know users in another
way maps the subject in the handler.

```sh
go run ./transmitter-examples/example-transmitter     # upstream
go run ./transmitter-examples/example-relay           # second terminal: "Created SSF stream …"
```

A service behind the application, played with `curl`, creates a stream at the application and
polls it:

```sh
R=http://localhost:9004
STREAM=$(curl -s -X POST $R/streams -H 'Authorization: Bearer example-resource-server-token' -H 'Content-Type: application/json' \
  -d '{"delivery":{"method":"urn:ietf:rfc:8936"},"events_requested":["https://schemas.openid.net/secevent/caep/event-type/session-revoked"]}')
POLL=$(echo "$STREAM" | jq -r .delivery.endpoint_url)

# something happens upstream
curl -s -X POST http://localhost:9003/users/alice/revoke-sessions | jq
```

```
relay   Received SET e5f9e2f4-… delivery=push events=[CaepSessionRevoked]
relay   An event is passed on event=CaepSessionRevoked received=e5f9e2f4-… sets=[eea1893a…]
```

```sh
curl -s -X POST "$POLL" -H 'Authorization: Bearer example-resource-server-token' -H 'Content-Type: application/json' -d '{}' \
  | jq -r '.sets[]' | cut -d. -f2 | jq -R 'gsub("-";"+") | gsub("_";"/") | (. + "==="[0:((4 - (length % 4)) % 4)]) | @base64d | fromjson'
```

The SET has `"iss": "http://localhost:9004"` and the `sub_id` of the transmitter upstream. A
service that is a Go application is a receiver with `receiver.New` and
`transmitter-issuer: http://localhost:9004`, like the resource server of
[the receiver examples](../receiver-examples).

Where the Java example logs users in and ends their sessions as well, this one only passes
events on: the login of a user is what [`receiver-examples/oidc-client`](../receiver-examples/oidc-client)
shows. `UPSTREAM_ISSUER` and `UPSTREAM_TOKEN` put it behind another transmitter that knows it
by a token.

What to know before copying it:

- **A SET that is delivered twice is passed on once.** A handler is called again when another
  handler failed for the SET. The relay publishes under the idempotency key of the SET it
  received, so the transmitter makes the same SET of it both times, with the same `jti`, and a
  service gets it once.
- **The event is passed on when the SET is handled, and kept in memory.** The example has no
  database: with the stores of `receiver/sqlstore` and `transmitter/sqlstore`, the outbox of the
  transmitter survives a restart.
- **Trust moves.** A service believes the application, not the first transmitter: the
  application can say anything about anybody. That is the point of putting it there, and the
  reason to give each service a token of its own.

## Without TLS

All applications use `http://localhost`. SSF requires https; easyssf makes the one exception a
developer needs: a transmitter whose issuer is an `http` URL of a loopback address, and a
receiver that accepts such a transmitter (`allow-insecure-http`). A transmitter still pushes
over https only: the examples name the `http` URLs they push to with
`insecure-push-endpoint-urls`. For anything but `localhost` all of this needs https.
