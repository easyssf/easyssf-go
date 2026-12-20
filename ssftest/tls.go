package ssftest

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"time"
)

// TLSIdentity is a key with a self-signed certificate, for tests of mutual TLS: the identity of a
// transmitter that serves over TLS (TestTransmitter.StartTLS) or of a receiver that authenticates
// with its certificate (RFC 8705). The counterpart of TestTlsIdentity of easyssf-test.
type TLSIdentity struct {
	// Certificate is the self-signed certificate.
	Certificate *x509.Certificate
	// Key is its private key.
	Key *ecdsa.PrivateKey
}

// NewTLSIdentity makes a key and a self-signed certificate with the given common name, valid for
// the given host names, for a day.
func NewTLSIdentity(commonName string, hosts ...string) *TLSIdentity {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		panic(err)
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 62))
	if err != nil {
		panic(err)
	}
	template := &x509.Certificate{
		SerialNumber: serial, Subject: pkix.Name{CommonName: commonName}, DNSNames: hosts,
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true, IsCA: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		panic(err)
	}
	certificate, err := x509.ParseCertificate(der)
	if err != nil {
		panic(err)
	}
	return &TLSIdentity{Certificate: certificate, Key: key}
}

// TLSCertificate is the certificate with its key, for a tls.Config.
func (i *TLSIdentity) TLSCertificate() tls.Certificate {
	return tls.Certificate{Certificate: [][]byte{i.Certificate.Raw}, PrivateKey: i.Key, Leaf: i.Certificate}
}

func pool(identities ...*TLSIdentity) *x509.CertPool {
	certificates := x509.NewCertPool()
	for _, identity := range identities {
		certificates.AddCert(identity.Certificate)
	}
	return certificates
}

// TLSServer serves a TestTransmitter over TLS on a loopback port, see TestTransmitter.StartTLS.
type TLSServer struct {
	transmitter *TestTransmitter
	identity    *TLSIdentity
	server      *httptest.Server
}

// StartTLS serves the transmitter over TLS on a loopback port, for tests of mutual TLS, which the
// in-process Client cannot do: there is no handshake. The issuer stays the one of the
// transmitter; TLSServer.Client hands out clients that reach the port under it, so server has to
// be valid for the host of the issuer, NewTLSIdentity("transmitter", transmitter.Host()).
//
// The server asks every client for a certificate without requiring one: a client without
// certificate is refused where one is needed, at the token endpoint once
// RequireClientCertificate was called, and a client with a certificate that is not one of
// trustedClients fails the handshake. Close the server when the test is done.
func (t *TestTransmitter) StartTLS(server *TLSIdentity, trustedClients ...*TLSIdentity) *TLSServer {
	s := &TLSServer{transmitter: t, identity: server, server: httptest.NewUnstartedServer(t)}
	s.server.TLS = &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{server.TLSCertificate()},
		ClientAuth:   tls.VerifyClientCertIfGiven,
		ClientCAs:    pool(trustedClients...),
	}
	s.server.StartTLS()
	return s
}

// Client is an *http.Client that reaches the transmitter over TLS under its issuer, trusts the
// certificate of the server and presents the certificate of identity; none if nil. Every other
// host is refused, as with the in-process client.
func (s *TLSServer) Client(identity *TLSIdentity) *http.Client {
	config := &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: pool(s.identity)}
	if identity != nil {
		config.Certificates = []tls.Certificate{identity.TLSCertificate()}
	}
	address := s.server.Listener.Addr().String()
	host := s.transmitter.Host()
	return &http.Client{Transport: &http.Transport{
		TLSClientConfig: config,
		DialContext: func(ctx context.Context, network, requested string) (net.Conn, error) {
			if name, _, err := net.SplitHostPort(requested); err != nil || name != host {
				return nil, &net.AddrError{Err: "ssftest: no route, the test transmitter is " + host, Addr: requested}
			}
			return (&net.Dialer{}).DialContext(ctx, network, address)
		},
	}}
}

// Close stops the server.
func (s *TLSServer) Close() { s.server.Close() }
