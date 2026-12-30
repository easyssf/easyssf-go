package conformance_test

// The four transmitter plans of the conformance suite against the transmitter under test,
// served over https on the port of the system under test; the Ssf10Push/Poll and
// CaepInterop10Push/Poll SpringTransmitterConformanceTests of the Java library. Skipped unless
// EASYSSF_CONFORMANCE_TESTS=true: a plan takes minutes and needs Docker.

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"testing"
	"time"

	"github.com/easyssf/easyssf-go/conformance"
)

// transmitterUnderTest starts the suite (once per process) and the transmitter under test on
// the port of the system under test, where the suite reaches it; the suite accepts any
// certificate.
func transmitterUnderTest(t *testing.T) (*conformance.Suite, *conformance.TransmitterUnderTest) {
	t.Helper()
	if os.Getenv(conformanceTests) != "true" {
		t.Skipf("Set %s=true to run the conformance suite in Docker (minutes per plan)", conformanceTests)
	}
	log := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))
	suite, err := conformance.SharedSuite(context.Background(), log)
	if err != nil {
		t.Fatal(err)
	}
	underTest, err := conformance.NewTransmitterUnderTest(conformance.TransmitterIssuer(suite), suite.HTTPClient(), log)
	if err != nil {
		t.Fatal(err)
	}
	tlsConfig, err := conformance.ReceiverTLSConfig()
	if err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp", fmt.Sprintf(":%d", suite.Settings().ReceiverPort))
	if err != nil {
		t.Fatal(err)
	}
	server := &http.Server{Handler: underTest, TLSConfig: tlsConfig, ReadHeaderTimeout: 10 * time.Second}
	go func() { _ = server.ServeTLS(listener, "", "") }()
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		underTest.Stop(ctx)
		_ = server.Shutdown(ctx)
	})
	return suite, underTest
}

func TestTransmitterSSF10PollPlan(t *testing.T) {
	suite, underTest := transmitterUnderTest(t)
	conformance.RunTransmitterPlan(t, suite, conformance.TransmitterSSF10Poll, underTest)
}

func TestTransmitterSSF10PushPlan(t *testing.T) {
	suite, underTest := transmitterUnderTest(t)
	conformance.RunTransmitterPlan(t, suite, conformance.TransmitterSSF10Push, underTest)
}

func TestTransmitterCaepInterop10PollPlan(t *testing.T) {
	suite, underTest := transmitterUnderTest(t)
	conformance.RunTransmitterPlan(t, suite, conformance.TransmitterCaepInterop10Poll, underTest)
}

func TestTransmitterCaepInterop10PushPlan(t *testing.T) {
	suite, underTest := transmitterUnderTest(t)
	conformance.RunTransmitterPlan(t, suite, conformance.TransmitterCaepInterop10Push, underTest)
}
