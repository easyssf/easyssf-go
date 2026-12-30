package main

import (
	"testing"

	"github.com/easyssf/easyssf-go/ssf/eventtypes"
)

func TestConfigurationOfTheExampleIsOneTheTransmitterTakes(t *testing.T) {
	t.Setenv("BASE_URL", "https://idp.example")
	t.Setenv("RECEIVER_TOKEN", "")
	config, err := transmitterConfig()
	if err != nil {
		t.Fatal(err)
	}
	if err := config.Validate(); err != nil {
		t.Fatal(err)
	}
	// the environment where it says something, and what the file says where it does not
	if config.Issuer != "https://idp.example" || config.Receivers["demo"].AccessToken != "demo-token" || config.Outbox.MaxAttempts != 4 ||
		len(config.Outbox.Backoff) != 3 || config.InsecurePushEndpointURLs[0] != "http://*" {
		t.Fatalf("%+v", config)
	}
	settings, err := config.Settings()
	if err != nil || len(settings.EventsSupported) != 2 || settings.EventsSupported[0] != eventtypes.CaepSessionRevoked {
		t.Fatalf("%v %v", settings.EventsSupported, err)
	}
	// and the defaults for what neither names
	if config.MaxPollEvents != 100 || !config.SubjectManagementEnabled {
		t.Fatalf("%+v", config)
	}
}
