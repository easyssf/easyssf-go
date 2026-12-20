package conformance

import (
	"os"
	"strconv"
	"strings"
)

// The suite images and ports, taken from environment variables (CTS_SUITE_IMAGE, ...). The
// images are the suite release easyssf is tested with, release-v5.3.5 of 2026-11-24, pinned by
// the digest of its multi-platform image. Its SSF receiver tests are those of release-v5.3.2, the
// first release with the fix of the poll race of release-v5.3.1; not older than that. The single
// place to change them.
const (
	// DefaultSuiteImage is the conformance suite image.
	DefaultSuiteImage = "registry.gitlab.com/openid/conformance-suite@sha256:576ad9d6ea4230a6d58623a03c17c74e2ae1438cceec252f8721daa53a705961"
	// DefaultSuiteNginxImage is its nginx image.
	DefaultSuiteNginxImage = "registry.gitlab.com/openid/conformance-suite/nginx@sha256:fd5ae05bf2a8f246f600b16a198dd670051bbad44f0b59d903da6e294e02707d"
	// DefaultSuiteMongoDBImage is its MongoDB image. The suite's own compose file runs MongoDB
	// 6.0.13, as the suite does in production; for the tests a current release, with far fewer
	// known vulnerabilities, works just as well: mongo:9.0.4, pinned by digest. Not older:
	// MongoDB 8.0 and newer refuse to start on a Linux kernel from 6.19 up to 7.0.13 (a tcmalloc
	// incompatibility, SERVER-121912), and before 9.0.4 they took Ubuntu's 7.0 kernels, the ones
	// of GitHub's runners since October 2026, for 7.0.0 (SERVER-131779).
	DefaultSuiteMongoDBImage = "mongo@sha256:dc28ed5a9d0fc616903c3f463bb1e53b92b49f441721b91926e87d90bf957ce8"
	// DefaultSuitePort is the host port the suite listens on. Fixed, as the suite has to know
	// its own URL before it starts.
	DefaultSuitePort = 18443
	// DefaultReceiverPort is the port the receiver under test listens on. Fixed, as the suite
	// reaches it by its push URL.
	DefaultReceiverPort = 9444
)

// Settings say how the conformance tests start the suite and expose the system under test.
type Settings struct {
	SuiteImage        string
	SuiteNginxImage   string
	SuiteMongoDBImage string
	SuitePort         int
	ReceiverPort      int
	// ReceiverPushURL is the push URL the suite is to deliver to, when the default of
	// https://<host as seen from the suite>:<receiver port>/ssf/push does not fit.
	ReceiverPushURL string
}

// SettingsFromEnvironment are the settings from CTS_SUITE_IMAGE, CTS_SUITE_NGINX_IMAGE,
// CTS_SUITE_MONGODB_IMAGE, CTS_SUITE_PORT, CTS_RECEIVER_PORT and CTS_RECEIVER_PUSH_URL, with the
// defaults for what is not set.
func SettingsFromEnvironment() Settings {
	return Settings{
		SuiteImage:        env("CTS_SUITE_IMAGE", DefaultSuiteImage),
		SuiteNginxImage:   env("CTS_SUITE_NGINX_IMAGE", DefaultSuiteNginxImage),
		SuiteMongoDBImage: env("CTS_SUITE_MONGODB_IMAGE", DefaultSuiteMongoDBImage),
		SuitePort:         envInt("CTS_SUITE_PORT", DefaultSuitePort),
		ReceiverPort:      envInt("CTS_RECEIVER_PORT", DefaultReceiverPort),
		ReceiverPushURL:   env("CTS_RECEIVER_PUSH_URL", ""),
	}
}

func env(name, fallback string) string {
	if value := strings.TrimSpace(os.Getenv(name)); value != "" {
		return value
	}
	return fallback
}

func envInt(name string, fallback int) int {
	if value, err := strconv.Atoi(env(name, "")); err == nil && value > 0 {
		return value
	}
	return fallback
}
