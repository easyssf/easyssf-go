package ssf

import (
	"net/netip"
	"net/url"
	"strings"
)

// IsLoopback reports whether the host of the URL is a loopback address: localhost and names
// under it (RFC 6761, section 6.3), an IPv4 address in 127.0.0.0/8 (RFC 1122, section 3.2.1.3)
// or the IPv6 loopback address ::1, also as the IPv4-mapped ::ffff:127.0.0.1. A host name that
// merely starts with "127." (127.attacker.example) is not, nor is a shorthand such as 127.1:
// that is a host name resolved by DNS, which goes wherever its owner points it. Nothing is
// looked up. What both sides of SSF ask of a URL: a receiver accepts an http issuer of a
// transmitter on a loopback address, and a transmitter may have one.
func IsLoopback(u *url.URL) bool {
	if u == nil {
		return false
	}
	host := strings.ToLower(u.Hostname())
	if host == "localhost" || strings.HasSuffix(host, ".localhost") {
		return true
	}
	ip, err := netip.ParseAddr(host)
	return err == nil && ip.Unmap().IsLoopback()
}

// URLMember returns the member with the given name as a URL if it is a non-empty string that
// parses as one, nil otherwise.
func URLMember(object Claims, name string) *url.URL {
	value := StringMember(object, name)
	if value == "" {
		return nil
	}
	u, err := url.Parse(value)
	if err != nil {
		return nil
	}
	return u
}

// URLForMessage is a URL as a message or a log may have it: scheme, host, port and path, and
// whether something was left out. A query may hold a secret, a transmitter that puts a token
// into the URL of its poll endpoint for instance, and so may the user information; a message
// ends up in logs, in the health of an application and in what an error handler shows
// (SsfUris.forMessage in Java). u may be nil.
func URLForMessage(u *url.URL) string {
	if u == nil {
		return "null"
	}
	if u.Host == "" {
		// not a URL with a host: only what says of what kind it is
		if u.Scheme != "" {
			return u.Scheme + ":(left out)"
		}
		return "(left out)"
	}
	shown := u.Host + u.EscapedPath()
	if u.Scheme != "" {
		shown = u.Scheme + "://" + shown
	}
	if u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.RawFragment != "" || u.User != nil {
		return shown + " (the rest of the URL is left out)"
	}
	return shown
}

// TextForMessage is URLForMessage for text that is a URL, is meant to be one, or is something
// else: a value of a configuration that is refused for not being a URL, or the name of a
// transmitter under which the same thing is kept as under a URL. Text that has nothing of a URL
// is returned as it is.
func TextForMessage(text string) string {
	if u, err := url.Parse(text); err == nil && u.Host != "" {
		return URLForMessage(u)
	}
	// not a URL: what is before its query is shown
	shown, _, cut := cutAtAny(text, "?#")
	if strings.Contains(shown, "@") {
		// user information, wherever a URL that cannot be parsed has it
		return "(left out)"
	}
	if cut {
		return shown + " (the rest of the URL is left out)"
	}
	return shown
}

func cutAtAny(text, characters string) (before, after string, found bool) {
	if at := strings.IndexAny(text, characters); at >= 0 {
		return text[:at], text[at+1:], true
	}
	return text, "", false
}

// HasUserInfo reports whether the URL has user information, a name and maybe a password before
// its host. Nothing of SSF logs in with a password in a URL: an issuer names a transmitter or an
// authorization server, a push is authorized with the authorization_header of the stream (SSF
// 1.0, section 6.1.1), a poll and the stream management with an access token. RFC 9110, section
// 4.2.4 deprecates it, and a password in a URL ends up wherever the URL does. u may be nil.
func HasUserInfo(u *url.URL) bool { return u != nil && u.User != nil }
