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
