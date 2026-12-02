package redirecturi

import (
	"net"
	"net/url"
	"strings"
)

// NeedsUserInteraction reports whether a code for this redirect URI must
// follow an explicit decision on the consent screen, and never be issued
// silently -- neither because the client is trusted nor because the user
// consented before.
//
// That is every redirect except https to a real host. A private-use URI scheme
// (footstrike://, com.example.app:/) can be registered by any app on the
// device, and a loopback address can be listened on by any local program, so
// a request naming such a redirect may come from an app impersonating the
// client. If identity answered it silently, the impersonator would receive
// the code -- and with its own PKCE verifier, the tokens -- without the user
// doing anything (RFC 8252 section 8.6: "the authorization server SHOULD NOT
// process authorization requests automatically without user consent or
// interaction" when the client's identity cannot be assured). With the
// consent screen in between, the user sees which app is asking. An https
// redirect to a host only the client's operator controls carries no such risk.
func NeedsUserInteraction(uri string) bool {
	u, err := url.Parse(uri)
	if err != nil || !strings.EqualFold(u.Scheme, "https") {
		return true
	}
	host := strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
	if host == "" || host == "localhost" || strings.HasSuffix(host, ".localhost") {
		return true
	}
	if ip := net.ParseIP(host); ip != nil {
		return ip.IsLoopback() || ip.IsUnspecified()
	}
	return looksNumeric(host)
}
