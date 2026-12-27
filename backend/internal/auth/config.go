package auth

import (
	"fmt"
	"net/mail"
	"net/url"
	"strings"
)

// Config describes one trusted identity provider and the browser-facing origin.
type Config struct {
	Issuer        string
	ClientID      string
	ClientSecret  string
	Origin        string
	AllowEmails   string
	GroupMappings string
}

func (c Config) validate() (map[string]bool, error) {
	issuer, err := httpsURL(c.Issuer)
	if err != nil || issuer.RawQuery != "" {
		return nil, fmt.Errorf("OIDC_ISSUER_URL must be an HTTPS issuer URL without a query")
	}
	if strings.TrimSpace(c.ClientID) == "" || strings.TrimSpace(c.ClientSecret) == "" {
		return nil, fmt.Errorf("OIDC_CLIENT_ID and OIDC_CLIENT_SECRET are required")
	}
	origin, err := httpsURL(c.Origin)
	if err != nil || c.Origin != "https://"+origin.Host {
		return nil, fmt.Errorf("PUBLIC_ORIGIN must be an HTTPS origin without a trailing slash or path")
	}
	allowed := make(map[string]bool)
	for _, entry := range strings.Split(c.AllowEmails, ",") {
		email := strings.ToLower(strings.TrimSpace(entry))
		addr, err := mail.ParseAddress(email)
		if err != nil || addr.Address != email || !strings.Contains(email, "@") {
			return nil, fmt.Errorf("OIDC_ALLOWED_EMAILS must contain a comma-separated list of email addresses")
		}
		allowed[email] = true
	}
	return allowed, nil
}

func httpsURL(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil ||
		strings.Contains(raw, "#") || u.ForceQuery {
		return nil, fmt.Errorf("expected an HTTPS URL")
	}
	return u, nil
}
