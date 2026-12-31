//go:build delegrove_disposable_fixture

package artifact

import (
	"crypto/rsa"
	"crypto/x509"
	"net"
	"net/url"
)

// NewPublicationFixtureProcessor is available only in the explicitly
// tagged test executable. It cannot reach a real provider hostname.
func NewPublicationFixtureProcessor(store *PublicationStore, keys map[int64]*rsa.PrivateKey, origin string, roots *x509.CertPool) (*PublicationProcessor, error) {
	u, e := url.Parse(origin)
	if e != nil || roots == nil || net.ParseIP(u.Hostname()) == nil || !net.ParseIP(u.Hostname()).IsLoopback() {
		return nil, ErrArtifactUnavailable
	}
	provider := newPublicationGitHub(origin, roots)
	out, e := newPublicationProcessor(store, provider, keys)
	if e != nil {
		provider.Close()
		return nil, e
	}
	return out, nil
}
