//go:build delegrove_disposable_fixture

package main

import (
	"crypto/rsa"
	"net"
	"net/url"
	"os"

	"github.com/nlstn/delegrove/backend/internal/artifact"
)

type processorFactory func(*artifact.PublicationStore, map[int64]*rsa.PrivateKey) (*artifact.PublicationProcessor, error)

func providerFactories(c config) (*artifact.GitHubMaterializer, processorFactory, error) {
	// The separate compiled test binary cannot fall back to the official
	// provider, nor bind a non-loopback listener or vault endpoint.
	origin := os.Getenv("DELEGROVE_PUBLICATION_FIXTURE_ORIGIN")
	host, _, _ := net.SplitHostPort(c.Address)
	vault, e := url.Parse(c.VaultOrigin)
	if e != nil || !privateOrigin(origin) || !net.ParseIP(host).IsLoopback() || !net.ParseIP(vault.Hostname()).IsLoopback() {
		return nil, nil, invalid
	}
	u, e := url.Parse(origin)
	if e != nil || !net.ParseIP(u.Hostname()).IsLoopback() {
		return nil, nil, invalid
	}
	certs, e := readCAs(os.Getenv("DELEGROVE_PUBLICATION_FIXTURE_CA_FILE"))
	if e != nil {
		return nil, nil, invalid
	}
	roots := caPool(certs)
	github := artifact.NewGitHubFixtureMaterializer(origin, roots)
	if github == nil {
		return nil, nil, invalid
	}
	factory := func(store *artifact.PublicationStore, keys map[int64]*rsa.PrivateKey) (*artifact.PublicationProcessor, error) {
		return artifact.NewPublicationFixtureProcessor(store, keys, origin, roots)
	}
	return github, factory, nil
}
