//go:build !delegrove_disposable_fixture

package main

import (
	"crypto/rsa"
	"os"

	"github.com/nlstn/delegrove/backend/internal/artifact"
)

type processorFactory func(*artifact.PublicationStore, map[int64]*rsa.PrivateKey) (*artifact.PublicationProcessor, error)

func providerFactories(_ config) (*artifact.GitHubMaterializer, processorFactory, error) {
	// A normal executable never accepts an alternate provider origin or
	// trust root. Fail closed if disposable harness variables are present.
	if os.Getenv("DELEGROVE_PUBLICATION_FIXTURE_ORIGIN") != "" || os.Getenv("DELEGROVE_PUBLICATION_FIXTURE_CA_FILE") != "" {
		return nil, nil, invalid
	}
	return artifact.NewGitHubMaterializer(), artifact.NewPublicationProcessor, nil
}
