//go:build !delegrove_disposable_fixture

package main

import "testing"

func TestNormalPublicationBinaryRefusesFixtureProvider(t *testing.T) {
	t.Setenv("DELEGROVE_PUBLICATION_FIXTURE_ORIGIN", "https://127.0.0.1:12345")
	if g, _, e := providerFactories(config{}); e == nil {
		g.Close()
		t.Fatal("normal binary accepted alternate provider origin")
	}
	t.Setenv("DELEGROVE_PUBLICATION_FIXTURE_ORIGIN", "")
	t.Setenv("DELEGROVE_PUBLICATION_FIXTURE_CA_FILE", "/untrusted/fixture.pem")
	if g, _, e := providerFactories(config{}); e == nil {
		g.Close()
		t.Fatal("normal binary accepted alternate trust root")
	}
	t.Setenv("DELEGROVE_PUBLICATION_FIXTURE_CA_FILE", "")
	g, f, e := providerFactories(config{})
	if e != nil || g == nil || f == nil {
		t.Fatal("fixed official configuration rejected", e)
	}
	g.Close()
}
