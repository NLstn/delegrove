//go:build delegrove_disposable_fixture

package main

import "testing"

func TestTaggedPublicationBinaryNeverFallsBackToRealProvider(t *testing.T) {
	t.Setenv("DELEGROVE_PUBLICATION_FIXTURE_ORIGIN", "")
	t.Setenv("DELEGROVE_PUBLICATION_FIXTURE_CA_FILE", "")
	c := config{Address: "127.0.0.1:9444", VaultOrigin: "https://127.0.0.1:8200"}
	if g, _, e := providerFactories(c); e == nil {
		g.Close()
		t.Fatal("tagged fixture binary fell back to real provider")
	}
	t.Setenv("DELEGROVE_PUBLICATION_FIXTURE_ORIGIN", "https://api.github.com:443")
	if g, _, e := providerFactories(c); e == nil {
		g.Close()
		t.Fatal("tagged fixture binary allowed public provider")
	}
	t.Setenv("DELEGROVE_PUBLICATION_FIXTURE_ORIGIN", "https://192.168.10.1:443")
	if g, _, e := providerFactories(c); e == nil {
		g.Close()
		t.Fatal("tagged fixture binary allowed nonloopback provider")
	}
}
