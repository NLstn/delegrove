package broker

import (
	"bytes"
	"encoding/base64"
	"strings"
	"testing"
)

func TestIssuedInteractiveCapabilityRequiresCanonical256BitFormat(t *testing.T) {
	valid := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32))
	if !validIssuedInteractiveCapability(valid) {
		t.Fatal("valid capability rejected")
	}
	for _, value := range []string{"", valid[:42], valid + "=", valid[:42] + "?", strings.Repeat("A", 42) + "B", valid[:21] + "\n" + valid[22:], base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{7}, 31))} {
		if validIssuedInteractiveCapability(value) {
			t.Fatal("malformed or noncanonical capability accepted")
		}
	}
}
