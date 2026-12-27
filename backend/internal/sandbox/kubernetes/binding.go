package kubernetes

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"sort"

	"github.com/google/uuid"
)

// InstallationBinding identifies a specific sandbox namespace incarnation,
// explicitly trusted TLS CA set and exact operator policy. The API endpoint
// may differ inside/outside the cluster; the underlying authenticated CA and
// namespace UID must not. This is an identity hash, NOT an attestation of
// runtime/network enforcement. A verified installation must separately run
// the actual resource and network probes.
func InstallationBinding(p Policy, namespaceUID string, caPEM []byte) (string, error) {
	if err := p.Validate(); err != nil {
		return "", err
	}
	if id, err := uuid.Parse(namespaceUID); err != nil || id == uuid.Nil || id.String() != namespaceUID {
		return "", fmt.Errorf("canonical namespace UID required")
	}
	if len(caPEM) == 0 || len(caPEM) > 1024*1024 {
		return "", fmt.Errorf("explicit bounded Kubernetes CA bundle required")
	}
	certs := map[string]bool{}
	for rest := bytes.TrimSpace(caPEM); len(rest) > 0; {
		// pem.Decode can otherwise silently skip arbitrary leading material.
		if !bytes.HasPrefix(rest, []byte("-----BEGIN CERTIFICATE-----")) {
			return "", fmt.Errorf("unexpected CA bundle contents")
		}
		block, remaining := pem.Decode(rest)
		if block == nil || block.Type != "CERTIFICATE" || len(block.Headers) != 0 {
			return "", fmt.Errorf("invalid CA bundle")
		}
		c, err := x509.ParseCertificate(block.Bytes)
		if err != nil || !c.IsCA {
			return "", fmt.Errorf("invalid Kubernetes CA certificate")
		}
		hash := sha256.Sum256(c.Raw)
		certs[hex.EncodeToString(hash[:])] = true
		rest = bytes.TrimSpace(remaining)
		if len(certs) > 128 {
			return "", fmt.Errorf("too many Kubernetes CA certificates")
		}
	}
	hashes := make([]string, 0, len(certs))
	for key := range certs {
		hashes = append(hashes, key)
	}
	sort.Strings(hashes)
	raw, err := json.Marshal(struct {
		Version      int      `json:"version"`
		NamespaceUID string   `json:"namespaceUid"`
		Certificates []string `json:"certificates"`
		Policy       Policy   `json:"policy"`
	}{1, namespaceUID, hashes, p})
	if err != nil {
		return "", err
	}
	h := sha256.Sum256(raw)
	return "sha256:" + hex.EncodeToString(h[:]), nil
}
