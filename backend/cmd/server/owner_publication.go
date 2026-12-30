package main

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"

	"github.com/nlstn/delegrove/backend/internal/artifact"
	"github.com/nlstn/delegrove/backend/internal/model"
)

const publicationConfirmEnv = "OWNER_PUBLICATION_CONFIRM_DISPOSABLE"
const publicationBindingEnv = "OWNER_PUBLICATION_BINDING"
const publicationApproverPrefix = "OWNER_PUBLICATION_APPROVER_"
const publicationStatusPrefix = "OWNER_PUBLICATION_STATUS_"

var publicationInvalid = errors.New("explicit independent disposable owner publication clients required")
var publicationFields = []string{"ORIGIN", "CLIENT_CERT_FILE", "CLIENT_KEY_FILE", "SERVER_CA_FILE"}

type ownerPublicationClients struct {
	approver, status *artifact.PublicationOwnerClient
}

func (p *ownerPublicationClients) Close() {
	if p != nil {
		p.approver.Close()
		p.status.Close()
	}
}
func publicationConfigured(get func(string) string) bool {
	if get(publicationConfirmEnv) != "" || get(publicationBindingEnv) != "" {
		return true
	}
	for _, prefix := range []string{publicationApproverPrefix, publicationStatusPrefix} {
		for _, field := range publicationFields {
			if get(prefix+field) != "" {
				return true
			}
		}
	}
	return false
}

type publicationClientIdentity struct {
	identity     tls.Certificate
	leaf, issuer *x509.Certificate
	roots        []*x509.Certificate
}

func readPublicationIdentity(get func(string) string, prefix string) (publicationClientIdentity, error) {
	var empty publicationClientIdentity
	cert, e := readManagementFile(get(prefix+"CLIENT_CERT_FILE"), false)
	if e != nil {
		return empty, publicationInvalid
	}
	key, e := readManagementFile(get(prefix+"CLIENT_KEY_FILE"), true)
	if e != nil {
		return empty, publicationInvalid
	}
	defer clear(key)
	identity, e := tls.X509KeyPair(cert, key)
	if e != nil || len(identity.Certificate) != 2 {
		return empty, publicationInvalid
	}
	leaf, e := x509.ParseCertificate(identity.Certificate[0])
	issuer, ie := x509.ParseCertificate(identity.Certificate[1])
	if e != nil || ie != nil || !issuer.BasicConstraintsValid || !issuer.IsCA || issuer.KeyUsage&x509.KeyUsageCertSign == 0 || leaf.CheckSignatureFrom(issuer) != nil {
		return empty, publicationInvalid
	}
	raw, e := readManagementFile(get(prefix+"SERVER_CA_FILE"), false)
	if e != nil {
		return empty, publicationInvalid
	}
	var roots []*x509.Certificate
	for rest := bytes.TrimSpace(raw); len(rest) > 0; {
		b, next := pem.Decode(rest)
		if b == nil || b.Type != "CERTIFICATE" || len(b.Headers) != 0 || len(roots) >= 16 {
			return empty, publicationInvalid
		}
		r, e := x509.ParseCertificate(b.Bytes)
		if e != nil || !r.IsCA || !r.BasicConstraintsValid || r.KeyUsage&x509.KeyUsageCertSign == 0 {
			return empty, publicationInvalid
		}
		roots = append(roots, r)
		rest = bytes.TrimSpace(next)
	}
	if len(roots) == 0 {
		return empty, publicationInvalid
	}
	return publicationClientIdentity{identity: identity, leaf: leaf, issuer: issuer, roots: roots}, nil
}
func configuredOwnerPublication(get func(string) string) (*ownerPublicationClients, error) {
	if !publicationConfigured(get) {
		return nil, nil
	}
	if get(publicationConfirmEnv) != "1" || !model.ValidExecutionBinding(get(publicationBindingEnv)) || get("ALLOW_LOCAL_DEV") == "1" || get("SCHEMA_MANAGED_EXTERNALLY") != "1" || get(publicationApproverPrefix+"ORIGIN") == get(publicationStatusPrefix+"ORIGIN") {
		return nil, publicationInvalid
	}
	files := map[string]bool{}
	for _, prefix := range []string{publicationApproverPrefix, publicationStatusPrefix} {
		for _, field := range publicationFields {
			val := get(prefix + field)
			if val == "" {
				return nil, publicationInvalid
			}
			if field != "ORIGIN" {
				if files[val] {
					return nil, publicationInvalid
				}
				files[val] = true
			}
		}
	}
	a, e := readPublicationIdentity(get, publicationApproverPrefix)
	if e != nil {
		return nil, e
	}
	b, e := readPublicationIdentity(get, publicationStatusPrefix)
	if e != nil {
		return nil, e
	}
	// Separate client keys and direct issuers even when different files
	// contain reissued certificates. Neither identity is a server root.
	identities := []*x509.Certificate{a.leaf, a.issuer, b.leaf, b.issuer}
	if get(managementCertEnv) != "" {
		raw, e := readManagementFile(get(managementCertEnv), false)
		if e != nil {
			return nil, publicationInvalid
		}
		for rest := bytes.TrimSpace(raw); len(rest) > 0; {
			block, next := pem.Decode(rest)
			if block == nil || block.Type != "CERTIFICATE" {
				return nil, publicationInvalid
			}
			c, e := x509.ParseCertificate(block.Bytes)
			if e != nil {
				return nil, publicationInvalid
			}
			identities = append(identities, c)
			rest = bytes.TrimSpace(next)
		}
	}
	for i, c := range identities {
		for _, other := range identities[:i] {
			if bytes.Equal(c.RawSubjectPublicKeyInfo, other.RawSubjectPublicKeyInfo) {
				return nil, publicationInvalid
			}
		}
	}
	for _, root := range append(append([]*x509.Certificate(nil), a.roots...), b.roots...) {
		for _, id := range identities {
			if bytes.Equal(root.RawSubjectPublicKeyInfo, id.RawSubjectPublicKeyInfo) {
				return nil, publicationInvalid
			}
		}
	}
	newClient := func(identity publicationClientIdentity, prefix string, role model.PublicationRole) (*artifact.PublicationOwnerClient, error) {
		pool := x509.NewCertPool()
		for _, r := range identity.roots {
			pool.AddCert(r)
		}
		return artifact.NewPublicationOwnerClient(get(prefix+"ORIGIN"), get(publicationBindingEnv), role, pool, identity.identity)
	}
	ac, e := newClient(a, publicationApproverPrefix, model.PublicationApprover)
	if e != nil {
		return nil, publicationInvalid
	}
	bc, e := newClient(b, publicationStatusPrefix, model.PublicationPublisher)
	if e != nil {
		ac.Close()
		return nil, publicationInvalid
	}
	return &ownerPublicationClients{approver: ac, status: bc}, nil
}
