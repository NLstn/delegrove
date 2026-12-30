package main

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"io"
	"os"
	"path/filepath"

	mw "github.com/nlstn/delegrove/backend/internal/managementwire"
)

const (
	managementConfirmEnv    = "OWNER_MANAGEMENT_CONFIRM_DISPOSABLE"
	managementOriginEnv     = "OWNER_MANAGEMENT_ORIGIN"
	managementBindingEnv    = "OWNER_MANAGEMENT_BINDING"
	managementCertEnv       = "OWNER_MANAGEMENT_CLIENT_CERT_FILE"
	managementKeyEnv        = "OWNER_MANAGEMENT_CLIENT_KEY_FILE"
	managementRootEnv       = "OWNER_MANAGEMENT_SERVER_CA_FILE"
	managementRestorableEnv = "OWNER_MANAGEMENT_RESTORABLE"
)

var managementInvalid = errors.New("explicit disposable private owner management configuration required")

func managementConfigured(get func(string) string) bool {
	for _, name := range []string{managementConfirmEnv, managementOriginEnv, managementBindingEnv, managementCertEnv, managementKeyEnv, managementRootEnv, managementRestorableEnv} {
		if get(name) != "" {
			return true
		}
	}
	return false
}
func readManagementFile(path string, secret bool) ([]byte, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return nil, managementInvalid
	}
	f, e := os.Open(path)
	if e != nil {
		return nil, managementInvalid
	}
	defer f.Close()
	st, e := f.Stat()
	if e != nil || !st.Mode().IsRegular() || st.Size() < 1 || st.Size() > 64<<10 || secret && st.Mode().Perm()&0077 != 0 {
		return nil, managementInvalid
	}
	raw, e := io.ReadAll(io.LimitReader(f, (64<<10)+1))
	if e != nil || len(raw) > 64<<10 {
		clear(raw)
		return nil, managementInvalid
	}
	return raw, nil
}

// Existing shared task admission remains synthetic. This optional client
// accesses only already privately assigned interactive targets and cannot
// create a root or publicly assign a workspace. The separate restorable
// flag only permits a qualified retained successor. No credential material
// is returned to the browser.
func configuredOwnerManagement(get func(string) string) (*mw.Client, string, error) {
	if !managementConfigured(get) {
		return nil, "", nil
	}
	if (get(managementRestorableEnv) != "" && get(managementRestorableEnv) != "1") || get(managementConfirmEnv) != "1" || get("ALLOW_LOCAL_DEV") == "1" || get("SCHEMA_MANAGED_EXTERNALLY") != "1" || get(managementOriginEnv) == "" || get(managementBindingEnv) == "" {
		return nil, "", managementInvalid
	}
	for _, a := range []string{managementCertEnv, managementKeyEnv, managementRootEnv} {
		if get(a) == "" {
			return nil, "", managementInvalid
		}
	}
	if get(managementCertEnv) == get(managementKeyEnv) || get(managementCertEnv) == get(managementRootEnv) || get(managementKeyEnv) == get(managementRootEnv) {
		return nil, "", managementInvalid
	}
	cert, e := readManagementFile(get(managementCertEnv), false)
	if e != nil {
		return nil, "", e
	}
	key, e := readManagementFile(get(managementKeyEnv), true)
	if e != nil {
		return nil, "", e
	}
	defer clear(key)
	identity, e := tls.X509KeyPair(cert, key)
	if e != nil || len(identity.Certificate) != 2 {
		return nil, "", managementInvalid
	}
	clientLeaf, e := x509.ParseCertificate(identity.Certificate[0])
	clientIssuer, ie := x509.ParseCertificate(identity.Certificate[1])
	if e != nil || ie != nil || !clientIssuer.IsCA || clientIssuer.KeyUsage&x509.KeyUsageCertSign == 0 || clientLeaf.CheckSignatureFrom(clientIssuer) != nil {
		return nil, "", managementInvalid
	}
	raw, e := readManagementFile(get(managementRootEnv), false)
	if e != nil {
		return nil, "", e
	}
	roots := x509.NewCertPool()
	count := 0
	for rest := bytes.TrimSpace(raw); len(rest) > 0; {
		block, next := pem.Decode(rest)
		if block == nil || block.Type != "CERTIFICATE" || count >= 16 {
			return nil, "", managementInvalid
		}
		cert, e := x509.ParseCertificate(block.Bytes)
		if e != nil || !cert.BasicConstraintsValid || !cert.IsCA || cert.KeyUsage&x509.KeyUsageCertSign == 0 {
			return nil, "", managementInvalid
		}
		// The client's issuer and key are not trusted as server roots.
		for _, der := range identity.Certificate {
			c, e := x509.ParseCertificate(der)
			if e != nil || bytes.Equal(c.RawSubjectPublicKeyInfo, cert.RawSubjectPublicKeyInfo) {
				return nil, "", managementInvalid
			}
		}
		roots.AddCert(cert)
		count++
		rest = bytes.TrimSpace(next)
	}
	if count == 0 {
		return nil, "", managementInvalid
	}
	client, e := mw.NewClient(get(managementOriginEnv), get(managementBindingEnv), roots, identity)
	if e != nil {
		return nil, "", managementInvalid
	}
	return client, get(managementBindingEnv), nil
}
