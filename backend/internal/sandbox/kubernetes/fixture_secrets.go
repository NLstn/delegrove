package kubernetes

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"fmt"
	"reflect"
	"time"

	core "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	meta "k8s.io/apimachinery/pkg/apis/meta/v1"
)

type FixtureCredentials struct {
	LocalCapability string
	Ticket          string
	BrokerCA        []byte
	Certificate     []byte
	PrivateKey      []byte
}

func capability(s string) bool {
	if len(s) != 43 {
		return false
	}
	raw, e := base64.RawURLEncoding.Strict().DecodeString(s)
	return e == nil && len(raw) == 32
}
func (c FixtureCredentials) valid() bool {
	if !capability(c.LocalCapability) || !capability(c.Ticket) || c.LocalCapability == c.Ticket || len(c.BrokerCA) == 0 || len(c.BrokerCA) > 1<<20 || len(c.Certificate) > 16<<10 || len(c.PrivateKey) > 16<<10 {
		return false
	}
	ca := x509.NewCertPool()
	if !ca.AppendCertsFromPEM(c.BrokerCA) {
		return false
	}
	_, e := tls.X509KeyPair(c.Certificate, c.PrivateKey)
	return e == nil
}
func owner(p *core.Pod) []meta.OwnerReference {
	return []meta.OwnerReference{{APIVersion: "v1", Kind: "Pod", Name: p.Name, UID: p.UID, Controller: ptr(false), BlockOwnerDeletion: ptr(false)}}
}
func fixtureSecret(p *core.Pod, name string, immutable bool, data map[string][]byte) *core.Secret {
	return &core.Secret{ObjectMeta: meta.ObjectMeta{Name: name, Namespace: p.Namespace, OwnerReferences: owner(p)}, Type: core.SecretTypeOpaque, Immutable: ptr(immutable), Data: data}
}
func matchSecretIdentity(s *core.Secret, p *core.Pod, name string, immutable bool) bool {
	return s != nil && s.Name == name && s.Namespace == p.Namespace && s.UID != "" && s.ResourceVersion != "" && s.DeletionTimestamp == nil && s.Type == core.SecretTypeOpaque && s.Immutable != nil && *s.Immutable == immutable && reflect.DeepEqual(s.OwnerReferences, owner(p)) && len(s.Finalizers) == 0 && len(s.Labels) == 0 && len(s.Annotations) == 0
}
func (c *OpenCodeFixtureController) createCredential(ctx context.Context, p *core.Pod, want *core.Secret) error {
	got, e := c.secrets.Create(ctx, want.DeepCopy(), meta.CreateOptions{})
	if apierrors.IsAlreadyExists(e) {
		got, e = c.secrets.Get(ctx, want.Name, meta.GetOptions{})
	}
	if e != nil || !matchSecretIdentity(got, p, want.Name, *want.Immutable) || !reflect.DeepEqual(got.Data, want.Data) {
		return ErrUncertain
	}
	return nil
}

// InstallCredentials is called only after an admitted exact Pod UID is bound,
// activated, and trusted provisioning succeeds. Bridge Secret first, local
// Secret last. Until both exist the admitted Pod cannot start its containers.
func (c *OpenCodeFixtureController) InstallCredentials(ctx context.Context, h Handle, a Attempt, creds FixtureCredentials) error {
	if !creds.valid() {
		return ErrUncertain
	}
	pod, e := c.validateActivated(ctx, h, a)
	if e != nil {
		return e
	}
	bridge := fixtureSecret(pod, bridgeSecretName(h.Name), false, map[string][]byte{"broker-ca.pem": creds.BrokerCA, "workload-cert.pem": creds.Certificate, "workload-key.pem": creds.PrivateKey, "broker-ticket": []byte(creds.Ticket)})
	local := fixtureSecret(pod, localSecretName(h.Name), true, map[string][]byte{"local-capability": []byte(creds.LocalCapability)})
	if e = c.createCredential(ctx, pod, bridge); e != nil {
		return e
	}
	if _, e = c.validateActivated(ctx, h, a); e != nil {
		return e
	}
	return c.createCredential(ctx, pod, local)
}
func (c *OpenCodeFixtureController) RenewTicket(ctx context.Context, h Handle, a Attempt, ticket string) error {
	if !capability(ticket) {
		return ErrUncertain
	}
	pod, e := c.validateActivated(ctx, h, a)
	if e != nil {
		return e
	}
	localName := localSecretName(h.Name)
	local, e := c.secrets.Get(ctx, localName, meta.GetOptions{})
	if e != nil || !matchSecretIdentity(local, pod, localName, true) || len(local.Data) != 1 || !capability(string(local.Data["local-capability"])) || string(local.Data["local-capability"]) == ticket {
		return fmt.Errorf("%w: fixture local credential identity", ErrUncertain)
	}
	name := bridgeSecretName(h.Name)
	old, e := c.secrets.Get(ctx, name, meta.GetOptions{})
	if e != nil || !matchSecretIdentity(old, pod, name, false) || len(old.Data) != 4 || !capability(string(old.Data["broker-ticket"])) || len(old.Data["broker-ca.pem"]) == 0 || len(old.Data["workload-cert.pem"]) == 0 || len(old.Data["workload-key.pem"]) == 0 {
		return fmt.Errorf("%w: fixture bridge credential identity", ErrUncertain)
	}
	next := old.DeepCopy()
	next.Data["broker-ticket"] = []byte(ticket)
	out, e := c.secrets.Update(ctx, next, meta.UpdateOptions{})
	if e != nil || !matchSecretIdentity(out, pod, name, false) || out.UID != old.UID || !reflect.DeepEqual(out.Data, next.Data) {
		return fmt.Errorf("%w: fixture bridge credential update", ErrUncertain)
	}
	return nil
}
func (c *OpenCodeFixtureController) cleanupCredentials(ctx context.Context, p *core.Pod) error {
	if !OpenCodeFixtureTerminated(p) {
		return ErrNotTerminated
	}
	for _, item := range []struct {
		name      string
		immutable bool
	}{{localSecretName(p.Name), true}, {bridgeSecretName(p.Name), false}} {
		s, e := c.secrets.Get(ctx, item.name, meta.GetOptions{})
		if apierrors.IsNotFound(e) {
			continue
		}
		if e != nil || !matchSecretIdentity(s, p, item.name, item.immutable) {
			return ErrUncertain
		}
		// UID and resourceVersion protect against deleting a replacement.
		uid, rv := s.UID, s.ResourceVersion
		if e = c.secrets.Delete(ctx, s.Name, meta.DeleteOptions{Preconditions: &meta.Preconditions{UID: &uid, ResourceVersion: &rv}}); e != nil && !apierrors.IsNotFound(e) {
			return ErrUncertain
		}
		wait, cancel := context.WithTimeout(ctx, 5*time.Second)
		for {
			got, err := c.secrets.Get(wait, item.name, meta.GetOptions{})
			if apierrors.IsNotFound(err) {
				break
			}
			if err != nil || got == nil || got.UID != uid || !bytes.Equal(got.Data["broker-ticket"], s.Data["broker-ticket"]) {
				cancel()
				return ErrUncertain
			}
			select {
			case <-wait.Done():
				cancel()
				return ErrUncertain
			case <-time.After(100 * time.Millisecond):
			}
		}
		cancel()
	}
	return nil
}
