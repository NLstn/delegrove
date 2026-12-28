package broker

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"time"

	"github.com/google/uuid"
	kube "github.com/nlstn/delegrove/backend/internal/sandbox/kubernetes"
	"github.com/nlstn/delegrove/backend/internal/workspace"
	"k8s.io/apimachinery/pkg/types"
)

const workspaceAcquireCapabilityPath = "/internal/workspaces/acquire-capability"
const workspaceRetireCapabilityPath = "/internal/workspaces/retire-capability"
const workspaceActiveCapabilityPath = "/internal/workspaces/active-capabilities"

// A single guarded management step may verify many exact API objects
// and authorization rules against the Kubernetes API's rate limiter.
// Keep a bounded capability-specific request budget; shorter generic
// controller deadlines are unsuitable for these positive witnesses.
// Every journal and installation check still verifies its live fence.
const workspaceCapabilityStepTimeout = 45 * time.Second
const workspaceCapabilityHTTPTimeout = workspaceCapabilityStepTimeout + 5*time.Second

type workspaceCapabilityRequest struct {
	ExecutionID  uuid.UUID `json:"execution_id"`
	SessionID    uuid.UUID `json:"session_id"`
	Fence        int64     `json:"fence"`
	Actor        string    `json:"actor"`
	Mode         string    `json:"mode,omitempty"`
	RetireDigest string    `json:"retire_digest,omitempty"`
}

type workspaceCapabilityResponse struct {
	Plan         *kube.WorkspaceCapabilityPlan `json:"plan,omitempty"`
	Digest       string                        `json:"digest,omitempty"`
	RetireDigest string                        `json:"retire_digest,omitempty"`
	Token        string                        `json:"token,omitempty"`
	ExpiresAt    *time.Time                    `json:"expires_at,omitempty"`
}

func (workspaceCapabilityResponse) String() string     { return "[redacted capability response]" }
func (r workspaceCapabilityResponse) GoString() string { return r.String() }

type workspaceActiveCapabilityResponse struct {
	Grants []workspace.ActiveCapability `json:"grants"`
}

type workspaceCapabilityAuthority interface {
	Active(context.Context, workspace.Ref) ([]workspace.ActiveCapability, error)
	AcquireStep(context.Context, workspace.Ref, string, string) (workspace.CapabilityControllerResult, error)
	RetireStep(context.Context, workspace.Ref, string, string) (bool, error)
}

func capabilityActor(actor string) bool {
	return actor == kube.WorkspaceTransferActor || actor == kube.WorkspaceAgentActor || actor == kube.WorkspaceReclaimActor
}
func capabilityMode(actor, mode string) bool {
	return capabilityActor(actor) && (mode == kube.WorkspaceCleanupCapability || mode == kube.WorkspaceLaunchCapability && actor != kube.WorkspaceReclaimActor)
}
func capabilityDigest(d string) bool {
	raw, e := hex.DecodeString(d)
	return e == nil && len(raw) == 32 && hex.EncodeToString(raw) == d
}

// WorkspaceCapabilityControllerHandler belongs exclusively on the
// dedicated controller mTLS listener. Kubernetes management APIs are
// owned by the authority, never the worker or workload. Only verified
// TLS holder and installation identity and current journal are trusted.
// A token is sent once in a no-store response; no retry can recover it.
func WorkspaceCapabilityControllerHandler(issuer *x509.Certificate, authority *workspace.CapabilityController) (http.Handler, error) {
	if authority == nil {
		return nil, ErrInvalid
	}
	return workspaceCapabilityHandler(issuer, authority)
}
func workspaceCapabilityHandler(issuer *x509.Certificate, authority workspaceCapabilityAuthority) (http.Handler, error) {
	if issuer == nil || !issuer.IsCA || issuer.KeyUsage&x509.KeyUsageCertSign == 0 || len(issuer.Raw) == 0 || authority == nil {
		return nil, ErrInvalid
	}
	pin, e := x509.ParseCertificate(bytes.Clone(issuer.Raw))
	if e != nil {
		return nil, ErrInvalid
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		proof, e := verifiedPinnedWorkspaceController(r, pin)
		if e != nil {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if r.URL.IsAbs() || r.URL.RawPath != "" || r.URL.RawQuery != "" || r.URL.ForceQuery || len(r.Header.Values("Content-Encoding")) != 0 || len(r.Header.Values("Authorization")) != 0 {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		retire := r.URL.Path == workspaceRetireCapabilityPath
		list := r.URL.Path == workspaceActiveCapabilityPath
		if r.Method != http.MethodPost || !retire && !list && r.URL.Path != workspaceAcquireCapabilityPath {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		media, _, e := mime.ParseMediaType(r.Header.Get("Content-Type"))
		if e != nil || media != "application/json" || len(r.Header.Values("Content-Type")) != 1 {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 2048))
		dec.DisallowUnknownFields()
		var request workspaceCapabilityRequest
		if dec.Decode(&request) != nil || dec.Decode(new(any)) != io.EOF || request.ExecutionID == uuid.Nil || request.SessionID == uuid.Nil || request.Fence < 1 ||
			list && (request.Actor != "" || request.Mode != "" || request.RetireDigest != "") ||
			!list && !capabilityActor(request.Actor) ||
			retire && (request.Mode != "" || !capabilityDigest(request.RetireDigest)) || !retire && !list && (request.RetireDigest != "" || !capabilityMode(request.Actor, request.Mode)) {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		ctx, cancel := context.WithDeadline(r.Context(), minTime(time.Now().Add(workspaceCapabilityStepTimeout), proof.expiresAt))
		defer cancel()
		ref := workspace.Ref{ExecutionID: request.ExecutionID, SessionID: request.SessionID, HolderID: proof.holder, Fence: request.Fence, Binding: proof.binding}
		reject := func(e error) {
			if errors.Is(e, workspace.ErrCapabilityBusy) {
				w.WriteHeader(http.StatusConflict)
				return
			}
			if errors.Is(e, workspace.ErrStale) {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			w.WriteHeader(http.StatusServiceUnavailable)
		}
		if list {
			grants, e := authority.Active(ctx, ref)
			if e != nil {
				reject(e)
				return
			}
			if ctx.Err() != nil || !validActiveCapabilities(ref, grants) {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(workspaceActiveCapabilityResponse{Grants: grants})
			return
		}
		if retire {
			done, e := authority.RetireStep(ctx, ref, request.Actor, request.RetireDigest)
			if e != nil {
				reject(e)
				return
			}
			if ctx.Err() != nil {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			if done {
				w.WriteHeader(http.StatusNoContent)
			} else {
				w.WriteHeader(http.StatusAccepted)
			}
			return
		}
		result, e := authority.AcquireStep(ctx, ref, request.Actor, request.Mode)
		if e != nil {
			reject(e)
			return
		}
		if ctx.Err() != nil {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		var response workspaceCapabilityResponse
		if result.RetireDigest != "" {
			if result.Ready || !capabilityDigest(result.RetireDigest) || result.Token.BearerToken() != "" {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			response.RetireDigest = result.RetireDigest
		} else {
			p := result.Plan
			d, e := p.Digest()
			if e != nil || p.Workspace.ExecutionID != ref.ExecutionID || p.HolderID != ref.HolderID || p.Fence != ref.Fence || p.Actor != request.Actor || p.Mode != request.Mode {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			response.Plan = &p
			response.Digest = d
			if result.Ready {
				if _, e = kube.AcceptWorkspaceCapabilityHandoff(p, d, result.Token.BearerToken(), result.Token.ExpiresAt); e != nil {
					w.WriteHeader(http.StatusServiceUnavailable)
					return
				}
				response.Token = result.Token.BearerToken()
				expiry := result.Token.ExpiresAt
				response.ExpiresAt = &expiry
			} else if result.Token.BearerToken() != "" {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(response)
	}), nil
}

type WorkspaceCapabilityControllerClient struct {
	controller   *ControllerClient
	http         *http.Client
	origin       string
	ca           []byte
	namespace    string
	namespaceUID types.UID
	budget       *kube.WorkspaceAPIBudget
}

func NewWorkspaceCapabilityControllerClient(controller *ControllerClient, origin string, ca []byte, namespace string, uid types.UID) (*WorkspaceCapabilityControllerClient, error) {
	return newWorkspaceCapabilityControllerClient(controller, origin, ca, namespace, uid, nil)
}

func NewWorkspaceCapabilityControllerClientWithBudget(controller *ControllerClient, origin string, ca []byte, namespace string, uid types.UID, budget *kube.WorkspaceAPIBudget) (*WorkspaceCapabilityControllerClient, error) {
	if budget == nil {
		return nil, ErrInvalid
	}
	return newWorkspaceCapabilityControllerClient(controller, origin, ca, namespace, uid, budget)
}

func newWorkspaceCapabilityControllerClient(controller *ControllerClient, origin string, ca []byte, namespace string, uid types.UID, budget *kube.WorkspaceAPIBudget) (*WorkspaceCapabilityControllerClient, error) {
	if controller == nil || controller.http == nil || namespace == "" || uid == "" || kube.ValidateWorkspaceCapabilityEndpoint(origin, ca) != nil {
		return nil, ErrInvalid
	}
	transport, ok := controller.http.Transport.(*http.Transport)
	if !ok || transport.TLSClientConfig == nil || transport.TLSClientConfig.InsecureSkipVerify || transport.TLSClientConfig.RootCAs == nil || len(transport.TLSClientConfig.Certificates) == 0 || transport.Proxy != nil {
		return nil, ErrInvalid
	}
	// Clone only the already pinned controller mTLS transport. Keep
	// redirects disabled and do not change unrelated controller requests.
	operationTransport := transport.Clone()
	operationTransport.ResponseHeaderTimeout = workspaceCapabilityHTTPTimeout
	client := &http.Client{Transport: operationTransport, Timeout: workspaceCapabilityHTTPTimeout, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	return &WorkspaceCapabilityControllerClient{controller: controller, http: client, origin: origin, ca: bytes.Clone(ca), namespace: namespace, namespaceUID: uid, budget: budget}, nil
}

// Close closes only the dedicated capability transport; the independently
// owned controller client remains available for other private endpoints.
func (c *WorkspaceCapabilityControllerClient) Close() {
	if c != nil && c.http != nil {
		c.http.CloseIdleConnections()
	}
}

type WorkspaceCapabilityAcquisition struct {
	Plan         kube.WorkspaceCapabilityPlan
	Client       *kube.WorkspaceCapabilityClient
	RetireDigest string
	ExpiresAt    time.Time
}

func (c *WorkspaceCapabilityControllerClient) request(ctx context.Context, path string, ref workspace.Ref, actor, mode, retireDigest string) (*http.Response, error) {
	if c == nil || c.controller == nil || c.http == nil || ref.ExecutionID == uuid.Nil || ref.SessionID == uuid.Nil || ref.HolderID == uuid.Nil || ref.Fence < 1 {
		return nil, ErrInvalid
	}
	body, e := json.Marshal(workspaceCapabilityRequest{ExecutionID: ref.ExecutionID, SessionID: ref.SessionID, Fence: ref.Fence, Actor: actor, Mode: mode, RetireDigest: retireDigest})
	if e != nil {
		return nil, ErrInvalid
	}
	req, e := http.NewRequestWithContext(ctx, http.MethodPost, c.controller.origin+path, bytes.NewReader(body))
	if e != nil {
		return nil, ErrInvalid
	}
	req.Header.Set("Content-Type", "application/json")
	res, e := c.http.Do(req)
	if e != nil {
		return nil, ErrUnavailable
	}
	if res.StatusCode == http.StatusUnauthorized || res.StatusCode == http.StatusForbidden {
		res.Body.Close()
		return nil, ErrDenied
	}
	if res.StatusCode == http.StatusConflict {
		res.Body.Close()
		return nil, workspace.ErrCapabilityBusy
	}
	return res, nil
}

// Acquire verifies the returned plan against the worker's independently
// journal-pinned allocation, bound volume, holder and installation. Only
// after an exact match is the bearer used to construct a narrow TLS client.
// A lost response means explicit retirement, not token replay.
func (c *WorkspaceCapabilityControllerClient) Acquire(ctx context.Context, ref workspace.Ref, p kube.WorkspacePlan, b kube.BoundWorkspace, actor, mode string) (out WorkspaceCapabilityAcquisition, err error) {
	if !capabilityMode(actor, mode) || p.ExecutionID != ref.ExecutionID {
		return out, ErrInvalid
	}
	res, e := c.request(ctx, workspaceAcquireCapabilityPath, ref, actor, mode, "")
	if e != nil {
		return out, e
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK || len(res.Header.Values("Content-Type")) != 1 || res.Header.Get("Content-Type") != "application/json" || res.Header.Get("Content-Encoding") != "" || res.Header.Get("Cache-Control") != "no-store" {
		return out, ErrUnavailable
	}
	raw, e := io.ReadAll(io.LimitReader(res.Body, 32769))
	if e != nil || len(raw) > 32768 {
		return out, ErrUnavailable
	}
	defer clear(raw)
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var response workspaceCapabilityResponse
	if dec.Decode(&response) != nil || dec.Decode(new(any)) != io.EOF {
		return out, ErrUnavailable
	}
	if response.RetireDigest != "" {
		if !capabilityDigest(response.RetireDigest) || response.Plan != nil || response.Digest != "" || response.Token != "" || response.ExpiresAt != nil {
			return out, ErrDenied
		}
		out.RetireDigest = response.RetireDigest
		return out, nil
	}
	if response.Plan == nil {
		return out, ErrDenied
	}
	plan := *response.Plan
	d, e := plan.Digest()
	if e != nil || d != response.Digest || plan.Workspace != p || plan.Bound != b || plan.HolderID != ref.HolderID || plan.Fence != ref.Fence || plan.Actor != actor || plan.Mode != mode || plan.ControlNamespace != c.namespace || plan.ControlNamespaceUID != c.namespaceUID {
		return out, ErrDenied
	}
	out.Plan = plan
	if response.Token == "" && response.ExpiresAt == nil {
		return out, nil
	}
	if response.ExpiresAt == nil {
		return WorkspaceCapabilityAcquisition{}, ErrDenied
	}
	token, e := kube.AcceptWorkspaceCapabilityHandoff(plan, d, response.Token, *response.ExpiresAt)
	if e != nil {
		return WorkspaceCapabilityAcquisition{}, ErrDenied
	}
	var client *kube.WorkspaceCapabilityClient
	if c.budget != nil {
		client, e = kube.NewWorkspaceCapabilityClientWithBudget(c.origin, c.ca, plan, token, c.budget)
	} else {
		client, e = kube.NewWorkspaceCapabilityClient(c.origin, c.ca, plan, token)
	}
	if e != nil {
		return WorkspaceCapabilityAcquisition{}, ErrDenied
	}
	out.Client = client
	out.ExpiresAt = token.ExpiresAt
	return out, nil
}

func (c *WorkspaceCapabilityControllerClient) Retire(ctx context.Context, ref workspace.Ref, actor, digest string) (bool, error) {
	if !capabilityActor(actor) || !capabilityDigest(digest) {
		return false, ErrInvalid
	}
	res, e := c.request(ctx, workspaceRetireCapabilityPath, ref, actor, "", digest)
	if e != nil {
		return false, e
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusAccepted && res.StatusCode != http.StatusNoContent || res.Header.Get("Cache-Control") != "no-store" {
		return false, ErrUnavailable
	}
	var one [1]byte
	n, e := io.ReadFull(res.Body, one[:])
	if n != 0 || e != io.EOF {
		return false, ErrUnavailable
	}
	return res.StatusCode == http.StatusNoContent, nil
}

func validActiveCapabilities(ref workspace.Ref, grants []workspace.ActiveCapability) bool {
	if grants == nil || len(grants) > 3 {
		return false
	}
	seen := map[string]bool{}
	for _, g := range grants {
		if !capabilityMode(g.Actor, g.Mode) || !capabilityDigest(g.Digest) || seen[g.Actor] || g.HolderID == uuid.Nil || g.Fence < 1 || g.Fence > ref.Fence || g.Fence == ref.Fence && g.HolderID != ref.HolderID || g.Generation < 1 || g.Generation > 1024 {
			return false
		}
		seen[g.Actor] = true
	}
	return true
}

// Active exposes only per-execution revocation pointers, not the private
// grant table or the bearer. A stale snapshot never authorizes a provider
// mutation; acquire and retire independently validate the current fence
// and exact digest.
func (c *WorkspaceCapabilityControllerClient) Active(ctx context.Context, ref workspace.Ref) ([]workspace.ActiveCapability, error) {
	res, e := c.request(ctx, workspaceActiveCapabilityPath, ref, "", "", "")
	if e != nil {
		return nil, e
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK || len(res.Header.Values("Content-Type")) != 1 || res.Header.Get("Content-Type") != "application/json" || res.Header.Get("Content-Encoding") != "" || res.Header.Get("Cache-Control") != "no-store" {
		return nil, ErrUnavailable
	}
	raw, e := io.ReadAll(io.LimitReader(res.Body, 4097))
	if e != nil || len(raw) > 4096 {
		return nil, ErrUnavailable
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var response workspaceActiveCapabilityResponse
	if dec.Decode(&response) != nil || dec.Decode(new(any)) != io.EOF || !validActiveCapabilities(ref, response.Grants) {
		return nil, ErrDenied
	}
	return response.Grants, nil
}
