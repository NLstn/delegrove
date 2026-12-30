package runner

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"time"

	"github.com/nlstn/delegrove/backend/internal/artifact"
)

const (
	WorkspaceProofHeader   = "X-Delegrove-Snapshot-Proof"
	WorkspaceStagePath     = "/workspace/v1/stage"
	WorkspaceStageAckPath  = "/workspace/v1/stage/received"
	WorkspaceCollectorPath = "/workspace/v1/collector"
	workspaceMediaType     = "application/octet-stream"
)

var errWorkspaceTransfer = errors.New("workspace transfer was not confirmed")

// WorkspacePhaseClient is for trusted one-shot stage/collector Pods only.
// The server MUST authorize the separate per-phase mTLS identity against the
// current fenced journal and bind the proof to that phase. No agent or user
// supplies the origin, TLS roots, certificate, path or limits.
type WorkspacePhaseClient struct {
	target    string
	http      *http.Client
	transport *http.Transport
}

func NewWorkspacePhaseClient(origin string, roots *x509.CertPool, identity tls.Certificate) (*WorkspacePhaseClient, error) {
	return newWorkspacePhaseClient(origin, roots, identity, false)
}

// Loopback is permitted only by the internal test constructor.
func newWorkspacePhaseClient(origin string, roots *x509.CertPool, identity tls.Certificate, fixture bool) (*WorkspacePhaseClient, error) {
	u, e := url.Parse(origin)
	if e != nil || u.Scheme != "https" || u.User != nil || u.Path != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return nil, errWorkspaceTransfer
	}
	ip := net.ParseIP(u.Hostname())
	port, e := strconv.Atoi(u.Port())
	if ip == nil || !(ip.IsPrivate() || fixture && ip.IsLoopback()) || e != nil || port < 1 || port > 65535 {
		return nil, errWorkspaceTransfer
	}
	transport, e := InferenceTransport(roots, identity)
	if e != nil {
		return nil, errWorkspaceTransfer
	}
	transport.DisableCompression = true
	transport.ResponseHeaderTimeout = 2 * time.Minute
	transport.MaxResponseHeaderBytes = 16 << 10
	return &WorkspacePhaseClient{target: origin, transport: transport, http: &http.Client{Transport: transport, Timeout: 5 * time.Minute,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}, nil
}

func (c *WorkspacePhaseClient) Close() { c.transport.CloseIdleConnections() }

func EncodeWorkspaceProof(proof artifact.TransferProof) string {
	data, _ := json.Marshal(proof)
	return base64.RawURLEncoding.EncodeToString(data)
}

func DecodeWorkspaceProof(values []string) (artifact.TransferProof, error) {
	var proof artifact.TransferProof
	if len(values) != 1 || len(values[0]) > 1024 {
		return proof, errWorkspaceTransfer
	}
	b, e := base64.RawURLEncoding.Strict().DecodeString(values[0])
	if e != nil {
		return proof, errWorkspaceTransfer
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if e = dec.Decode(&proof); e != nil || EncodeWorkspaceProof(proof) != values[0] {
		return artifact.TransferProof{}, errWorkspaceTransfer
	}
	return proof, nil
}

func (c *WorkspacePhaseClient) request(ctx context.Context, method, path string, body io.Reader, proof *artifact.TransferProof) (*http.Response, error) {
	req, e := http.NewRequestWithContext(ctx, method, c.target+path, body)
	if e != nil {
		return nil, errWorkspaceTransfer
	}
	req.Header.Set("Accept", workspaceMediaType)
	if body != nil {
		req.Header.Set("Content-Type", workspaceMediaType)
	}
	if proof != nil {
		req.Header.Set(WorkspaceProofHeader, EncodeWorkspaceProof(*proof))
	}
	res, e := c.http.Do(req)
	if e != nil {
		return nil, errWorkspaceTransfer
	}
	return res, nil
}

func emptyAcknowledgement(res *http.Response) bool {
	defer res.Body.Close()
	if res.StatusCode != http.StatusNoContent {
		return false
	}
	var one [1]byte
	n, e := io.ReadFull(res.Body, one[:])
	return n == 0 && e == io.EOF
}

// Stage obtains the authenticated proof from the broker response, stages
// only its bounded matching payload, then acknowledges the exact proof.
// An ambiguous acknowledgement is a failure, never a request to overwrite
// the workspace. The durable coordinator reconciles sender/receiver receipts.
func (c *WorkspacePhaseClient) Stage(ctx context.Context, mount *os.Root, limits artifact.Limits) error {
	if mount == nil || !limits.Valid() {
		return errWorkspaceTransfer
	}
	res, e := c.request(ctx, http.MethodGet, WorkspaceStagePath, nil, nil)
	if e != nil {
		return fmt.Errorf("%w: stage TLS request", errWorkspaceTransfer)
	}
	proof, e := DecodeWorkspaceProof(res.Header.Values(WorkspaceProofHeader))
	if e != nil || res.StatusCode != http.StatusOK || res.Header.Get("Content-Type") != workspaceMediaType || res.Header.Get("Content-Encoding") != "" {
		res.Body.Close()
		return fmt.Errorf("%w: stage response status %d or proof", errWorkspaceTransfer, res.StatusCode)
	}
	e = artifact.ReceiveWorkspace(ctx, mount, res.Body, proof, limits, nil)
	closeErr := res.Body.Close()
	if e != nil || closeErr != nil {
		return fmt.Errorf("%w: staged source receive: %v", errWorkspaceTransfer, e)
	}
	ack, e := c.request(ctx, http.MethodPost, WorkspaceStageAckPath, nil, &proof)
	if e != nil || !emptyAcknowledgement(ack) {
		return fmt.Errorf("%w: stage acknowledgment", errWorkspaceTransfer)
	}
	return nil
}

// Collect captures once from a deliberately read-only PVC after the broker
// has confirmed that all writers stopped. The broker must independently
// validate every received byte/proof and commit the encrypted result before
// acknowledging. The helper never computes or publishes a remote Git patch.
func (c *WorkspacePhaseClient) Collect(ctx context.Context, mount *os.Root, limits artifact.Limits) error {
	if mount == nil || !limits.Valid() {
		return errWorkspaceTransfer
	}
	snapshot, proof, e := artifact.CaptureWorkspaceTransfer(ctx, mount, limits, nil)
	if e != nil {
		return errWorkspaceTransfer
	}
	output, e := artifact.CaptureWorkspaceOutput(ctx, mount)
	if e != nil {
		return errWorkspaceTransfer
	}
	defer clear(output)
	reader, writer := io.Pipe()
	done := make(chan error, 1)
	go func() {
		got, e := artifact.EncodeWorkspaceCollectorTransfer(ctx, writer, snapshot, proof.GitTree, output, limits, nil)
		if e == nil && got != proof {
			e = errWorkspaceTransfer
		}
		writer.CloseWithError(e)
		done <- e
	}()
	res, requestErr := c.request(ctx, http.MethodPost, WorkspaceCollectorPath, reader, &proof)
	reader.Close()
	encodeErr := <-done
	if requestErr != nil {
		return errWorkspaceTransfer
	}
	if !emptyAcknowledgement(res) || encodeErr != nil {
		return errWorkspaceTransfer
	}
	if string(output) == artifact.WorkspaceSuspendedOutput {
		// The committed receipt is millisecond-precision, while
		// Kubernetes terminal timestamps round to seconds. Wait a
		// full monotonic bucket after successful collection ACK.
		if e = waitProviderFinishTimestamp(ctx); e != nil {
			return errWorkspaceTransfer
		}
	}
	return nil
}
