package runner

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"path/filepath"
	"sync/atomic"
	"time"

	"github.com/nlstn/delegrove/backend/internal/environment"
	"github.com/nlstn/delegrove/backend/internal/interactive"
	wire "github.com/nlstn/delegrove/backend/internal/interactivewire"
)

// nativeRestorePayload must come from the separate, authenticated current
// restore control route (not mounted yet). A hash is integrity metadata,
// never authority to access or import retained private history.
type nativeRestorePayload struct {
	Binding                         environment.WorkspaceResumeBinding
	RuntimeID, Anchor, ExportSHA256 string
	Export                          []byte
}

func (nativeRestorePayload) String() string   { return "[private native restore payload]" }
func (nativeRestorePayload) GoString() string { return "[private native restore payload]" }

// privateNativeRestore owns one local import attempt. The trusted control
// must also enforce durable one-use delivery/receipt across process
// replacement. A successful local import is not permission for inference,
// command admission or a new history segment.
type privateNativeRestore struct {
	client    *openCodeServerClient
	binding   environment.WorkspaceResumeBinding
	directory string
	started   atomic.Bool
}

func newPrivateNativeRestore(client *openCodeServerClient, rawInput []byte, digest, root string) (*privateNativeRestore, error) {
	if !filepath.IsAbs(root) || filepath.Clean(root) != root || fixedSource(root) != nil {
		return nil, errWorkspaceInteractive
	}
	actual, e := filepath.EvalSymlinks(root)
	if e != nil || actual != root {
		return nil, errWorkspaceInteractive
	}
	return newPrivateNativeRestoreForDirectory(client, rawInput, digest, filepath.Join(root, "source"))
}

// The isolated bridge does not mount the agent workspace. Only its
// locally fixed native directory is passed to the typed import; the
// launcher has independently verified the actual root and readiness.
// The local disposable fixture above additionally verifies its filesystem.
func newPrivateNativeRestoreForDirectory(client *openCodeServerClient, rawInput []byte, digest, directory string) (*privateNativeRestore, error) {
	in, e := environment.DecodeWorkspaceResumeInput(rawInput, digest)
	if e != nil || client == nil || client.model != in.Resolution.Manifest.ModelAlias || !filepath.IsAbs(directory) || filepath.Clean(directory) != directory || filepath.Base(directory) != "source" {
		return nil, errWorkspaceInteractive
	}
	return &privateNativeRestore{client: client, binding: in.Binding, directory: directory}, nil
}

func (r *privateNativeRestore) importOnce(ctx context.Context, p nativeRestorePayload) ([]byte, error) {
	if r == nil || !r.started.CompareAndSwap(false, true) || r.client == nil || p.Binding != r.binding || !validOpenCodeID(p.RuntimeID, "ses_") || !validOpenCodeID(p.Anchor, "msg_") || len(p.Export) == 0 || len(p.Export) > interactive.NativeCheckpointLimit {
		return nil, restoredFailure("import-binding", errOpenCodeProtocol)
	}
	sum := sha256.Sum256(p.Export)
	if hex.EncodeToString(sum[:]) != p.ExportSHA256 {
		return nil, restoredFailure("import-digest", errOpenCodeProtocol)
	}
	body, e := interactive.PrepareNativeImportBody(p.Export, p.RuntimeID, p.Anchor, r.client.model, r.directory)
	if e != nil {
		return nil, restoredFailure("import-prepare", errOpenCodeProtocol)
	}
	defer clear(body)
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	type sessionInfo struct {
		ID, Outcome string
		Model       struct{ ID, ProviderID string }
		Location    struct{ Directory string }
	}
	var fresh struct{ Data []sessionInfo }
	if e = r.client.jsonCall(ctx, http.MethodGet, "/api/session", nil, http.StatusOK, &fresh); e != nil || fresh.Data == nil || len(fresh.Data) != 0 {
		return nil, restoredFailure("import-fresh-list", errOpenCodeProtocol)
	}
	// Exact pinned experimental import used by OpenCode CLI; send raw
	// bounded canonical-derived bytes, no filesystem export or shell.
	req, e := http.NewRequestWithContext(ctx, http.MethodPost, r.client.origin+"/api/experimental/session/import", bytes.NewReader(body))
	if e != nil {
		return nil, restoredFailure("import-request", errOpenCodeProtocol)
	}
	req.SetBasicAuth("opencode", r.client.password)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Content-Type", "application/json")
	res, e := r.client.http.Do(req)
	if e != nil {
		return nil, restoredFailure("import-post", errOpenCodeProtocol)
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK || !openCodeContentType(res, "application/json") || len(res.Header.Values("Content-Encoding")) != 0 || res.ContentLength > 64<<10 {
		return nil, restoredFailure("import-http-response", errOpenCodeProtocol)
	}
	reply, e := io.ReadAll(io.LimitReader(res.Body, (64<<10)+1))
	defer clear(reply)
	var imported struct{ Data sessionInfo }
	if e != nil || len(reply) > 64<<10 || json.Unmarshal(reply, &imported) != nil {
		return nil, restoredFailure("import-decode", errOpenCodeProtocol)
	}
	match := func(s sessionInfo) bool {
		return s.ID == p.RuntimeID && s.Outcome == "succeeded" && s.Location.Directory == r.directory && s.Model.ProviderID == "delegrove" && s.Model.ID == r.client.model
	}
	if !match(imported.Data) {
		return nil, restoredFailure("import-identity", errOpenCodeProtocol)
	}
	var listed struct{ Data []sessionInfo }
	if e = r.client.jsonCall(ctx, http.MethodGet, "/api/session", nil, http.StatusOK, &listed); e != nil || len(listed.Data) != 1 || !match(listed.Data[0]) {
		return nil, restoredFailure("import-list", errOpenCodeProtocol)
	}
	native := &openCodeServerSession{client: r.client, id: p.RuntimeID}
	pending, e := native.pending(ctx)
	if e != nil || len(pending) != 0 {
		return nil, restoredFailure("import-pending", errOpenCodeProtocol)
	}
	messages, e := native.recentMessages(ctx)
	if e != nil || len(messages) == 0 || messages[0].id != p.Anchor || messages[0].kind != "idle" || messages[0].outcome != "succeeded" {
		return nil, restoredFailure("import-history", errOpenCodeProtocol)
	}
	// Return the independent exact export to trusted control for full
	// cryptographic/history comparison. This result is private and caller
	// must clear it; no model/prompt or permission decision was invoked.
	raw, e := native.exportCheckpoint(ctx)
	if e != nil || ctx.Err() != nil {
		clear(raw)
		return nil, restoredFailure("import-export", errOpenCodeProtocol)
	}
	return raw, nil
}

// runPrivateNativeResumeImport is the distinct reserved bridge path. The
// installed ordinary bridge still admits only its initial native session.
// This operation never admits a command or returns raw native history to
// its caller; it requires a complete transfer, actual local import and
// independent re-export before acknowledging the exact sender proof.
func runPrivateNativeResumeImport(ctx context.Context, control *wire.Client, native *openCodeServerClient, rawInput []byte, digest, root string) (wire.NativeResumeAckReceipt, error) {
	var zero wire.NativeResumeAckReceipt
	if control == nil {
		return zero, errWorkspaceInteractive
	}
	restore, e := newPrivateNativeRestore(native, rawInput, digest, root)
	if e != nil {
		return zero, e
	}
	return runNativeResumeImport(ctx, control, restore, digest)
}

func runNativeResumeImport(ctx context.Context, control *wire.Client, restore *privateNativeRestore, digest string) (wire.NativeResumeAckReceipt, error) {
	var zero wire.NativeResumeAckReceipt
	if control == nil || restore == nil {
		return zero, restoredFailure("resume-input", errWorkspaceInteractive)
	}
	transfer, e := control.DownloadNativeResume(ctx, restore.binding, digest)
	if e != nil {
		return zero, restoredFailure("resume-download", e)
	}
	defer transfer.Clear()
	reExport, e := restore.importOnce(ctx, nativeRestorePayload{Binding: transfer.Header.Binding, RuntimeID: transfer.Header.RuntimeID, Anchor: transfer.Header.Anchor, ExportSHA256: transfer.Header.ExportSHA256, Export: transfer.Export})
	if e != nil {
		return zero, restoredFailure("resume-native-import", e)
	}
	defer clear(reExport)
	receipt, e := control.AcknowledgeNativeResume(ctx, wire.NativeResumeAck{Header: transfer.Header, Footer: transfer.Footer, ReExport: reExport})
	if e != nil {
		return zero, restoredFailure("resume-ack", e)
	}
	return receipt, nil
}
