package broker

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	env "github.com/nlstn/delegrove/backend/internal/environment"
	"github.com/nlstn/delegrove/backend/internal/interactive"
	wire "github.com/nlstn/delegrove/backend/internal/interactivewire"
	"github.com/nlstn/delegrove/backend/internal/model"
	"github.com/nlstn/delegrove/backend/internal/runtimegrant"
	kube "github.com/nlstn/delegrove/backend/internal/sandbox/kubernetes"
	"github.com/nlstn/delegrove/backend/internal/workspace"
	"gorm.io/gorm"
	"k8s.io/apimachinery/pkg/types"
)

// The migration owner simulates a distinct new active phase and immutable
// grant only in this disposable fixture. Real authenticated TLS and
// restricted-control journal/DB checks then qualify the new workload and
// previous retained history. No ordinary or restored issuer is enabled.
func testResumeLiveRuntime(t *testing.T, b *Broker, admin *gorm.DB, worker *workspace.Journal, f *githubBrokerFixture, ref workspace.Ref, keys *resumeStageKeys, modelPin model.InteractiveModelPin, oldStageCA workloadCA, oldStageLeaf tls.Certificate, expected completedResumeQualification, interruptTransfer bool) {
	t.Helper()
	ctx := t.Context()
	must := func(e error) {
		t.Helper()
		if e != nil {
			t.Fatal(e)
		}
	}
	var w model.ExecutionWorkspace
	must(admin.Take(&w, "execution_id = ?", ref.ExecutionID).Error)
	var lease model.WorkerLease
	must(admin.Take(&lease, "execution_id = ?", ref.ExecutionID).Error)
	var allocation kube.WorkspacePlan
	must(json.Unmarshal([]byte(w.PlanJSON), &allocation))
	now := time.Now().UTC().Truncate(time.Microsecond)
	prior := now.Add(-time.Millisecond)
	expiry := minTime(now.Add(2*time.Minute), lease.Deadline).UTC().Truncate(time.Second)
	pod := uuid.New()
	activeCA, controllerCA := makeWorkloadCA(t), makeWorkloadCA(t)
	verifier, e := newInteractiveWorkloadVerifier(activeCA.cert, controllerCA.cert, oldStageCA.cert, ref.Binding)
	must(e)
	leafFor := func(podID uuid.UUID) (tls.Certificate, string) {
		t.Helper()
		key, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		must(e)
		serial, e := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 100))
		must(e)
		uri, e := url.Parse("spiffe://delegrove/installation/" + strings.TrimPrefix(ref.Binding, "sha256:") + "/pod/" + podID.String() + "/execution/" + ref.ExecutionID.String() + "/interactive/v1")
		must(e)
		leaf := &x509.Certificate{SerialNumber: serial, NotBefore: now.Add(-time.Minute), NotAfter: expiry, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, URIs: []*url.URL{uri}}
		der, e := x509.CreateCertificate(rand.Reader, leaf, activeCA.cert, &key.PublicKey, activeCA.key)
		must(e)
		fingerprint := sha256.Sum256(der)
		return tls.Certificate{Certificate: [][]byte{der, activeCA.cert.Raw}, PrivateKey: key}, hex.EncodeToString(fingerprint[:])
	}
	cert, fingerprint := leafFor(pod)
	name := workspace.ExpectedPhaseName(ref.ExecutionID, ref.Fence, workspace.Agent)
	planDigest := strings.Repeat("e", 64)
	phase := model.WorkspacePhase{ExecutionID: ref.ExecutionID, Phase: workspace.Agent, LaunchFence: ref.Fence, NamespaceUID: w.NamespaceUID, PodName: name, PlanDigest: planDigest, RunSeconds: 60, PodUID: pod.String(), CreateRequestedAt: &prior, BoundAt: &prior, ActivationRequestedAt: &prior, ActivatedAt: &prior, AgentCredentialRequestedAt: &prior, CredentialIssuedAt: &now, CredentialExpiresAt: &expiry, CredentialDigest: fingerprint}
	receipt := model.ExternalWorkload{ExecutionID: ref.ExecutionID, SessionID: ref.SessionID, Binding: ref.Binding, LaunchFence: ref.Fence, Namespace: allocation.Namespace, NamespaceUID: w.NamespaceUID, Name: name, PlanDigest: planDigest, RunSeconds: 60, PodUID: pod.String(), PlannedAt: prior, CreateRequestedAt: &prior, BoundAt: &prior, ActivationRequestedAt: &prior, ActivatedAt: &prior}
	must(admin.Create(&phase).Error)
	must(admin.Create(&receipt).Error)
	must(admin.Model(&model.WorkerLease{}).Where("execution_id = ?", ref.ExecutionID).Updates(map[string]any{"phase": workspace.Executing, "work_started_at": prior}).Error)
	bind := runtimegrant.RuntimeBinding{Scope: runtimegrant.Scope{SessionID: ref.SessionID, ExecutionID: ref.ExecutionID, OwnerID: w.OwnerID, TeamID: w.TeamID, Fence: ref.Fence}, HolderID: ref.HolderID, PodID: pod, Installation: ref.Binding, InputDigest: w.AgentInputDigest, PhasePlanDigest: planDigest, CertificateDigest: fingerprint, AccessEpoch: w.AccessRevision, Mode: env.WorkspaceInteractiveV1}
	pin, e := keys.runtime.NewPin(bind, now, expiry)
	must(e)
	secret, e := keys.runtime.SecretsForPin(pin, bind, now)
	must(e)
	grant := model.InteractiveRuntimeGrant{ExecutionID: ref.ExecutionID, SessionID: ref.SessionID, OwnerID: w.OwnerID, TeamID: w.TeamID, Fence: ref.Fence, HolderID: ref.HolderID, PodID: pod, Installation: ref.Binding, InputDigest: bind.InputDigest, PhasePlanDigest: planDigest, CertificateDigest: fingerprint, AccessEpoch: w.AccessRevision, Mode: bind.Mode, Generation: pin.Generation, KeyID: pin.KeyID, IssuedMillis: pin.IssuedMillis, ExpiresMillis: pin.ExpiresMillis}
	grant.BindModel(modelPin)
	must(admin.Create(&grant).Error)
	id := workspace.PhaseIdentity{ExecutionID: ref.ExecutionID, Binding: ref.Binding, LaunchFence: ref.Fence, NamespaceUID: w.NamespaceUID, ClaimUID: w.ClaimUID, PVUID: w.PVUID, VolumeDigest: w.VolumeDigest, Phase: workspace.Agent, Name: name, PlanDigest: planDigest, PodUID: pod.String()}
	clientCAs := x509.NewCertPool()
	clientCAs.AddCert(activeCA.cert)
	clientCAs.AddCert(oldStageCA.cert)
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		proof, e := verifier.authenticate(r)
		if e != nil {
			w.WriteHeader(401)
			return
		}
		bearer := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		if r.URL.Path == "/fixture-activation" || r.URL.Path == "/fixture-activation-rollback" {
			if r.Method != http.MethodPost || r.ContentLength != 0 {
				w.WriteHeader(400)
				return
			}
			if r.URL.Path == "/fixture-activation-rollback" {
				qualified, err := b.qualifyInitializedResumeRuntime(r.Context(), keys, proof, bearer)
				if err != nil {
					w.WriteHeader(403)
					return
				}
				var proofWritten bool
				err = b.trustedTx(r.Context(), func(tx *gorm.DB) error {
					got, err := b.recordInitializedResumeActivationLocked(tx, keys, proof, bearer, qualified)
					if err != nil {
						return err
					}
					proofWritten = got.ExecutionID == ref.ExecutionID && got.Ordinal == 2 && got.ActivationTag != ""
					return errors.New("synthetic activation rollback")
				})
				if !proofWritten || err == nil {
					w.WriteHeader(500)
					return
				}
				w.WriteHeader(204)
				return
			}
			got, err := b.recordInitializedResumeActivation(r.Context(), keys, proof, bearer)
			if err != nil {
				w.WriteHeader(403)
				return
			}
			if got.ExecutionID != ref.ExecutionID || got.PredecessorExecutionID != expected.intent.PredecessorExecutionID || got.CheckpointID != expected.intent.CheckpointID || got.OriginSequence != expected.intent.EventSequence || got.OriginCommandSequence != expected.intent.CommandSequence || got.GrantGeneration != pin.Generation || got.ActivationTag == "" {
				w.WriteHeader(500)
				return
			}
			w.WriteHeader(204)
			return
		}
		if r.URL.Path == "/fixture-initialized" {
			q, err := b.qualifyInitializedResumeRuntime(r.Context(), keys, proof, bearer)
			if err != nil {
				w.WriteHeader(403)
				return
			}
			if q.pin != pin || q.modelPin != modelPin || q.binding != expected.binding || q.predecessor.native != expected.predecessor.native {
				w.WriteHeader(500)
				return
			}
			w.WriteHeader(204)
			return
		}
		if r.URL.Path == "/fixture-history" || r.URL.Path == "/fixture-history-rollback" {
			var receipt wire.NativeResumeAckReceipt
			if r.Method != http.MethodPost || wire.DecodeCanonical(http.MaxBytesReader(w, r.Body, 1024), &receipt) != nil {
				w.WriteHeader(400)
				return
			}
			if r.URL.Path == "/fixture-history-rollback" {
				qualified, e := b.qualifyResumeRuntime(r.Context(), keys, proof, bearer)
				if e != nil {
					w.WriteHeader(403)
					return
				}
				initialized := false
				e = b.trustedTx(r.Context(), func(tx *gorm.DB) error {
					got, err := b.initializeResumeHistoryLocked(tx, keys, proof, bearer, qualified, receipt)
					if err != nil {
						return err
					}
					initialized = got.ExecutionID == ref.ExecutionID && got.OriginSequence == expected.intent.EventSequence
					return errors.New("synthetic rollback")
				})
				if !initialized || e == nil {
					w.WriteHeader(500)
					return
				}
				w.WriteHeader(204)
				return
			}
			initialized, e := b.initializeResumeHistory(r.Context(), keys, proof, bearer, receipt)
			if e != nil {
				w.WriteHeader(403)
				return
			}
			if initialized.ExecutionID != ref.ExecutionID || initialized.PredecessorExecutionID != expected.intent.PredecessorExecutionID || initialized.CheckpointID != expected.intent.CheckpointID || initialized.Ordinal != expected.intent.SegmentOrdinal+1 || initialized.OriginSequence != expected.intent.EventSequence || initialized.OriginCommandSequence != expected.intent.CommandSequence {
				w.WriteHeader(500)
				return
			}
			w.WriteHeader(204)
			return
		}

		if r.URL.Path == "/fixture-reserve" {
			candidate, reservation, e := b.reserveResumeNativeDelivery(r.Context(), keys, proof, bearer)
			if e != nil {
				w.WriteHeader(403)
				return
			}
			defer candidate.clear()
			if reservation.ExecutionID != ref.ExecutionID || reservation.PredecessorExecutionID != expected.binding.PredecessorExecutionID || reservation.CheckpointID != expected.binding.CheckpointID || reservation.GrantGeneration != pin.Generation || reservation.InputDigest != bind.InputDigest || reservation.StageDigest != expected.binding.StageDigest || reservation.WireSHA256 != candidate.sha256 || reservation.WireBytes != int64(len(candidate.raw)) || reservation.DeliveryTag == "" {
				w.WriteHeader(500)
				return
			}
			w.WriteHeader(204)
			return
		}
		if r.URL.Path == "/fixture-candidate" {
			// The test route never sends plaintext. It proves the actual
			// credential-gated local opening and explicit clearing only.
			candidate, e := b.openResumeNativeCandidate(r.Context(), keys, proof, bearer)
			if e != nil {
				w.WriteHeader(403)
				return
			}
			defer candidate.clear()
			sum := sha256.Sum256(candidate.raw)
			if candidate.qualification.pin != pin || candidate.qualification.binding != expected.binding || candidate.qualification.predecessor.native != expected.predecessor.native || candidate.sha256 != hex.EncodeToString(sum[:]) || len(candidate.raw) == 0 || bytes.Contains(candidate.raw, []byte(secret.InteractiveBearer)) || bytes.Contains(candidate.raw, []byte(githubAliceToken)) {
				w.WriteHeader(500)
				return
			}
			localBody, e := interactive.PrepareNativeImportBody(candidate.raw, candidate.runtimeID, candidate.anchor, modelPin.Alias, "/workspace/source")
			if e != nil {
				w.WriteHeader(500)
				return
			}
			clear(localBody)
			alias := candidate.raw
			candidate.clear()
			if candidate.raw != nil || bytes.Count(alias, []byte{0}) != len(alias) {
				w.WriteHeader(500)
				return
			}
			w.WriteHeader(204)
			return
		}

		qualified, e := b.qualifyResumeRuntime(r.Context(), keys, proof, bearer)
		if e != nil {
			w.WriteHeader(403)
			return
		}
		if qualified.pin != pin || qualified.modelPin != modelPin || qualified.binding != expected.binding || qualified.predecessor.native != expected.predecessor.native {
			w.WriteHeader(500)
			return
		}
		// The ordinary source/journal/inference path still fails closed.
		if ordinary, e := b.authorizeInteractiveSource(r.Context(), keys.runtime, proof, bearer); e == nil {
			ordinary.clear()
			w.WriteHeader(500)
			return
		}
		w.WriteHeader(204)
	}))
	srv.TLS = &tls.Config{MinVersion: tls.VersionTLS12, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: clientCAs}
	srv.StartTLS()
	defer srv.Close()
	call := func(client *http.Client, token string, want int) {
		t.Helper()
		req, e := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL, nil)
		must(e)
		req.Header.Set("Authorization", "Bearer "+token)
		response, e := client.Do(req)
		must(e)
		io.Copy(io.Discard, response.Body)
		response.Body.Close()
		if response.StatusCode != want {
			t.Fatalf("restored runtime qualification %d want %d", response.StatusCode, want)
		}
	}
	client := inferenceClient(t, srv, cert)
	candidateCall := func(path, token string, want int) {

		t.Helper()
		req, e := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL+path, nil)
		must(e)
		req.Header.Set("Authorization", "Bearer "+token)
		response, e := client.Do(req)
		must(e)
		data, e := io.ReadAll(response.Body)
		response.Body.Close()
		must(e)
		if response.StatusCode != want || len(data) != 0 {
			t.Fatalf("private candidate status %d want %d", response.StatusCode, want)
		}
	}

	openCall := func(token string, want int) { candidateCall("/fixture-candidate", token, want) }
	reserveCall := func(token string, want int) { candidateCall("/fixture-reserve", token, want) }
	call(client, secret.InteractiveBearer, 403)
	// The actual restricted worker records projection evidence only after
	// the synthetic migration owner inserted the fixture credential.
	must(worker.RequestPhaseSecret(ctx, ref, id))
	must(worker.ObservePhaseSecret(ctx, ref, id, kube.WorkspacePhaseSecretReceipt{Name: name + "-agent", UID: types.UID(uuid.NewString()), CertificateDigest: fingerprint, DataDigest: strings.Repeat("a", 64)}))
	call(client, secret.LocalCapability, 403)
	openCall(secret.LocalCapability, 403)
	wrongLeaf, _ := leafFor(pod)
	call(inferenceClient(t, srv, wrongLeaf), secret.InteractiveBearer, 403)
	call(inferenceClient(t, srv, oldStageLeaf), secret.InteractiveBearer, 401)
	call(client, secret.InteractiveBearer, 204)
	f.mode.Store("revoked")
	call(client, secret.InteractiveBearer, 403)
	openCall(secret.InteractiveBearer, 403)
	f.mode.Store("")
	must(admin.Model(&model.Connection{}).Where("id = ?", modelPin.ConnectionID).Update("revision", modelPin.ConnectionRevision+1).Error)
	call(client, secret.InteractiveBearer, 403)
	must(admin.Model(&model.Connection{}).Where("id = ?", modelPin.ConnectionID).Update("revision", modelPin.ConnectionRevision).Error)
	must(admin.Model(&model.ExecutionWorkspace{}).Where("execution_id = ?", ref.ExecutionID).Update("agent_input_digest", strings.Repeat("0", 64)).Error)
	call(client, secret.InteractiveBearer, 403)
	must(admin.Model(&model.ExecutionWorkspace{}).Where("execution_id = ?", ref.ExecutionID).Update("agent_input_digest", w.AgentInputDigest).Error)
	call(client, secret.InteractiveBearer, 204)
	// An unexpected native creation even without content is enough to
	// disqualify the pre-import state. Only the migration fixture can
	// inject this inconsistent row.
	unexpectedNative := model.InteractiveNativeSession{ExecutionID: ref.ExecutionID, SessionID: ref.SessionID, OwnerID: w.OwnerID, TeamID: w.TeamID, Fence: ref.Fence, GrantGeneration: pin.Generation, CreationID: uuid.New(), State: "creating", CreatedMillis: now.UnixMilli(), RetainUntilMillis: now.Add(time.Hour).UnixMilli()}
	must(admin.Create(&unexpectedNative).Error)
	call(client, secret.InteractiveBearer, 403)
	openCall(secret.InteractiveBearer, 403)
	must(admin.Delete(&unexpectedNative).Error)
	call(client, secret.InteractiveBearer, 204)
	openCall(secret.InteractiveBearer, 204)
	transferHandler, e := b.newNativeResumeTransferHandler(verifier, keys)
	must(e)
	importHandler, e := b.newNativeResumeImportHandler(verifier, keys)
	must(e)
	var interrupted atomic.Bool
	transferServer := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == wire.NativeResumeAckPath {
			importHandler.ServeHTTP(w, r)
			return
		}

		if interruptTransfer && r.URL.Path == wire.NativeResumeTransferPath && r.Method == http.MethodPost {
			transferHandler.ServeHTTP(&resumeTransferInterruptWriter{ResponseWriter: w, interrupt: func() { interrupted.Store(true); f.mode.Store("revoked") }}, r)
			return
		}
		transferHandler.ServeHTTP(w, r)
	}))
	transferServer.TLS = &tls.Config{MinVersion: tls.VersionTLS12, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: clientCAs}
	transferServer.StartTLS()
	defer transferServer.Close()
	roots := x509.NewCertPool()
	roots.AddCert(transferServer.Certificate())
	connect := func(leaf tls.Certificate, token string) *wire.Client {
		t.Helper()
		c, e := wire.NewClient(transferServer.URL, roots, leaf, token)
		must(e)
		t.Cleanup(c.Close)
		return c
	}
	denyTransfer := func(c *wire.Client) {
		t.Helper()
		res, e := c.DownloadNativeResume(ctx, expected.binding, bind.InputDigest)
		if e == nil || len(res.Export) != 0 {
			res.Clear()
			t.Fatal("denied transfer returned native bytes")
		}
	}
	// A valid leaf/bearer alone is insufficient on malformed requests.
	rawClient := inferenceClient(t, transferServer, cert)
	for _, bad := range []struct {
		method, path, body string
		status             int
	}{
		{"GET", wire.NativeResumeTransferPath, "", 404},
		{"POST", wire.NativeResumeTransferPath + "?scope=old", "{}", 400},
		{"POST", wire.NativeResumeTransferPath, `{"executionId":"foreign"}`, 400},
		{"POST", wire.NativeResumeTransferPath, "{ }", 400},
	} {
		req, e := http.NewRequestWithContext(ctx, bad.method, transferServer.URL+bad.path, strings.NewReader(bad.body))
		must(e)
		req.Header.Set("Authorization", "Bearer "+secret.InteractiveBearer)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", wire.NativeResumeMediaType)
		res, e := rawClient.Do(req)
		must(e)
		io.Copy(io.Discard, res.Body)
		res.Body.Close()
		if res.StatusCode != bad.status {
			t.Fatalf("invalid transfer request status %d want %d", res.StatusCode, bad.status)
		}
	}
	denyTransfer(connect(cert, secret.LocalCapability))
	denyTransfer(connect(oldStageLeaf, secret.InteractiveBearer))
	f.mode.Store("revoked")
	denyTransfer(connect(cert, secret.InteractiveBearer))
	f.mode.Store("")
	var count int64
	must(admin.Model(&model.InteractiveResumeDelivery{}).Where("execution_id = ?", ref.ExecutionID).Count(&count).Error)
	if count != 0 {
		t.Fatal("denied transfer spent reservation")
	}
	transferClient := connect(cert, secret.InteractiveBearer)
	received, e := transferClient.DownloadNativeResume(ctx, expected.binding, bind.InputDigest)
	defer received.Clear()
	if interruptTransfer {
		if e == nil || len(received.Export) != 0 || !interrupted.Load() {
			t.Fatal("revoked transfer returned a complete frame or did not reach actual body")
		}
		f.mode.Store("")
	} else {
		must(e)
		if len(received.Export) == 0 || received.Header.Binding != expected.binding || received.Header.InputDigest != bind.InputDigest || bytes.Contains(received.Export, []byte(secret.InteractiveBearer)) || bytes.Contains(received.Export, []byte(githubAliceToken)) {
			t.Fatal("native transfer had wrong provenance or credential canary")
		}
		localBody, e := interactive.PrepareNativeImportBody(received.Export, received.Header.RuntimeID, received.Header.Anchor, modelPin.Alias, "/workspace/source")
		must(e)
		clear(localBody)
	}
	var delivery model.InteractiveResumeDelivery
	must(admin.Take(&delivery, "execution_id = ?", ref.ExecutionID).Error)
	if delivery.DeliveryID == uuid.Nil || delivery.WireBytes <= 0 || delivery.ExpiresMillis-delivery.ReservedMillis > 30000 {
		t.Fatal("wrong durable delivery reservation")
	}
	checkDelivery := func() error {
		return b.trustedTx(ctx, func(tx *gorm.DB) error {
			return keys.native.CheckNativeResumeDeliveryInTransaction(tx, delivery, pin, modelPin)
		})
	}
	must(checkDelivery())
	must(admin.Model(&model.InteractiveResumeDelivery{}).Where("execution_id = ?", ref.ExecutionID).Update("delivery_tag", strings.Repeat("0", 64)).Error)
	if checkDelivery() == nil {
		t.Fatal("changed delivery tag qualified")
	}
	must(admin.Model(&model.InteractiveResumeDelivery{}).Where("execution_id = ?", ref.ExecutionID).Update("delivery_tag", delivery.DeliveryTag).Error)
	must(checkDelivery())
	var ackReceipt wire.NativeResumeAckReceipt
	if interruptTransfer {
		must(admin.Model(&model.InteractiveResumeDeliverySent{}).Where("execution_id = ?", ref.ExecutionID).Count(&count).Error)
		if count != 0 {
			t.Fatal("interrupted transfer recorded positive sender proof")
		}
		must(admin.Model(&model.InteractiveResumeImportProof{}).Where("execution_id = ?", ref.ExecutionID).Count(&count).Error)
		if count != 0 {
			t.Fatal("interrupted transfer created import proof")
		}

	} else {
		var sent model.InteractiveResumeDeliverySent
		must(admin.Take(&sent, "execution_id = ?", ref.ExecutionID).Error)
		prefix, digest, _, e := wire.EncodeNativeResumePrefix(received.Header)
		must(e)
		clear(prefix)
		if sent.HeaderSHA256 != digest || sent.SentTag != received.Footer.SentTag || sent.ConfirmByMillis != received.Footer.ConfirmByMillis || sent.DeliveryTag != delivery.DeliveryTag || received.Header.DeliveryID != delivery.DeliveryID || received.Header.DeliveryTag != delivery.DeliveryTag || received.Header.ExportSHA256 != delivery.WireSHA256 || received.Header.ExportBytes != delivery.WireBytes {
			t.Fatal("positive sent receipt did not bind exact authenticated wire")
		}
		checkSent := func() error {
			return b.trustedTx(ctx, func(tx *gorm.DB) error {
				return keys.native.CheckNativeResumeDeliverySentInTransaction(tx, delivery, sent, pin, modelPin)
			})
		}
		must(checkSent())
		if e = b.trustedTx(ctx, func(tx *gorm.DB) error {
			_, err := keys.native.MarkNativeResumeDeliverySentInTransaction(tx, delivery, pin, modelPin, digest)
			return err
		}); e == nil {
			t.Fatal("sender proof recreated")
		}
		must(admin.Model(&model.InteractiveResumeDeliverySent{}).Where("execution_id = ?", ref.ExecutionID).Update("sent_tag", strings.Repeat("0", 64)).Error)
		if checkSent() == nil {
			t.Fatal("changed sender tag qualified")
		}
		must(admin.Model(&model.InteractiveResumeDeliverySent{}).Where("execution_id = ?", ref.ExecutionID).Update("sent_tag", sent.SentTag).Error)
		must(checkSent())
		// The broker fixture uses a synthetic previous native checkpoint.
		// Generate the pinned allowed monotonic timestamp change; the
		// real OpenCode launcher/import/ACK witness is exercised by the
		// separate actual pinned runner fixture. No native model called.
		var doc map[string]any
		dec := json.NewDecoder(bytes.NewReader(received.Export))
		dec.UseNumber()
		must(dec.Decode(&doc))
		times := doc["info"].(map[string]any)["time"].(map[string]any)
		oldUpdate, e := times["updated"].(json.Number).Int64()
		must(e)
		times["updated"] = json.Number(strconv.FormatInt(oldUpdate+1, 10))
		reExport, e := json.Marshal(doc)
		must(e)
		defer clear(reExport)
		ack := wire.NativeResumeAck{Header: received.Header, Footer: received.Footer, ReExport: reExport}
		directAck := func(client *http.Client, token string, a wire.NativeResumeAck, want int) {
			t.Helper()
			body, e := json.Marshal(a)
			must(e)
			defer clear(body)
			req, e := http.NewRequestWithContext(ctx, http.MethodPost, transferServer.URL+wire.NativeResumeAckPath, bytes.NewReader(body))
			must(e)
			req.Header.Set("Authorization", "Bearer "+token)
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Accept", "application/json")
			response, e := client.Do(req)
			must(e)
			io.Copy(io.Discard, response.Body)
			response.Body.Close()
			if response.StatusCode != want {
				t.Fatalf("native import ACK status %d want %d", response.StatusCode, want)
			}
		}
		directAck(inferenceClient(t, transferServer, oldStageLeaf), secret.InteractiveBearer, ack, 401)
		directAck(rawClient, secret.LocalCapability, ack, 403)
		forged := ack
		forged.Footer.SentTag = strings.Repeat("0", 64)
		directAck(rawClient, secret.InteractiveBearer, forged, 403)
		forged = ack
		forged.Header.RuntimeID = "ses_foreign"
		directAck(rawClient, secret.InteractiveBearer, forged, 403)
		doc["info"].(map[string]any)["title"] = "Altered synthetic title"
		forged = ack
		forged.ReExport, e = json.Marshal(doc)
		must(e)
		directAck(rawClient, secret.InteractiveBearer, forged, 403)
		clear(forged.ReExport)
		f.mode.Store("revoked")
		directAck(rawClient, secret.InteractiveBearer, ack, 403)
		f.mode.Store("")
		must(admin.Model(&model.InteractiveResumeImportProof{}).Where("execution_id = ?", ref.ExecutionID).Count(&count).Error)
		if count != 0 {
			t.Fatal("denied ACK created import proof")
		}
		imported, e := transferClient.AcknowledgeNativeResume(ctx, ack)
		must(e)
		ackReceipt = imported
		var row model.InteractiveResumeImportProof
		must(admin.Take(&row, "execution_id = ?", ref.ExecutionID).Error)
		exportSum := sha256.Sum256(reExport)
		if row.ImportTag != imported.ImportTag || row.DeliveryID != delivery.DeliveryID || row.SentTag != sent.SentTag || row.HeaderSHA256 != digest || row.ReExportSHA256 != hex.EncodeToString(exportSum[:]) || row.ReExportBytes != int64(len(reExport)) || row.GrantGeneration != pin.Generation {
			t.Fatal("import proof did not bind exact independently re-exported prior history")
		}
		checkImport := func() error {
			return b.trustedTx(ctx, func(tx *gorm.DB) error {
				return keys.native.CheckNativeResumeImportProofInTransaction(tx, delivery, sent, row, pin, modelPin)
			})
		}
		must(checkImport())
		must(admin.Model(&model.InteractiveResumeImportProof{}).Where("execution_id = ?", ref.ExecutionID).Update("import_tag", strings.Repeat("0", 64)).Error)
		if checkImport() == nil {
			t.Fatal("tampered import proof accepted")
		}
		must(admin.Model(&model.InteractiveResumeImportProof{}).Where("execution_id = ?", ref.ExecutionID).Update("import_tag", row.ImportTag).Error)
		must(checkImport())
		if _, e = transferClient.AcknowledgeNativeResume(ctx, ack); e == nil {
			t.Fatal("client retried import ACK")
		}
		directAck(rawClient, secret.InteractiveBearer, ack, 403)
	}
	// A repeat is denied locally and independently by the durable server,
	// including after a revoked or incomplete body transfer.
	denyTransfer(transferClient)
	denyTransfer(connect(cert, secret.InteractiveBearer))
	reserveCall(secret.InteractiveBearer, 403)
	openCall(secret.InteractiveBearer, 403)
	if admin.Dialector.Name() == "postgres" {
		if e = b.db.Exec("UPDATE interactive_resume_deliveries SET delivery_tag='' WHERE FALSE").Error; e == nil {
			t.Fatal("control can alter delivery receipt")
		}
		if e = b.db.Exec("DELETE FROM interactive_resume_deliveries WHERE FALSE").Error; e == nil {
			t.Fatal("control can erase spent delivery")
		}
		if e = b.db.Exec("UPDATE interactive_resume_delivery_sents SET sent_tag='' WHERE FALSE").Error; e == nil {
			t.Fatal("control can alter positive sender proof")
		}
		if e = b.db.Exec("DELETE FROM interactive_resume_delivery_sents WHERE FALSE").Error; e == nil {
			t.Fatal("control can erase positive sender proof")
		}
		if e = b.db.Exec("UPDATE interactive_resume_import_proofs SET import_tag='' WHERE FALSE").Error; e == nil {
			t.Fatal("control can alter import proof")
		}
		if e = b.db.Exec("DELETE FROM interactive_resume_import_proofs WHERE FALSE").Error; e == nil {
			t.Fatal("control can erase import proof")
		}

	}

	if _, e = b.qualifyCompletedResumeStage(ctx, ref, keys); e == nil {
		t.Fatal("starting stage authorization accepted live runtime")
	}
	// Actual ordinary inference endpoint remains closed even for model
	// discovery until a separate pre-import readiness path is installed.
	handler, e := b.newInteractiveInferenceHandler(verifier, keys.runtime)
	must(e)
	infer := httptest.NewUnstartedServer(handler)
	infer.TLS = &tls.Config{MinVersion: tls.VersionTLS12, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: clientCAs}
	infer.StartTLS()
	defer infer.Close()
	req, e := http.NewRequestWithContext(ctx, http.MethodGet, infer.URL+"/v1/models", nil)
	must(e)
	req.Header.Set("Authorization", "Bearer "+secret.InteractiveBearer)
	response, e := inferenceClient(t, infer, cert).Do(req)
	must(e)
	response.Body.Close()
	if response.StatusCode != 403 {
		t.Fatalf("ordinary inference admitted resume %d", response.StatusCode)
	}
	for _, table := range []any{&model.InteractiveCursor{}, &model.InteractiveNativeSession{}, &model.InteractiveCommand{}, &model.InteractiveEvent{}, &model.InteractivePermission{}, &model.InferenceAttempt{}} {
		var n int64
		must(admin.Model(table).Where("execution_id = ?", ref.ExecutionID).Count(&n).Error)
		if n != 0 {
			t.Fatal("qualification created new activity")
		}
	}
	initializeCall := func(path, token string, receipt wire.NativeResumeAckReceipt, want int) {
		t.Helper()
		data, e := json.Marshal(receipt)
		must(e)
		req, e := http.NewRequestWithContext(ctx, http.MethodPost, srv.URL+path, bytes.NewReader(data))
		must(e)
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Content-Type", "application/json")
		response, e := client.Do(req)
		must(e)
		io.Copy(io.Discard, response.Body)
		response.Body.Close()
		if response.StatusCode != want {
			t.Fatalf("private history initialization %d want %d", response.StatusCode, want)
		}
	}
	initializedCall := func(c *http.Client, token string, want int) {
		t.Helper()
		req, e := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL+"/fixture-initialized", nil)
		must(e)
		req.Header.Set("Authorization", "Bearer "+token)
		response, e := c.Do(req)
		must(e)
		io.Copy(io.Discard, response.Body)
		response.Body.Close()
		if response.StatusCode != want {
			t.Fatalf("initialized resume qualification %d want %d", response.StatusCode, want)
		}
	}
	activationCall := func(c *http.Client, path, token string, want int) {
		t.Helper()
		req, e := http.NewRequestWithContext(ctx, http.MethodPost, srv.URL+path, nil)
		must(e)
		req.Header.Set("Authorization", "Bearer "+token)
		response, e := c.Do(req)
		must(e)
		body, e := io.ReadAll(response.Body)
		response.Body.Close()
		must(e)
		if response.StatusCode != want || len(body) != 0 {
			t.Fatalf("private resume activation %d want %d", response.StatusCode, want)
		}
	}
	activationCall(client, "/fixture-activation", secret.InteractiveBearer, 403)
	initializedCall(client, secret.InteractiveBearer, 403)
	if interruptTransfer {
		var n int64
		must(admin.Model(&model.InteractiveResumeActivationProof{}).Where("execution_id = ?", ref.ExecutionID).Count(&n).Error)
		if n != 0 {
			t.Fatal("interrupted transfer has activation proof")
		}
		initializeCall("/fixture-history", secret.InteractiveBearer, wire.NativeResumeAckReceipt{DeliveryID: delivery.DeliveryID, ImportTag: strings.Repeat("a", 64), ImportedMillis: now.UnixMilli()}, 403)
		return
	}
	var oldCursor model.InteractiveCursor
	must(admin.Take(&oldCursor, "execution_id = ?", expected.intent.PredecessorExecutionID).Error)
	forgedReceipt := ackReceipt
	forgedReceipt.ImportTag = strings.Repeat("0", 64)
	initializeCall("/fixture-history", secret.InteractiveBearer, forgedReceipt, 403)
	initializeCall("/fixture-history", secret.LocalCapability, ackReceipt, 403)
	f.mode.Store("revoked")
	initializeCall("/fixture-history", secret.InteractiveBearer, ackReceipt, 403)
	f.mode.Store("")
	initializeCall("/fixture-history-rollback", secret.InteractiveBearer, ackReceipt, 204)
	for _, table := range []any{&model.InteractiveCursor{}, &model.InteractiveNativeSession{}} {
		var n int64
		must(admin.Model(table).Where("execution_id = ?", ref.ExecutionID).Count(&n).Error)
		if n != 0 {
			t.Fatal("rollback left partial initialization")
		}
	}
	initializeCall("/fixture-history", secret.InteractiveBearer, ackReceipt, 204)
	activationCall(client, "/fixture-activation", secret.LocalCapability, 403)
	activationCall(inferenceClient(t, srv, wrongLeaf), "/fixture-activation", secret.InteractiveBearer, 403)
	f.mode.Store("revoked")
	activationCall(client, "/fixture-activation", secret.InteractiveBearer, 403)
	f.mode.Store("")
	activationCall(client, "/fixture-activation-rollback", secret.InteractiveBearer, 204)
	var activatedCount int64
	must(admin.Model(&model.InteractiveResumeActivationProof{}).Where("execution_id = ?", ref.ExecutionID).Count(&activatedCount).Error)
	if activatedCount != 0 {
		t.Fatal("rollback retained activation proof")
	}
	activationCall(client, "/fixture-activation", secret.InteractiveBearer, 204)
	activationCall(client, "/fixture-activation", secret.InteractiveBearer, 403)
	var activation model.InteractiveResumeActivationProof
	must(admin.Take(&activation, "execution_id = ?", ref.ExecutionID).Error)
	checkActivation := func() error {
		return b.trustedTx(ctx, func(tx *gorm.DB) error {
			got, e := keys.native.CheckNativeResumeActivationProofInTransaction(tx, pin, modelPin)
			if e != nil || got != activation {
				return ErrDenied
			}
			return nil
		})
	}
	must(checkActivation())
	if activation.ImportTag != ackReceipt.ImportTag || activation.ActivatedMillis < ackReceipt.ImportedMillis || activation.KeyID == "" || activation.InitialNativeTag == "" {
		t.Fatal("activation did not bind verified import and initial native state")
	}
	must(admin.Model(&model.InteractiveResumeActivationProof{}).Where("execution_id = ?", ref.ExecutionID).Update("activation_tag", strings.Repeat("0", 64)).Error)
	if checkActivation() == nil {
		t.Fatal("forged activation accepted")
	}
	must(admin.Model(&model.InteractiveResumeActivationProof{}).Where("execution_id = ?", ref.ExecutionID).Update("activation_tag", activation.ActivationTag).Error)
	must(checkActivation())
	if e = b.db.Exec("UPDATE interactive_resume_activation_proofs SET activation_tag='' WHERE FALSE").Error; e == nil {
		t.Fatal("control can update immutable activation")
	}
	if e = b.db.Exec("DELETE FROM interactive_resume_activation_proofs WHERE FALSE").Error; e == nil {
		t.Fatal("control can delete immutable activation")
	}
	initializedCall(client, secret.InteractiveBearer, 204)
	initializedCall(client, secret.LocalCapability, 403)
	f.mode.Store("revoked")
	initializedCall(client, secret.InteractiveBearer, 403)
	f.mode.Store("")
	initializeCall("/fixture-history", secret.InteractiveBearer, ackReceipt, 403)
	var newCursor, preserved model.InteractiveCursor
	must(admin.Take(&newCursor, "execution_id = ?", ref.ExecutionID).Error)
	must(admin.Take(&preserved, "execution_id = ?", expected.intent.PredecessorExecutionID).Error)
	if newCursor.Ordinal != 2 || newCursor.OriginSequence != oldCursor.LastSequence || newCursor.ReplayFloor != oldCursor.LastSequence || newCursor.LastSequence != oldCursor.LastSequence || newCursor.OriginCommandSequence != oldCursor.LastCommandSequence || newCursor.LastCommandSequence != oldCursor.LastCommandSequence || preserved.LastSequence != oldCursor.LastSequence || preserved.LastCommandSequence != oldCursor.LastCommandSequence || preserved.ReplayFloor != oldCursor.ReplayFloor {
		t.Fatal("initialization altered prior history or reset watermark")
	}
	var sent model.InteractiveResumeDeliverySent
	var imported model.InteractiveResumeImportProof
	must(admin.Take(&sent, "execution_id = ?", ref.ExecutionID).Error)
	must(admin.Take(&imported, "execution_id = ?", ref.ExecutionID).Error)
	inspect := func() error {
		return b.trustedTx(ctx, func(tx *gorm.DB) error {
			init, e := keys.native.InspectNativeResumeInitializationInTransaction(tx, delivery, sent, imported, pin, modelPin)
			if e != nil {
				return e
			}
			if init.ExecutionID != ref.ExecutionID || init.Ordinal != 2 || init.ImportTag != ackReceipt.ImportTag {
				return ErrDenied
			}
			return nil
		})
	}
	must(inspect())
	must(admin.Model(&model.InteractiveCursor{}).Where("execution_id = ?", ref.ExecutionID).Update("checkpoint_id", uuid.New()).Error)
	if inspect() == nil {
		t.Fatal("tampered immutable segment lineage accepted")
	}
	initializedCall(client, secret.InteractiveBearer, 403)
	must(admin.Model(&model.InteractiveCursor{}).Where("execution_id = ?", ref.ExecutionID).Update("checkpoint_id", expected.intent.CheckpointID).Error)
	must(inspect())
	must(admin.Model(&model.InteractiveResumeImportProof{}).Where("execution_id = ?", ref.ExecutionID).Update("import_tag", strings.Repeat("0", 64)).Error)
	initializedCall(client, secret.InteractiveBearer, 403)
	must(admin.Model(&model.InteractiveResumeImportProof{}).Where("execution_id = ?", ref.ExecutionID).Update("import_tag", imported.ImportTag).Error)
	var oldNative model.InteractiveNativeCheckpoint
	must(admin.Take(&oldNative, "execution_id = ?", expected.intent.PredecessorExecutionID).Error)
	changed := append([]byte(nil), oldNative.Ciphertext...)
	changed[0] ^= 1
	must(admin.Model(&model.InteractiveNativeCheckpoint{}).Where("execution_id = ?", expected.intent.PredecessorExecutionID).Update("ciphertext", changed).Error)
	initializedCall(client, secret.InteractiveBearer, 403)
	must(admin.Model(&model.InteractiveNativeCheckpoint{}).Where("execution_id = ?", expected.intent.PredecessorExecutionID).Update("ciphertext", oldNative.Ciphertext).Error)
	initializedCall(client, secret.InteractiveBearer, 204)
	call(client, secret.InteractiveBearer, 403)
	// The existing ordinary journal still deliberately rejects mixed
	// history and must not replay the initial prompt on the new execution.
	journal, e := interactive.NewJournal(b.db, keys.native)
	must(e)
	scope := interactive.Scope(pin.Binding.Scope)
	if _, e = journal.AdmitInitialMessage(ctx, func(*gorm.DB) (interactive.Scope, string, error) { return scope, "must not replay initial prompt", nil }); e == nil {
		t.Fatal("ordinary initial prompt replay admitted")
	}
	for _, sc := range []interactive.Scope{scope, expected.predecessor.native.Scope.Scope} {
		page, e := journal.Replay(ctx, sc, 0, func(*gorm.DB, model.Scope, uuid.UUID) error { return nil })
		if e == nil || len(page.Items) != 0 {
			t.Fatal("ordinary mixed replay exposed history")
		}
	}
	if v, e := journal.NativeSession(ctx, func(*gorm.DB) (interactive.NativeScope, error) {
		return interactive.NativeScope{Scope: scope, Generation: pin.Generation}, nil
	}); e == nil || v != nil {
		t.Fatal("ordinary native binding exposed initialized history")
	}
	for _, table := range []any{&model.InteractiveCommand{}, &model.InteractiveEvent{}, &model.InteractivePermission{}, &model.InferenceAttempt{}} {
		var n int64
		must(admin.Model(table).Where("execution_id = ?", ref.ExecutionID).Count(&n).Error)
		if n != 0 {
			t.Fatal("initialization admitted activity")
		}
	}
}

// Test-only actual response writer witness. The first write is the
// canonical prefix; revocation is flipped on the first payload write,
// before the sender can reauthorize and commit its final footer.
type resumeTransferInterruptWriter struct {
	http.ResponseWriter
	writes    int
	interrupt func()
}

func (w *resumeTransferInterruptWriter) Write(p []byte) (int, error) {
	n, e := w.ResponseWriter.Write(p)
	w.writes++
	if w.writes == 2 && n > 0 {
		w.interrupt()
	}
	return n, e
}
func (w *resumeTransferInterruptWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }
