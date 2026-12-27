package leaseworker

import (
	"context"
	"errors"
	"log"
	"time"

	"github.com/nlstn/delegrove/backend/internal/model"
	"github.com/nlstn/delegrove/backend/internal/sandbox/hostlimits"
	"github.com/nlstn/delegrove/backend/internal/sandbox/verification"
)

// ProbeWorker is a trusted coordinator for fixed synthetic workloads only.
// Its constructor requires the opaque result of actual verification in this
// process and an exactly matching queue partition. It has no method to load
// a user task, repository contents, arguments, or provider credentials.
type ProbeWorker struct {
	verified    *verification.Verified
	coordinator probeCoordinator
}

func NewProbeWorker(ctx context.Context, store *Store, verified *verification.Verified, usageObservations string) (*ProbeWorker, error) {
	if store == nil || verified == nil || verified.Binding() == "" || verified.Binding() != store.probeBinding {
		return nil, ErrExternalUncertain
	}
	c, r, err := verified.Recheck(ctx)
	if err != nil {
		return nil, err
	}
	if usageObservations != "" {
		if err := hostlimits.ValidateFile(usageObservations); err != nil {
			return nil, err
		}
	}
	provider := kubernetesProbeProvider{controller: c, installation: r, binding: verified.Binding(), usageObservations: usageObservations}
	return &ProbeWorker{verified: verified, coordinator: probeCoordinator{store: store, provider: provider}}, nil
}

func (w *ProbeWorker) Run(ctx context.Context) {
	ticker := time.NewTicker(400 * time.Millisecond)
	defer ticker.Stop()
	for ctx.Err() == nil {
		// Previously bound attempts may still be recovered/cleaned up
		// if the current static admission or network policy has drifted.
		// Never activate nor create in a recovery attempt.
		if err := w.coordinator.recoverOne(ctx); err != nil && !errors.Is(err, ErrIdle) && ctx.Err() == nil {
			log.Print("synthetic sandbox worker: recovery deferred")
		}
		// No Kubernetes policy reads are needed for an idle queue.
		var queued int64
		if err := w.coordinator.store.db.WithContext(ctx).Model(&model.Session{}).Where("runner_mode = ? AND execution_adapter = ? AND execution_binding = ? AND status = ?", "shared", KubernetesProbeAdapter, w.verified.Binding(), model.Queued).Count(&queued).Error; err != nil {
			if ctx.Err() == nil {
				log.Print("synthetic sandbox worker: queue unavailable")
			}
		} else if queued > 0 {
			if _, _, err := w.verified.Recheck(ctx); err != nil {
				if ctx.Err() == nil {
					log.Print("synthetic sandbox worker: installation changed; new claims refused")
				}
			} else if err = w.coordinator.runOne(ctx); err != nil && !errors.Is(err, ErrIdle) && ctx.Err() == nil {
				log.Print("synthetic sandbox worker: attempt deferred or lease lost")
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}
