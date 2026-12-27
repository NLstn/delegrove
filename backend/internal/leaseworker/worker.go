package leaseworker

import (
	"context"
	"errors"
	"log"
	"time"

	"github.com/nlstn/delegrove/backend/internal/model"
	"github.com/nlstn/delegrove/backend/internal/runner"
)

// Worker uses only the deterministic, in-process demo simulation. It never
// clones source, invokes an agent, creates containers or contacts a provider.
type Worker struct {
	Store     *Store
	phaseHook func(string)
}

func (w Worker) Run(ctx context.Context) {
	ticker := time.NewTicker(400 * time.Millisecond)
	defer ticker.Stop()
	for ctx.Err() == nil {
		if err := w.Store.ReconcileOne(ctx); err != nil && !errors.Is(err, ErrIdle) && ctx.Err() == nil {
			log.Print("demo worker: reconciliation deferred")
		}
		if err := w.Step(ctx); err != nil && !errors.Is(err, ErrIdle) && ctx.Err() == nil {
			log.Print("demo worker: attempt deferred or lease lost")
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}
func (w Worker) phase(name string) {
	if w.phaseHook != nil {
		w.phaseHook(name)
	}
}
func (w Worker) Step(ctx context.Context) error {
	c, guard, err := w.Store.ClaimNext(ctx)
	if err != nil {
		return err
	}
	defer guard.Close()
	w.phase(Starting)
	// The run and heartbeat use one cancellation domain; after lease loss the
	// runner returns and we intentionally leave the row for reconciliation.
	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	stop, err := w.Store.Start(runCtx, c)
	if err != nil {
		return err
	}
	if stop == "" {
		w.phase(Executing)
		// A bounded context is a second deadline guard; database time remains the
		// authority in heartbeat, output and finalization transactions.
		// Bound by the persisted admitted runtime (database clock remains authoritative).
		elapsedBudget := c.RunBudget
		if elapsedBudget > w.Store.timeout {
			elapsedBudget = w.Store.timeout
		}
		deadlineCtx, deadlineCancel := context.WithTimeout(runCtx, elapsedBudget)
		defer deadlineCancel()
		done := make(chan error, 1)
		go func() {
			done <- (runner.Demo{}).Run(deadlineCtx, c.Session, c.Execution, func(line string) {
				if err := w.Store.Emit(deadlineCtx, c, line); err != nil {
					deadlineCancel()
				}
			})
		}()
		ticker := time.NewTicker(w.Store.ttl / 3)
		defer ticker.Stop()
		var lost error
		result := model.Succeeded
	loop:
		for {
			select {
			case err := <-done:
				if err != nil {
					result = model.Failed
				}
				break loop
			case <-ticker.C:
				checkCtx, cc := context.WithTimeout(context.Background(), w.Store.ttl/3)
				aliveErr := guard.alive(checkCtx)
				var reason string
				if aliveErr == nil {
					reason, aliveErr = w.Store.Heartbeat(checkCtx, c)
				}
				cc()
				if aliveErr != nil {
					lost = aliveErr
					deadlineCancel()
					<-done
					break loop
				}
				if reason != "" {
					result = reason
					deadlineCancel()
					<-done
					break loop
				}
			case <-deadlineCtx.Done():
				result = model.Failed
				<-done
				break loop
			}
		}
		if lost != nil {
			return lost
		}
		stop = result
	}
	cleanupCtx, cc := context.WithTimeout(context.Background(), w.Store.ttl/2)
	defer cc()
	if err = guard.alive(cleanupCtx); err != nil {
		return err
	}
	if err = w.Store.BeginCleanup(cleanupCtx, c, stop); err != nil {
		return err
	}
	w.phase(Cleaning)
	// Demo has no external workload. The goroutine has joined; cleanup is complete.
	return w.Store.Finish(cleanupCtx, c)
}
