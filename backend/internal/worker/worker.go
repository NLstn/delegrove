package worker

import (
	"context"
	"errors"
	"log"
	"time"

	"github.com/nlstn/delegrove/backend/internal/model"
	"github.com/nlstn/delegrove/backend/internal/runner"
	"gorm.io/gorm"
)

type Worker struct {
	DB      *gorm.DB
	Runner  runner.Runner
	Timeout time.Duration
}

func (w Worker) Run(ctx context.Context) {
	ticker := time.NewTicker(500 * time.Millisecond)
	defer ticker.Stop()
	for {
		if ctx.Err() != nil {
			return
		}
		if err := w.step(ctx); err != nil && !errors.Is(err, gorm.ErrRecordNotFound) {
			log.Printf("worker: %v", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func (w Worker) step(ctx context.Context) error {
	var s model.Session
	var e model.Execution
	// Single-worker MVP. Conditional status update also prevents double-claim.
	err := w.DB.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		if err := tx.Where("status = ? AND runner_mode = ?", model.Queued, w.Runner.Mode()).Order("created_at").First(&s).Error; err != nil {
			return err
		}
		result := tx.Model(&model.Session{}).Where("id = ? AND status = ?", s.ID, model.Queued).Update("status", model.Running)
		if result.Error != nil {
			return result.Error
		}
		if result.RowsAffected != 1 {
			return gorm.ErrRecordNotFound
		}
		if err := tx.Where("session_id = ? AND status = ?", s.ID, model.Queued).First(&e).Error; err != nil {
			return err
		}
		now := time.Now()
		if err := tx.Model(&e).Updates(map[string]any{"status": model.Running, "started_at": now}).Error; err != nil {
			return err
		}
		return model.Event(tx, s.ID, e.ID, "status", "Execution started")
	})
	if err != nil {
		return err
	}

	runCtx, cancel := context.WithTimeout(ctx, w.Timeout)
	defer cancel()
	stopped := make(chan struct{})
	go func() {
		ticker := time.NewTicker(300 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-stopped:
				return
			case <-runCtx.Done():
				return
			case <-ticker.C:
				var current model.Session
				if err := w.DB.Select("status").First(&current, "id = ?", s.ID).Error; err == nil && current.Status == model.CancelRequested {
					cancel()
					return
				}
			}
		}
	}()
	count := 0
	runErr := w.Runner.Run(runCtx, s, e, func(line string) {
		// Bound stored output per execution; logs may contain sensitive project data.
		if count >= 500 {
			return
		}
		count++
		if err := model.Event(w.DB, s.ID, e.ID, "output", line); err != nil {
			log.Printf("store event: %v", err)
		}
	})
	close(stopped)
	return w.DB.Transaction(func(tx *gorm.DB) error {
		status := model.Succeeded
		message := "Execution finished"
		if runErr != nil {
			status = model.Failed
			message = "Execution failed or timed out"
		}
		// Serialize against cancellation by a conditional update.
		result := tx.Model(&model.Session{}).Where("id = ? AND status = ?", s.ID, model.Running).Update("status", status)
		if result.Error != nil {
			return result.Error
		}
		if result.RowsAffected == 0 {
			status = model.Cancelled
			message = "Execution cancelled"
			result = tx.Model(&model.Session{}).Where("id = ? AND status = ?", s.ID, model.CancelRequested).Update("status", status)
			if result.Error != nil {
				return result.Error
			}
			if result.RowsAffected != 1 {
				return errors.New("unexpected session state")
			}
		}
		now := time.Now()
		if err := tx.Model(&e).Updates(map[string]any{"status": status, "finished_at": now}).Error; err != nil {
			return err
		}
		return model.Event(tx, s.ID, e.ID, "status", message)
	})
}
