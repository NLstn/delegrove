package runner

import (
	"context"
	"errors"

	"github.com/nlstn/delegrove/backend/internal/interactive"
	wire "github.com/nlstn/delegrove/backend/internal/interactivewire"
)

// Restored runtime failures carry only a fixed stage and error class for
// operational diagnostics. Never output the underlying error text, native
// export, request body, provider response, credential or workspace path.
type restoredRuntimeFailure struct {
	stage string
	cause error
}

func (e *restoredRuntimeFailure) Error() string { return "private restored runtime failed: " + e.stage }
func (e *restoredRuntimeFailure) Unwrap() error { return e.cause }
func restoredFailure(stage string, e error) error {
	if e == nil {
		e = errWorkspaceInteractive
	}
	var known *restoredRuntimeFailure
	if errors.As(e, &known) {
		return e
	}
	return &restoredRuntimeFailure{stage, e}
}
func RestoredRuntimeFailureCode(e error) string {
	stage := "configuration"
	var known *restoredRuntimeFailure
	if errors.As(e, &known) {
		stage = known.stage
	}
	kind := "failed"
	switch {
	case errors.Is(e, context.DeadlineExceeded):
		kind = "deadline"
	case errors.Is(e, context.Canceled):
		kind = "cancelled"
	case errors.Is(e, interactive.ErrDenied):
		kind = "denied"
	case errors.Is(e, interactive.ErrUnavailable):
		kind = "unavailable"
	case errors.Is(e, interactive.ErrAmbiguous):
		kind = "ambiguous"
	case errors.Is(e, wire.ErrInvalid):
		kind = "invalid"
	}
	return stage + "-" + kind
}
