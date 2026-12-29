package runner

import (
	"context"
	"errors"
	"slices"
	"time"

	"github.com/google/uuid"
	"github.com/nlstn/delegrove/backend/internal/interactive"
)

var errOpenCodePermissionUnprojectable = errors.New("private OpenCode permission request has no qualified safe projection")

// Exact private projection of pinned native read requests. This is not a
// trusted authorization or path confinement check.
type openCodeReadPermission struct {
	runtimeID string
	resources []string
}

func projectOpenCodeReadPermission(p openCodePending, canaries [][]byte) (openCodeReadPermission, error) {
	projection, err := interactive.QualifyReadPermission(p.id, p.action, p.resources, canaries)
	if err != nil {
		return openCodeReadPermission{}, errOpenCodePermissionUnprojectable
	}
	return openCodeReadPermission{projection.RuntimeID, projection.Resources}, nil
}

// replyQualifiedReadPermission permits one native reply only after reading
// the exact current pending request. The guard must come from the trusted
// control and recheck execution, lease/fence, upstream access and claim.
// A positive 204 is a native admission witness, not tool execution proof;
// errors are indeterminate and must never cause automatic re-dispatch.
func (s *openCodeServerSession) replyQualifiedReadPermission(ctx context.Context, d interactive.PermissionDelivery, canaries [][]byte, guard func(context.Context) error) error {
	if guard == nil || d.ID == uuid.Nil || d.PermissionID == uuid.Nil || d.Sequence <= 0 || time.Now().UnixMilli() >= d.ExpiresMillis || (d.Decision != "once" && d.Decision != "reject") {
		return errOpenCodePermissionUnprojectable
	}
	pending, err := s.pending(ctx)
	if err != nil {
		return err
	}
	for _, p := range pending {
		if p.id != d.Request.RuntimeID {
			continue
		}
		projection, err := projectOpenCodeReadPermission(p, canaries)
		if err != nil || !slices.Equal(projection.resources, d.Request.Resources) {
			return errOpenCodePermissionUnprojectable
		}
		if guard(ctx) != nil || ctx.Err() != nil || time.Now().UnixMilli() >= d.ExpiresMillis {
			return errOpenCodePermissionUnprojectable
		}
		return s.reply(ctx, p.id, d.Decision)
	}
	return errOpenCodePermissionUnprojectable
}
