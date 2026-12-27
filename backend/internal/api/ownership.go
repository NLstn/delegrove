package api

import (
	"context"
	"errors"
	"net/http"
	"regexp"

	"github.com/google/uuid"
	"github.com/nlstn/delegrove/backend/internal/model"
	odata "github.com/nlstn/go-odata"
	"gorm.io/gorm"
)

// Only the documented root sets and direct navigation paths are exposed.
// This also excludes $all, $crossjoin, $entity, async and arbitrary path aliases.
var rootRead = regexp.MustCompile(`^/odata/(Profiles|Sessions|Executions|SessionEvents)(?:\(([0-9a-fA-F-]{36})\))?(?:/(Profile|Executions|Events|\$count))?(?:/(\$count))?$`)

func allowRead(w http.ResponseWriter, r *http.Request, db *gorm.DB, scope model.Scope) bool {
	if r.URL.Path == "/odata/" || r.URL.Path == "/odata/$metadata" {
		return true
	}
	m := rootRead.FindStringSubmatch(r.URL.Path)
	if m == nil {
		problem(w, 405, "MethodNotAllowed", "This read path is not supported.")
		return false
	}
	// The regex captures a root set, optional key, optional navigation/count,
	// and an optional final count. No other path shapes reach the library.
	valid := false
	switch m[3] {
	case "":
		valid = m[4] == ""
	case "$count":
		valid = m[2] == "" && m[4] == ""
	case "Profile":
		valid = m[1] == "Sessions" && m[2] != "" && m[4] == ""
	case "Executions":
		valid = m[1] == "Sessions" && m[2] != ""
	case "Events":
		valid = (m[1] == "Sessions" || m[1] == "Executions") && m[2] != ""
	}
	if !valid {
		problem(w, 405, "MethodNotAllowed", "This read path is not supported.")
		return false
	}
	if m[2] == "" {
		return true
	}
	return checkKey(w, r, db, scope, m[1], m[2])
}
func checkKey(w http.ResponseWriter, r *http.Request, db *gorm.DB, scope model.Scope, set, key string) bool {
	id, err := uuid.Parse(key)
	if err != nil {
		problem(w, 404, "NotFound", "Resource not found.")
		return false
	}
	q := db.WithContext(r.Context())
	switch set {
	case "Sessions":
		q = scope.Rows(q.Model(&model.Session{}))
	case "Executions":
		q = scope.Rows(q.Model(&model.Execution{}))
	case "SessionEvents":
		q = scope.Rows(q.Model(&model.SessionEvent{}))
	case "Profiles":
		q = scope.Profiles(q.Model(&model.Profile{}))
	default:
		problem(w, 404, "NotFound", "Resource not found.")
		return false
	}
	var count int64
	if err := q.Where("id = ?", id).Count(&count).Error; err != nil {
		problem(w, 500, "Unavailable", "Unable to verify resource access.")
		return false
	}
	if count != 1 {
		problem(w, 404, "NotFound", "Resource not found.")
		return false
	}
	return true
}

// Trusted context is populated only by the authenticated HTTP middleware.
// Collection filters are ANDed with client filters before pagination or aggregation.
// Keyed roots are also checked in the path allowlist before dispatch. The
// transactional action and update have additional owner checks on the actual row.
type ownershipPolicy struct{}

func (ownershipPolicy) Authorize(ctx odata.AuthContext, res odata.ResourceDescriptor, op odata.Operation) odata.Decision {
	scope, ok := ctx.Principal.(model.Scope)
	if !ok || !scope.Valid() {
		return odata.Deny("Access denied")
	}
	if op == odata.OperationMetadata {
		return odata.Allow()
	}
	switch res.EntitySetName {
	case "Profiles", "Executions", "SessionEvents", "Sessions":
		switch op {
		case odata.OperationQuery, odata.OperationRead:
			return odata.Allow()
		case odata.OperationCreate:
			if res.EntitySetName == "Sessions" {
				return odata.Allow()
			}
		case odata.OperationUpdate:
			if session, ok := res.Entity.(*model.Session); ok && res.EntitySetName == "Sessions" && scope.Owns(session) {
				return odata.Allow()
			}
		case odata.OperationAction:
			if res.EntitySetName == "Sessions" && len(res.PropertyPath) == 1 && res.PropertyPath[0] == "Cancel" {
				return odata.Allow()
			}
		}
	}
	return odata.Deny("Access denied")
}
func eq(name string, val any) *odata.FilterExpression {
	return &odata.FilterExpression{Property: name, Operator: "eq", Value: val}
}
func (ownershipPolicy) QueryFilter(ctx odata.AuthContext, res odata.ResourceDescriptor, _ odata.Operation) (*odata.FilterExpression, error) {
	scope, ok := ctx.Principal.(model.Scope)
	if !ok || !scope.Valid() {
		return nil, errors.New("access denied")
	}
	and := func(a, b *odata.FilterExpression) *odata.FilterExpression {
		return &odata.FilterExpression{Left: a, Right: b, Logical: "and"}
	}
	or := func(a, b *odata.FilterExpression) *odata.FilterExpression {
		return &odata.FilterExpression{Left: a, Right: b, Logical: "or"}
	}
	switch res.EntitySetName {
	case "Profiles":
		if scope.Local() {
			return and(eq("OwnerID", nil), and(eq("TeamID", nil), eq("SharedDefault", false))), nil
		}
		return or(and(eq("OwnerID", nil), or(eq("TeamID", scope.Team.String()), and(eq("TeamID", nil), eq("SharedDefault", true)))), and(eq("OwnerID", scope.Owner.String()), and(eq("TeamID", nil), eq("SharedDefault", false)))), nil
	case "Sessions", "Executions", "SessionEvents":
		if scope.Local() {
			return and(eq("OwnerID", nil), eq("TeamID", nil)), nil
		}
		return and(eq("OwnerID", scope.Owner.String()), eq("TeamID", scope.Team.String())), nil
	default:
		return nil, errors.New("access denied")
	}
}
func scopeContext(ctx context.Context, s model.Scope) context.Context {
	return context.WithValue(model.WithScope(ctx, s), odata.PrincipalContextKey, s)
}
