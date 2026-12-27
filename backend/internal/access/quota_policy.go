package access

import (
	"fmt"
	"slices"
	"time"

	"github.com/nlstn/delegrove/backend/internal/model"
)

const (
	PlatformUser    = "platform user ceiling"
	PlatformTeam    = "platform team ceiling"
	PersonalUser    = "cross-team user ceiling"
	TeamCeiling     = "team ceiling"
	PlatformDefault = "platform member default"
	TeamDefault     = "team member default"
	MemberException = "member exception"
)

var dimensions = []string{"active", "queued", "ratePerMinute", "runtimeSeconds", "cpuMilli", "memoryMiB"}

func number(n int64) *int64 { return &n }
func fields(l model.QuotaLimits) map[string]*int64 {
	return map[string]*int64{"active": l.Active, "queued": l.Queued, "ratePerMinute": l.RatePerMinute, "runtimeSeconds": l.RuntimeSeconds, "cpuMilli": l.CPUMilli, "memoryMiB": l.MemoryMiB}
}
func limits(sizes []string, active, queued, rate, runtime, cpu, memory int64) model.QuotaLimits {
	return model.QuotaLimits{AllowedSizes: sizes, Active: number(active), Queued: number(queued), RatePerMinute: number(rate), RuntimeSeconds: number(runtime), CPUMilli: number(cpu), MemoryMiB: number(memory)}
}
func DefaultPlatformQuota() model.PlatformQuotaConfig {
	return model.PlatformQuotaConfig{
		Sizes:       []model.RunnerSize{{Name: "small", Enabled: true, CPUMilli: 1000, MemoryMiB: 2048, ScratchMiB: 5120, Processes: 128, WeightMilli: 1000}, {Name: "medium", Enabled: true, CPUMilli: 2000, MemoryMiB: 4096, ScratchMiB: 10240, Processes: 256, WeightMilli: 2000}, {Name: "large", Enabled: false, CPUMilli: 4000, MemoryMiB: 8192, ScratchMiB: 20480, Processes: 512, WeightMilli: 4000}},
		UserCeiling: limits([]string{"small", "medium"}, 3, 15, 5, 3600, 6000, 12288), TeamCeiling: limits([]string{"small", "medium", "large"}, 10, 40, 20, 3600, 24000, 49152), MemberDefault: limits([]string{"small", "medium"}, 2, 5, 5, 1800, 4000, 8192),
	}
}

type ResolvedLimit struct {
	Value   int64    `json:"value"`
	Sources []string `json:"sources"`
}
type ResolvedScope struct {
	Limits       map[string]ResolvedLimit `json:"limits"`
	AllowedSizes []string                 `json:"allowedSizes"`
	SizeSources  []string                 `json:"sizeSources"`
}
type EffectiveSize struct {
	model.RunnerSize
	Allowed   bool     `json:"allowed"`
	BlockedBy []string `json:"blockedBy"`
}
type EffectiveQuota struct {
	User               ResolvedScope            `json:"user"`   // shared across memberships
	Team               ResolvedScope            `json:"team"`   // all members of this team
	Member             ResolvedScope            `json:"member"` // this user in this team
	Binding            map[string]ResolvedLimit `json:"binding"`
	Sizes              []EffectiveSize          `json:"sizes"`
	ExceptionExpiresAt *time.Time               `json:"exceptionExpiresAt,omitempty"`
}
type namedLimits struct {
	source string
	limits model.QuotaLimits
}

func minLimits(in []ResolvedLimit) ResolvedLimit {
	r := in[0]
	r.Sources = append([]string(nil), r.Sources...)
	for _, v := range in[1:] {
		if v.Value < r.Value {
			r = v
			r.Sources = append([]string(nil), v.Sources...)
		} else if v.Value == r.Value {
			for _, src := range v.Sources {
				if !slices.Contains(r.Sources, src) {
					r.Sources = append(r.Sources, src)
				}
			}
		}
	}
	return r
}
func intersect(a, b []string) []string {
	r := []string{}
	for _, x := range a {
		if slices.Contains(b, x) {
			r = append(r, x)
		}
	}
	return r
}
func ceiling(base, narrow namedLimits) ResolvedScope {
	r := ResolvedScope{Limits: map[string]ResolvedLimit{}, AllowedSizes: append([]string{}, base.limits.AllowedSizes...), SizeSources: []string{base.source}}
	if narrow.limits.AllowedSizes != nil {
		r.AllowedSizes = intersect(r.AllowedSizes, narrow.limits.AllowedSizes)
		r.SizeSources = append(r.SizeSources, narrow.source)
	}
	for _, k := range dimensions {
		a := ResolvedLimit{Value: *fields(base.limits)[k], Sources: []string{base.source}}
		if n := fields(narrow.limits)[k]; n != nil {
			a = minLimits([]ResolvedLimit{a, {Value: *n, Sources: []string{narrow.source}}})
		}
		r.Limits[k] = a
	}
	return r
}
func defaults(base, team, exception namedLimits) ResolvedScope {
	r := ResolvedScope{Limits: map[string]ResolvedLimit{}, AllowedSizes: append([]string{}, base.limits.AllowedSizes...), SizeSources: []string{base.source}}
	for _, p := range []namedLimits{team, exception} {
		if p.limits.AllowedSizes != nil {
			r.AllowedSizes = append([]string{}, p.limits.AllowedSizes...)
			r.SizeSources = []string{p.source}
		}
	}
	for _, k := range dimensions {
		v := ResolvedLimit{Value: *fields(base.limits)[k], Sources: []string{base.source}}
		for _, p := range []namedLimits{team, exception} {
			if x := fields(p.limits)[k]; x != nil {
				v = ResolvedLimit{Value: *x, Sources: []string{p.source}}
			}
		}
		r.Limits[k] = v
	}
	return r
}

// ResolveQuotaPolicy is pure. A caller reserving capacity must compare all
// three independent scopes, not just the display-only minimum (Binding).
func ResolveQuotaPolicy(p model.PlatformQuotaConfig, t model.TeamQuotaConfig, u model.QuotaLimits, e model.MemberQuotaConfig, now time.Time) (EffectiveQuota, error) {
	if err := validatePlatform(p); err != nil {
		return EffectiveQuota{}, err
	}
	effectiveException := model.QuotaLimits{}
	var expiry *time.Time
	if e.ExpiresAt != nil && now.Before(*e.ExpiresAt) {
		effectiveException = e.Limits
		expiry = e.ExpiresAt
	}
	r := EffectiveQuota{User: ceiling(namedLimits{PlatformUser, p.UserCeiling}, namedLimits{PersonalUser, u}), Team: ceiling(namedLimits{PlatformTeam, p.TeamCeiling}, namedLimits{TeamCeiling, t.Ceiling}), Member: defaults(namedLimits{PlatformDefault, p.MemberDefault}, namedLimits{TeamDefault, t.MemberDefault}, namedLimits{MemberException, effectiveException}), Binding: map[string]ResolvedLimit{}, Sizes: []EffectiveSize{}, ExceptionExpiresAt: expiry}
	for _, k := range dimensions {
		r.Binding[k] = minLimits([]ResolvedLimit{r.User.Limits[k], r.Team.Limits[k], r.Member.Limits[k]})
	}
	for _, size := range p.Sizes {
		v := EffectiveSize{RunnerSize: size, Allowed: true, BlockedBy: []string{}}
		if !size.Enabled {
			v.BlockedBy = append(v.BlockedBy, "platform size disabled")
		}
		// Explain the exact list that excludes a size, not merely the scope name.
		for _, n := range []namedLimits{{PlatformUser, p.UserCeiling}, {PersonalUser, u}, {PlatformTeam, p.TeamCeiling}, {TeamCeiling, t.Ceiling}} {
			if n.limits.AllowedSizes != nil && !slices.Contains(n.limits.AllowedSizes, size.Name) {
				v.BlockedBy = append(v.BlockedBy, n.source)
			}
		}
		if !slices.Contains(r.Member.AllowedSizes, size.Name) {
			v.BlockedBy = append(v.BlockedBy, r.Member.SizeSources...)
		}
		for _, need := range []struct {
			k     string
			value int64
		}{{"cpuMilli", size.CPUMilli}, {"memoryMiB", size.MemoryMiB}} {
			if need.value > r.Binding[need.k].Value {
				for _, source := range r.Binding[need.k].Sources {
					v.BlockedBy = append(v.BlockedBy, fmt.Sprintf("%s (%s)", source, need.k))
				}
			}
		}
		v.Allowed = len(v.BlockedBy) == 0
		r.Sizes = append(r.Sizes, v)
	}
	return r, nil
}
func validateLimits(l model.QuotaLimits, known map[string]bool, complete bool) error {
	if complete && l.AllowedSizes == nil {
		return ErrInvalid
	}
	seen := map[string]bool{}
	for _, size := range l.AllowedSizes {
		if !known[size] || seen[size] {
			return ErrInvalid
		}
		seen[size] = true
	}
	for _, v := range fields(l) {
		if v == nil {
			if complete {
				return ErrInvalid
			}
			continue
		}
		if *v < 0 || *v > 1000000000 {
			return ErrInvalid
		}
	}
	return nil
}
func knownSizes(sizes []model.RunnerSize) map[string]bool {
	m := map[string]bool{}
	for _, s := range sizes {
		m[s.Name] = true
	}
	return m
}
func validatePlatform(p model.PlatformQuotaConfig) error {
	if len(p.Sizes) == 0 || len(p.Sizes) > 20 {
		return ErrInvalid
	}
	known := map[string]bool{}
	for _, s := range p.Sizes {
		if !teamSlug.MatchString(s.Name) || len(s.Name) > 32 || known[s.Name] || s.CPUMilli <= 0 || s.CPUMilli > 1000000 || s.MemoryMiB <= 0 || s.MemoryMiB > 100000000 || s.ScratchMiB <= 0 || s.ScratchMiB > 1000000000 || s.Processes <= 0 || s.Processes > 1000000 || s.WeightMilli < 0 || s.WeightMilli > 100000 {
			return ErrInvalid
		}
		known[s.Name] = true
	}
	for _, l := range []model.QuotaLimits{p.UserCeiling, p.TeamCeiling, p.MemberDefault} {
		if err := validateLimits(l, known, true); err != nil {
			return err
		}
	}
	return nil
}
func withinPlatform(l model.QuotaLimits, ceilings ...model.QuotaLimits) error {
	for _, ceiling := range ceilings {
		for k, v := range fields(l) {
			if v != nil && fields(ceiling)[k] != nil && *v > *fields(ceiling)[k] {
				return fmt.Errorf("%w: %s exceeds platform ceiling", ErrInvalid, k)
			}
		}
		if l.AllowedSizes != nil {
			for _, size := range l.AllowedSizes {
				if ceiling.AllowedSizes != nil && !slices.Contains(ceiling.AllowedSizes, size) {
					return fmt.Errorf("%w: runner size exceeds platform allowance", ErrInvalid)
				}
			}
		}
	}
	return nil
}
