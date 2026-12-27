package access

import (
	"github.com/nlstn/delegrove/backend/internal/model"
	"testing"
	"time"
)

func TestQuotaResolution(t *testing.T) {
	now := time.Now()
	future := now.Add(time.Hour)
	past := now.Add(-time.Hour)
	for _, tc := range []struct {
		name        string
		team        model.TeamQuotaConfig
		user        model.QuotaLimits
		exception   model.MemberQuotaConfig
		want        int64
		source      string
		sizeAllowed bool
	}{
		{name: "default", want: 2, source: PlatformDefault, sizeAllowed: true},
		{name: "exception replaces default not ceilings", team: model.TeamQuotaConfig{MemberDefault: model.QuotaLimits{Active: number(1)}}, exception: model.MemberQuotaConfig{Limits: model.QuotaLimits{Active: number(5)}, ExpiresAt: &future}, want: 3, source: PlatformUser, sizeAllowed: true},
		{name: "expired exception", team: model.TeamQuotaConfig{MemberDefault: model.QuotaLimits{Active: number(1)}}, exception: model.MemberQuotaConfig{Limits: model.QuotaLimits{Active: number(3)}, ExpiresAt: &past}, want: 1, source: TeamDefault, sizeAllowed: true},
		{name: "cross-team user ceiling", user: model.QuotaLimits{Active: number(1)}, want: 1, source: PersonalUser, sizeAllowed: true},
		{name: "team shared zero", team: model.TeamQuotaConfig{Ceiling: model.QuotaLimits{Active: number(0)}}, want: 0, source: TeamCeiling, sizeAllowed: true},
		{name: "member empty sizes", team: model.TeamQuotaConfig{MemberDefault: model.QuotaLimits{AllowedSizes: []string{}}}, want: 2, source: PlatformDefault, sizeAllowed: false},
		{name: "resource ceiling blocks size", user: model.QuotaLimits{CPUMilli: number(500)}, want: 2, source: PlatformDefault, sizeAllowed: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, err := ResolveQuotaPolicy(DefaultPlatformQuota(), tc.team, tc.user, tc.exception, now)
			if err != nil {
				t.Fatal(err)
			}
			if r.Binding["active"].Value != tc.want || r.Binding["active"].Sources[0] != tc.source {
				t.Fatalf("unexpected binding %+v", r.Binding["active"])
			}
			if r.Sizes[0].Allowed != tc.sizeAllowed || r.Sizes[2].Allowed {
				t.Fatalf("wrong sizes %+v", r.Sizes)
			}
			if r.User.Limits["active"].Value != 3 && tc.user.Active == nil {
				t.Fatal("member exception replaced cross-team user limit")
			}
		})
	}
	p := DefaultPlatformQuota()
	if err := validatePlatform(p); err != nil {
		t.Fatal(err)
	}
	if err := validateLimits(model.QuotaLimits{Active: number(-1)}, knownSizes(p.Sizes), false); err == nil {
		t.Fatal("negative capacity accepted")
	}
	if err := withinPlatform(model.QuotaLimits{Active: number(4)}, p.UserCeiling); err == nil {
		t.Fatal("team admin could exceed platform")
	}
	p.UserCeiling.Active = number(0)
	r, err := ResolveQuotaPolicy(p, model.TeamQuotaConfig{MemberDefault: model.QuotaLimits{Active: number(2)}}, model.QuotaLimits{}, model.MemberQuotaConfig{}, now)
	if err != nil || r.Binding["active"].Value != 0 {
		t.Fatal("platform tightening did not bind existing defaults")
	}
}
