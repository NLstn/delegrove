package leaseworker

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/nlstn/delegrove/backend/internal/api"
	"github.com/nlstn/delegrove/backend/internal/model"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

// This is an actual loopback OData + disposable PostgreSQL queue/worker
// concurrency qualification, not an installed Kubernetes capacity benchmark.
// Two independent API connection pools and four independent worker pools
// act on the same scoped database; no provider or live task is dispatched.
func TestMultiReplicaSyntheticAdmissionAndWorkerScale(t *testing.T) {
	db, dsn := pgDB(t)
	a := newFixture(t, db)
	peer := newScopeFixture(t, a, uuid.Nil, a.scope.Team)
	b := newScopeFixture(t, a, uuid.Nil, uuid.Nil)
	setPlatform(t, db, func(p *model.PlatformQuotaConfig) {
		p.UserCeiling.Queued = n(6)
		p.TeamCeiling.Queued = n(8)
		p.MemberDefault.Queued = n(6)
		p.UserCeiling.RatePerMinute = n(30)
		p.TeamCeiling.RatePerMinute = n(60)
		p.MemberDefault.RatePerMinute = n(30)
		p.UserCeiling.Active = n(1)
		p.MemberDefault.Active = n(1)
		p.TeamCeiling.Active = n(2)
		p.TeamCeiling.CPUMilli = n(3000)
		p.TeamCeiling.MemoryMiB = n(6144)
	})
	open := func() *gorm.DB {
		opened, e := gorm.Open(postgres.Open(dsn), &gorm.Config{Logger: logger.Default.LogMode(logger.Silent)})
		if e != nil {
			t.Fatal(e)
		}
		pool, e := opened.DB()
		if e != nil {
			t.Fatal(e)
		}
		pool.SetMaxOpenConns(8)
		t.Cleanup(func() { _ = pool.Close() })
		return opened
	}
	scopes := map[string]fixture{"noisy": a, "peer": peer, "other": b}
	var replicas [2]*httptest.Server
	var apiDB [2]*gorm.DB
	for i := range replicas {
		apiDB[i] = open()
		handler, e := api.NewShared(apiDB[i])
		if e != nil {
			t.Fatal(e)
		}
		// The fixture provides only known synthetic authenticated scopes at
		// the loopback boundary, never a production authentication option.
		replicas[i] = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			f, ok := scopes[r.Header.Get("X-Synthetic-Fixture-Actor")]
			if !ok {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			handler.ServeHTTP(w, r.WithContext(model.WithScope(r.Context(), f.scope)))
		}))
		t.Cleanup(replicas[i].Close)
	}
	httpCall := func(index int, actor, method, path string, body []byte) (int, []byte, error) {
		req, e := http.NewRequestWithContext(t.Context(), method, replicas[index].URL+path, bytes.NewReader(body))
		if e != nil {
			return 0, nil, e
		}
		req.Header.Set("X-Synthetic-Fixture-Actor", actor)
		if len(body) > 0 {
			req.Header.Set("Content-Type", "application/json")
		}
		res, e := replicas[index].Client().Do(req)
		if e != nil {
			return 0, nil, e
		}
		defer res.Body.Close()
		raw, e := io.ReadAll(io.LimitReader(res.Body, 1<<20))
		return res.StatusCode, raw, e
	}
	type submission struct {
		actor   string
		status  int
		session model.Session
		err     error
	}
	results := make(chan submission, 18)
	var wg sync.WaitGroup
	start := time.Now()
	task := 0
	for _, group := range []struct {
		name  string
		count int
	}{{"noisy", 10}, {"peer", 4}, {"other", 4}} {
		for i := 0; i < group.count; i++ {
			id := task
			task++
			actor := group.name
			f := scopes[actor]
			size := "small"
			if i%2 == 0 {
				size = "medium"
			}
			body, _ := json.Marshal(map[string]string{"Title": fmt.Sprintf("Synthetic burst %d", id), "Repository": "https://github.com/example/synthetic", "Prompt": "Synthetic only", "TeamID": f.scope.Team.String(), "ProfileID": f.profile.ID.String(), "RunnerSize": size})
			wg.Add(1)
			go func() {
				defer wg.Done()
				status, raw, e := httpCall(id%2, actor, http.MethodPost, "/odata/Sessions", body)
				var s model.Session
				if e == nil && status == http.StatusCreated {
					e = json.Unmarshal(raw, &s)
				}
				results <- submission{actor, status, s, e}
			}()
		}
	}
	wg.Wait()
	close(results)
	accepted := map[uuid.UUID]submission{}
	perActor := map[string]int{}
	denied := 0
	for r := range results {
		if r.err != nil {
			t.Fatal(r.err)
		}
		switch r.status {
		case 201:
			if r.session.ID == uuid.Nil {
				t.Fatal("missing session")
			}
			if _, dup := accepted[r.session.ID]; dup {
				t.Fatal("duplicate response")
			}
			accepted[r.session.ID] = r
			perActor[r.actor]++
		case 429:
			denied++
		default:
			t.Fatalf("unexpected burst admission HTTP %d", r.status)
		}
	}
	admissionWall := time.Since(start)
	if len(accepted) != 12 || denied != 6 || perActor["noisy"] > 6 || perActor["peer"] > 4 || perActor["noisy"]+perActor["peer"] != 8 || perActor["other"] != 4 {
		t.Fatalf("burst ceilings not atomic: accepted=%d denied=%d counts=%v", len(accepted), denied, perActor)
	}
	var count int64
	if e := db.Model(&model.Session{}).Count(&count).Error; e != nil || count != 12 {
		t.Fatal("rejected admission created durable sessions", e, count)
	}
	// Cross-team owner isolation via both HTTP replicas, independent pools.
	for _, r := range accepted {
		path := "/odata/Sessions(" + r.session.ID.String() + ")"
		foreign := "other"
		if r.actor == "other" {
			foreign = "noisy"
		}
		status, _, e := httpCall(1, foreign, http.MethodGet, path, nil)
		if e != nil || status == 200 || status != 404 && status != 403 {
			t.Fatalf("foreign owner got unexpected status %d %v", status, e)
		}
		status, _, e = httpCall(0, r.actor, http.MethodGet, path, nil)
		if e != nil || status != 200 {
			t.Fatalf("owner read failed status %d %v", status, e)
		}
	}
	// Real loss of one API's database pool must not affect its peer.
	pool, e := apiDB[0].DB()
	if e != nil {
		t.Fatal(e)
	}
	_ = pool.Close()
	var readSample submission
	for _, r := range accepted {
		readSample = r
		break
	}
	path := "/odata/Sessions(" + readSample.session.ID.String() + ")"
	status, _, e := httpCall(0, readSample.actor, http.MethodGet, path, nil)
	if e != nil || status < 500 {
		t.Fatalf("failed API database connection misreported HTTP %d %v", status, e)
	}
	status, _, e = httpCall(1, readSample.actor, http.MethodGet, path, nil)
	if e != nil || status != 200 {
		t.Fatal("healthy replica affected by failed pool", status, e)
	}
	// Four independent worker identities/pools contend through actual
	// PostgreSQL advisory guards and quota transactions.
	stores := []*Store{}
	for range 4 {
		stores = append(stores, makeStore(t, open(), time.Minute, 2*time.Minute))
	}
	type result struct {
		s *Store
		c *Claim
		g *Guard
		e error
	}
	seen := map[uuid.UUID]bool{}
	completed := 0
	lost := false
	maxActive := 0
	rounds := 0
	var claimWall time.Duration
	for completed < len(accepted) {
		rounds++
		if rounds > len(accepted) {
			t.Fatal("queue did not drain")
		}
		calls := make(chan result, len(stores))
		before := time.Now()
		for _, s := range stores {
			go func(s *Store) { c, g, e := s.ClaimNext(t.Context()); calls <- result{s, c, g, e} }(s)
		}
		batch := []result{}
		for range stores {
			r := <-calls
			if errors.Is(r.e, ErrIdle) {
				continue
			}
			if r.e != nil {
				t.Fatal(r.e)
			}
			if r.c == nil || r.g == nil || seen[r.c.Execution.ID] {
				t.Fatal("duplicate or missing lease")
			}
			seen[r.c.Execution.ID] = true
			batch = append(batch, r)
			t.Cleanup(r.g.Close)
		}
		claimWall += time.Since(before)
		if len(batch) == 0 {
			t.Fatal("eligible tasks starved")
		}
		if len(batch) > maxActive {
			maxActive = len(batch)
		}
		var rows []model.WorkerLease
		if e := db.Where("phase <> ?", Terminal).Find(&rows).Error; e != nil {
			t.Fatal(e)
		}
		if len(rows) != len(batch) {
			t.Fatal("unexpected active reservations")
		}
		type capacity struct{ active, cpu, mem int64 }
		teams := map[uuid.UUID]capacity{}
		users := map[uuid.UUID]int{}
		otherClaimed := false
		for _, l := range rows {
			if l.OwnerID == nil || l.TeamID == nil {
				t.Fatal("unscoped reservation")
			}
			v := teams[*l.TeamID]
			v.active++
			v.cpu += l.ReservedCPUMilli
			v.mem += l.ReservedMemoryMiB
			teams[*l.TeamID] = v
			users[*l.OwnerID]++
			if *l.TeamID == b.scope.Team {
				otherClaimed = true
			}
		}
		for _, v := range teams {
			if v.active > 2 || v.cpu > 3000 || v.mem > 6144 {
				t.Fatal("team overbooked", v)
			}
		}
		for _, v := range users {
			if v > 1 {
				t.Fatal("user overbooked", v)
			}
		}
		if rounds == 1 && !otherClaimed {
			t.Fatal("noisy team starved other team's first turn")
		}
		for _, r := range batch {
			if stop, e := r.s.Start(t.Context(), r.c); e != nil || stop != "" {
				t.Fatal("actual demo start failed", e, stop)
			}
		}
		if !lost {
			// A worker disappears after a start, retaining its reservation
			// until the other worker proves the expired local-demo attempt.
			r := batch[0]
			r.g.Close()
			expireExternal(t, db, r.c)
			var before model.WorkerLease
			if e := db.Take(&before, "execution_id = ?", r.c.Execution.ID).Error; e != nil || before.Phase == Terminal {
				t.Fatal("abandoned reservation released before recovery")
			}
			var recovery *Store
			for _, s := range stores {
				if s != r.s {
					recovery = s
					break
				}
			}
			if e := recovery.ReconcileOne(t.Context()); e != nil {
				t.Fatal("separate worker did not recover", e)
			}
			if e := recovery.ReconcileOne(t.Context()); !errors.Is(e, ErrIdle) {
				t.Fatal("duplicate or unrelated recovery", e)
			}
			var u model.ExecutionUsage
			if e := db.Take(&u, "execution_id = ?", r.c.Execution.ID).Error; e != nil || u.EndReason != model.UsageWorkerLost {
				t.Fatal("lost worker receipt invalid", e)
			}
			if e := r.s.Finish(t.Context(), r.c); e == nil {
				t.Fatal("stale worker completed after takeover")
			}
			completed++
			lost = true
			batch = batch[1:]
		}
		for _, r := range batch {
			finishClaim(t, r.s, r.c, r.g)
			completed++
		}
	}
	if len(seen) != len(accepted) || !lost {
		t.Fatal("incomplete or duplicate work")
	}
	if e := db.Model(&model.WorkerLease{}).Where("phase <> ?", Terminal).Count(&count).Error; e != nil || count != 0 {
		t.Fatal("orphaned reservation", e, count)
	}
	if e := db.Model(&model.ExecutionUsage{}).Count(&count).Error; e != nil || count != int64(len(accepted)) {
		t.Fatal("missing or duplicate usage receipts", e, count)
	}
	var receipts []model.ExecutionUsage
	if e := db.Find(&receipts).Error; e != nil {
		t.Fatal(e)
	}
	for _, u := range receipts {
		a, exists := accepted[u.SessionID]
		if !exists || scopes[a.actor].scope.Owner != u.OwnerID || scopes[a.actor].scope.Team != u.TeamID || u.AllocatedMicros == nil || u.WeightedNanoseconds == nil {
			t.Fatal("cross-team or invalid compute receipt")
		}
	}
	t.Logf("Synthetic multi-replica queue qualification: API replicas=2 worker identities=4 submitted=18 accepted=%d denied=%d peak active=%d rounds=%d admission wall=%s claim batches wall=%s; one exact worker loss receipt", len(accepted), denied, maxActive, rounds, admissionWall, claimWall)
}
