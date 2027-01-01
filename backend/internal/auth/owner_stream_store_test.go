package auth

import (
	"errors"
	"os"
	"regexp"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/nlstn/delegrove/backend/internal/interactive"
	"github.com/nlstn/delegrove/backend/internal/model"
)

func TestOwnerStreamLeasePostgreSQL(t *testing.T) {
	if os.Getenv("DELEGROVE_TEST_POSTGRES") == "" {
		t.Skip("requires disposable PostgreSQL")
	}
	db, e := ownershipTestDB(t)
	must := func(e error) {
		t.Helper()
		if e != nil {
			t.Fatal(e)
		}
	}
	must(e)
	must(model.MigrateManaged(db))
	if _, e = newOwnerStreamStore(db); e == nil {
		t.Fatal("schema owner admitted")
	}
	a, e := newOwnerStreamStore(desktopPairingReplica(t, db).db)
	must(e)
	b, e := newOwnerStreamStore(desktopPairingReplica(t, db).db)
	must(e)
	owner := uuid.New()
	type result struct {
		lease *ownerStreamLease
		err   error
	}
	results := make(chan result, 2)
	var wg sync.WaitGroup
	for _, store := range []*ownerStreamStore{a, b} {
		wg.Add(1)
		go func() { defer wg.Done(); l, e := store.acquire(t.Context(), owner); results <- result{l, e} }()
	}
	wg.Wait()
	close(results)
	var first *ownerStreamLease
	denied := 0
	for r := range results {
		if errors.Is(r.err, interactive.ErrCapacity) {
			denied++
			continue
		}
		must(r.err)
		if first != nil || r.lease == nil {
			t.Fatal("multiple holders")
		}
		first = r.lease
	}
	if first == nil || denied != 1 {
		t.Fatal("expected exactly one owner slot across replicas")
	}
	other := b
	if first.store == b {
		other = a
	}
	independent, e := other.acquire(t.Context(), uuid.New())
	must(e)
	defer independent.release()
	must(first.renew(t.Context()))
	if _, e = other.acquire(t.Context(), owner); !errors.Is(e, interactive.ErrCapacity) {
		t.Fatal("renewed slot stolen")
	}
	// Simulate DB-clock expiry and lost process. A stale release/renew may
	// never affect the new holder even if it runs after another replica wins.
	must(db.Exec("UPDATE owner_stream_leases SET expires_at=clock_timestamp()-interval '1 second' WHERE owner_id=?", owner).Error)
	if e = first.renew(t.Context()); !errors.Is(e, interactive.ErrUnavailable) {
		t.Fatal("expired holder revived")
	}
	next, e := other.acquire(t.Context(), owner)
	must(e)
	first.release()
	if e = first.renew(t.Context()); !errors.Is(e, interactive.ErrUnavailable) {
		t.Fatal("old holder renewed replacement")
	}
	must(next.renew(t.Context()))
	next.until = time.Now().Add(-time.Second)
	if e = next.renew(t.Context()); !errors.Is(e, interactive.ErrUnavailable) {
		t.Fatal("locally expired holder renewed")
	}
	next.release()
	fresh, e := a.acquire(t.Context(), owner)
	must(e)
	fresh.release()
	// Installation-wide capacity is bounded; expired state is reclaimed on
	// the next admission. No real user or transcript exists in this fixture.
	for range ownerLeaseLimit - 1 {
		_, e = a.acquire(t.Context(), uuid.New())
		must(e)
	}
	if _, e = b.acquire(t.Context(), uuid.New()); !errors.Is(e, interactive.ErrCapacity) {
		t.Fatal("shared limit exceeded")
	}
	must(db.Exec("UPDATE owner_stream_leases SET expires_at=clock_timestamp()-interval '1 second'").Error)
	fresh, e = b.acquire(t.Context(), owner)
	must(e)
	fresh.release()
	var n int64
	must(db.Model(&model.OwnerStreamLease{}).Count(&n).Error)
	if n != 0 {
		t.Fatal("expired capacity not reclaimed")
	}
	// Permissions are checked on startup and a live renewal fails closed
	// when its exact API role loses UPDATE. The other replica can still use
	// the owner once the first releases (or its bounded lease expires).
	var role string
	must(a.db.Raw("SELECT current_user").Scan(&role).Error)
	if !regexp.MustCompile(`^desktop_fixture_[0-9a-f]{32}$`).MatchString(role) {
		t.Fatal("not a disposable role")
	}
	fresh, e = a.acquire(t.Context(), owner)
	must(e)
	must(db.Exec("REVOKE UPDATE ON owner_stream_leases FROM " + role).Error)
	if _, e = newOwnerStreamStore(a.db); !errors.Is(e, interactive.ErrUnavailable) {
		t.Fatal("incomplete role admitted")
	}
	if e = fresh.renew(t.Context()); !errors.Is(e, interactive.ErrUnavailable) {
		t.Fatal("missing renewal grant accepted")
	}
	fresh.release()
	fresh, e = b.acquire(t.Context(), owner)
	must(e)
	fresh.release()
	must(db.Exec("GRANT UPDATE ON owner_stream_leases TO " + role).Error)
}
