package main

import (
	"net/http/httptest"
	"testing"

	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
)

func TestManagedSchemaMode(t *testing.T) {
	m := map[string]string{}
	get := func(k string) string { return m[k] }
	if validateManagedSchemaMode(false, get) != nil {
		t.Fatal("legacy mode changed")
	}
	m["SCHEMA_MANAGED_EXTERNALLY"] = "1"
	if validateManagedSchemaMode(false, get) == nil {
		t.Fatal("SQLite fallback allowed")
	}
	m["DATABASE_URL"] = "postgres://fixture"
	if validateManagedSchemaMode(false, get) != nil || validateManagedSchemaMode(true, get) == nil {
		t.Fatal("managed mode validation")
	}
	m["SCHEMA_MANAGED_EXTERNALLY"] = "true"
	if validateManagedSchemaMode(false, get) == nil {
		t.Fatal("invalid switch accepted")
	}
	if migrateCommand(func(string) string { return "" }) == nil {
		t.Fatal("implicit migration database accepted")
	}
	if migrateCommand(func(k string) string {
		if k == "ALLOW_LOCAL_DEV" {
			return "1"
		}
		return "postgres://fixture"
	}) == nil {
		t.Fatal("development migration accepted")
	}
}
func TestReadinessReportsOnlyStatus(t *testing.T) {
	db, e := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	if e != nil {
		t.Fatal(e)
	}
	check := func(managed bool, want int) {
		w := httptest.NewRecorder()
		readinessHandler(db, managed).ServeHTTP(w, httptest.NewRequest("GET", "/readyz", nil))
		if w.Code != want || w.Body.Len() != 0 {
			t.Fatalf("readiness %d, want %d", w.Code, want)
		}
	}
	check(false, 204)
	check(true, 503)
	pool, _ := db.DB()
	pool.Close()
	check(false, 503)
}
