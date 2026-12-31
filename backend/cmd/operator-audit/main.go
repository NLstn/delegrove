// operator-audit exports a bounded security audit projection from an
// explicitly selected disposable or operator-approved managed installation.
// It never connects to providers or changes database state.
package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/nlstn/delegrove/backend/internal/model"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

const maxRows = 5000

type parameters struct {
	database, schema, login string
	from, through           time.Time
	max                     int
}

type auditExport struct {
	SchemaVersion int                      `json:"schemaVersion"`
	From          time.Time                `json:"from"`
	Through       time.Time                `json:"through"`
	ObservedAt    time.Time                `json:"observedAt"`
	Events        []model.AuditExportEvent `json:"events"`
}

var rowBound = errors.New("audit export exceeds the row bound; select a smaller interval (no records exported)")
var unavailable = errors.New("audit export unavailable; verify the exact target, reporting role, and retained time interval")

func export(ctx context.Context, db *gorm.DB, p parameters) (auditExport, error) {
	out := auditExport{SchemaVersion: 1, From: p.from.UTC(), Through: p.through.UTC(), Events: []model.AuditExportEvent{}}
	if db == nil || p.database == "" || p.schema == "" || p.login == "" || p.from.IsZero() || !p.through.After(p.from) ||
		p.through.Sub(p.from) > 720*time.Hour || p.max < 1 || p.max > maxRows {
		return auditExport{}, unavailable
	}
	err := db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		if err := tx.Exec("SET LOCAL statement_timeout = '10s'").Error; err != nil {
			return unavailable
		}
		var observed struct {
			Database, Schema string
			Now              time.Time
		}
		if err := tx.Raw("SELECT current_database() AS database, current_schema() AS schema, CURRENT_TIMESTAMP AS now").Scan(&observed).Error; err != nil ||
			observed.Database != p.database || observed.Schema != p.schema || observed.Now.IsZero() ||
			p.from.Before(observed.Now.Add(-720*time.Hour)) || p.through.After(observed.Now) || model.CheckAuditExportRole(tx, p.login) != nil {
			return unavailable
		}
		out.ObservedAt = observed.Now.UTC()
		q := tx.Raw(`SELECT * FROM operator_audit_events WHERE occurred_at >= ? AND occurred_at < ?
 ORDER BY occurred_at,category,event_kind,access_sequence,execution_id,request_id,user_id,team_id LIMIT ?`, p.from, p.through, p.max+1)
		if err := q.Scan(&out.Events).Error; err != nil {
			return unavailable
		}
		if len(out.Events) > p.max {
			return rowBound
		}
		return nil
	}, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
	if err != nil {
		if errors.Is(err, rowBound) {
			return auditExport{}, rowBound
		}
		return auditExport{}, unavailable
	}
	return out, nil
}

func run(args []string, get func(string) string, output io.Writer) error {
	fs := flag.NewFlagSet("operator-audit", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	confirm := fs.Bool("confirm-export", false, "confirm this target and audit export")
	database := fs.String("database", "", "expected exact database")
	schema := fs.String("schema", "", "expected exact managed schema")
	login := fs.String("login", "", "expected dedicated audit reader login")
	from := fs.String("from", "", "inclusive UTC RFC3339 timestamp")
	through := fs.String("through", "", "exclusive UTC RFC3339 timestamp")
	max := fs.Int("max-records", maxRows, "maximum number of records; fail if exceeded")
	if fs.Parse(args) != nil || fs.NArg() != 0 || !*confirm || strings.TrimSpace(get("OPERATOR_AUDIT_DATABASE_URL")) == "" {
		return errors.New("explicit --confirm-export, --database, --schema, --login, --from, --through and OPERATOR_AUDIT_DATABASE_URL required")
	}
	start, e := time.Parse(time.RFC3339Nano, *from)
	end, e2 := time.Parse(time.RFC3339Nano, *through)
	if e != nil || e2 != nil || *database == "" || *schema == "" || *login == "" || !end.After(start) || end.Sub(start) > 720*time.Hour || *max < 1 || *max > maxRows {
		return unavailable
	}
	db, e := gorm.Open(postgres.Open(get("OPERATOR_AUDIT_DATABASE_URL")), &gorm.Config{Logger: logger.Default.LogMode(logger.Silent), DisableAutomaticPing: true})
	if e != nil {
		return unavailable
	}
	pool, e := db.DB()
	if e != nil {
		return unavailable
	}
	defer pool.Close()
	pool.SetMaxOpenConns(1)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	result, e := export(ctx, db, parameters{*database, *schema, *login, start, end, *max})
	if e != nil {
		return e
	}
	// Marshal the bounded, complete result before writing a byte; a rejected
	// interval, role, target or row limit cannot produce a partial export.
	raw, e := json.MarshalIndent(result, "", "  ")
	if e != nil {
		return unavailable
	}
	raw = append(raw, '\n')
	n, e := output.Write(raw)
	if e != nil || n != len(raw) {
		return errors.New("audit export output failed")
	}
	return nil
}
func main() {
	if err := run(os.Args[1:], os.Getenv, os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, err.Error())
		os.Exit(1)
	}
}
