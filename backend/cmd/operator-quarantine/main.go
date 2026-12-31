// One-way offline fence for a restored clone, not a live installation.
package main

import (
	"context"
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

func run(args []string, get func(string) string, out io.Writer) error {
	fs := flag.NewFlagSet("operator-quarantine", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	confirmed := fs.Bool("confirm-quarantine", false, "confirm an isolated restored clone; one-way startup fence")
	database := fs.String("database", "", "exact restored database name beginning delegrove_restore_clone_")
	schema := fs.String("schema", "", "exact managed schema")
	dsn := get("RESTORE_QUARANTINE_DATABASE_URL")
	if fs.Parse(args) != nil || fs.NArg() != 0 || !*confirmed || !strings.HasPrefix(*database, "delegrove_restore_clone_") || *schema == "" || dsn == "" {
		return errors.New("explicit restored clone, schema, --confirm-quarantine and RESTORE_QUARANTINE_DATABASE_URL required")
	}
	db, e := gorm.Open(postgres.Open(dsn), &gorm.Config{Logger: logger.Default.LogMode(logger.Silent), DisableAutomaticPing: true})
	if e != nil {
		return errors.New("quarantine database connection failed")
	}
	pool, e := db.DB()
	if e != nil {
		return errors.New("quarantine database connection failed")
	}
	defer pool.Close()
	pool.SetMaxOpenConns(1)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	result, e := model.QuarantineRestoredClone(db.WithContext(ctx), *database, *schema)
	if e != nil {
		return e
	}
	return json.NewEncoder(out).Encode(result)
}
func main() {
	if e := run(os.Args[1:], os.Getenv, os.Stdout); e != nil {
		fmt.Fprintln(os.Stderr, e.Error())
		os.Exit(1)
	}
}
