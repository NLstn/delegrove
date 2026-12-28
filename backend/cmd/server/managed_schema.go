package main

import (
	"errors"
	"github.com/nlstn/delegrove/backend/internal/model"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

func validateManagedSchemaMode(local bool, get func(string) string) error {
	switch get("SCHEMA_MANAGED_EXTERNALLY") {
	case "", "0":
		return nil
	case "1":
		if !local && get("DATABASE_URL") != "" {
			return nil
		}
	}
	return errors.New("SCHEMA_MANAGED_EXTERNALLY=1 requires shared PostgreSQL mode")
}

// This operator-only executable mode does not start OIDC, a listener,
// local execution or any worker; it needs just the migration-role DSN.
func migrateCommand(get func(string) string) error {
	dsn := get("DATABASE_URL")
	if get("ALLOW_LOCAL_DEV") != "" && get("ALLOW_LOCAL_DEV") != "0" || dsn == "" {
		return errors.New("migrate requires an explicit PostgreSQL DATABASE_URL and no local development mode")
	}
	db, err := gorm.Open(postgres.Open(dsn), &gorm.Config{Logger: logger.Default.LogMode(logger.Silent)})
	if err != nil {
		return errors.New("migration database connection failed")
	}
	pool, err := db.DB()
	if err != nil {
		return errors.New("migration database connection failed")
	}
	defer pool.Close()
	return model.MigrateManaged(db)
}
