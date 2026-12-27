package main

import (
	"errors"
	"log"
	"os"

	environmentpkg "github.com/nlstn/delegrove/backend/internal/environment"
	"github.com/nlstn/delegrove/backend/internal/model"
	"gorm.io/gorm"
)

// The operator imports an explicitly trusted file using the same database
// credentials as the provisioning server. Browser users cannot call this.
func updateEnvironment(db *gorm.DB, args []string) error {
	if len(args) != 3 || args[0] != "environment" || args[1] != "apply" || args[2] == "" {
		return errors.New("usage: server environment apply APPROVED_BUNDLE.json")
	}
	f, err := os.Open(args[2])
	if err != nil {
		return errors.New("cannot open approved environment bundle")
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return errors.New("environment bundle must be a regular file")
	}
	bundle, err := environmentpkg.DecodeStrict[model.EnvironmentBundle](f)
	if err != nil {
		return errors.New("invalid environment bundle")
	}
	if err = model.InstallEnvironmentBundle(db, bundle); err != nil {
		return errors.New("environment bundle rejected; check revisions, identity and approval policy")
	}
	log.Print("Approved environment bundle applied")
	return nil
}
