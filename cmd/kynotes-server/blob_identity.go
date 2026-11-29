package main

import (
	"context"
	"errors"
	"flag"
	"io"
	"time"

	"github.com/Busnes-app/kynotes-server/internal/app"
)

const blobIdentityUsage = "usage: blob-identity status | adopt --confirm-cutover | adopt --confirm-empty-bucket [--config <path>]; see docs/RESTORE.md"

func blobIdentityCommand(args []string, stdout io.Writer) error {
	if len(args) == 0 {
		return errors.New(blobIdentityUsage)
	}
	flags := flag.NewFlagSet("blob-identity", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	cutover := flags.Bool("confirm-cutover", false, "the install this database replaces is stopped")
	empty := flags.Bool("confirm-empty-bucket", false, "the bucket or prefix lost its objects and none are expected")
	path := flags.String("config", "/data/kynotes.yaml", "deployment configuration")
	if err := flags.Parse(args[1:]); err != nil || flags.NArg() != 0 {
		return errors.New(blobIdentityUsage)
	}
	action := ""
	switch {
	case args[0] == "status" && !*cutover && !*empty:
		action = "status"
	case args[0] == "adopt" && *cutover && !*empty:
		action = "cutover"
	case args[0] == "adopt" && *empty && !*cutover:
		action = "empty"
	default:
		return errors.New(blobIdentityUsage)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	return app.BlobIdentity(ctx, *path, action, stdout)
}
