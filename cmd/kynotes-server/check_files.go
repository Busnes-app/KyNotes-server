package main

import (
	"context"
	"errors"
	"flag"
	"io"

	"github.com/Busnes-app/kynotes-server/internal/app"
)

const checkFilesUsage = "usage: check-files [--config <path>]; see docs/RESTORE.md"

func checkFilesCommand(args []string, stdout io.Writer) error {
	flags := flag.NewFlagSet("check-files", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	path := flags.String("config", "/data/kynotes.yaml", "deployment configuration")
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 {
		return errors.New(checkFilesUsage)
	}
	return app.CheckFiles(context.Background(), *path, stdout)
}
