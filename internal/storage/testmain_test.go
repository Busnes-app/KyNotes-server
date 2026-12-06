package storage_test

import (
	"os"
	"testing"

	"github.com/Busnes-app/kynotes-server/internal/storage/storagetest"
)

func TestMain(m *testing.M) {
	storagetest.Enable()
	os.Exit(m.Run())
}
