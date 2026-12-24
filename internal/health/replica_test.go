package health

import (
	"context"
	"database/sql"
	"errors"
	"testing"
	"testing/synctest"
	"time"

	_ "modernc.org/sqlite"
)

// The late question never holds the answer back, and only its own answer changes the word: one that
// fails or hangs keeps the last. A server that just started doesn't ask.
func TestLateQuestionWithoutAnAnswerKeepsTheLast(t *testing.T) {
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	if err := db.Ping(); err != nil {
		t.Fatal(err)
	}
	synctest.Test(t, func(t *testing.T) {
		answer := func(late bool) func(context.Context, *sql.DB) (bool, error) {
			return func(context.Context, *sql.DB) (bool, error) { return late, nil }
		}
		fails := func(context.Context, *sql.DB) (bool, error) { return true, errors.New("fixture") }
		hangs := func(ctx context.Context, _ *sql.DB) (bool, error) { <-ctx.Done(); return true, ctx.Err() }
		ask := func(context.Context, *sql.DB) (bool, error) { t.Error("asked right after the start"); return true, nil }
		ready := DatabaseReady(db, func() bool { return true }, func(ctx context.Context, db *sql.DB) (bool, error) { return ask(ctx, db) }, time.Minute)
		want := func(when string, late bool) {
			t.Helper()
			begun := time.Now()
			ok, got := ready()
			if !ok || got != late {
				t.Errorf("%s: ready %t, late %t, want ready and late %t", when, ok, got, late)
			}
			if waited := time.Since(begun); waited > lateTimeout {
				t.Errorf("%s: held back %s", when, waited)
			}
			time.Sleep(time.Second)
		}
		want("just started", false)
		time.Sleep(time.Minute)
		for _, step := range []struct {
			when string
			ask  func(context.Context, *sql.DB) (bool, error)
			late bool
		}{
			{"fails before any answer", fails, false}, {"hangs before any answer", hangs, false},
			{"late", answer(true), true}, {"fails while late", fails, true}, {"hangs while late", hangs, true},
			{"recovered", answer(false), false}, {"fails after it recovered", fails, false}, {"hangs after it recovered", hangs, false},
		} {
			ask = step.ask
			want(step.when, step.late)
		}
	})
}
