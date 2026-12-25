package health

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"testing"
	"testing/synctest"
	"time"

	_ "modernc.org/sqlite"
)

// The late question never holds the answer back, and one that fails or hangs keeps the last answer, for
// five minutes. A server that just started doesn't ask.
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
			if waited := time.Since(begun); waited > 250*time.Millisecond {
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
		// Five minutes without any answer are late themselves, whether it fails or hangs, until the next answer.
		ask = answer(false)
		want("answered", false)
		ask = fails
		want("the first without an answer", false)
		time.Sleep(4 * time.Minute)
		ask = hangs
		want("four minutes without an answer", false)
		time.Sleep(time.Minute)
		want("five minutes without an answer", true)
		ask = answer(false)
		want("answered again", false)
		ask = fails
		want("the first without an answer again", false)
	})
}

// slowDB is a database that takes its time to answer a ping.
type slowDB struct{ ping time.Duration }

func (d slowDB) Connect(context.Context) (driver.Conn, error) { return d, nil }
func (d slowDB) Driver() driver.Driver                        { return nil }
func (d slowDB) Prepare(string) (driver.Stmt, error)          { return nil, errors.New("fixture") }
func (d slowDB) Close() error                                 { return nil }
func (d slowDB) Begin() (driver.Tx, error)                    { return nil, errors.New("fixture") }
func (d slowDB) Ping(context.Context) error                   { time.Sleep(d.ping); return nil }

// The ping and the question share one second, the time a probe waits for its slot.
func TestSlowPingAndLateQuestionShareOneSecond(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		db := sql.OpenDB(slowDB{ping: 900 * time.Millisecond})
		defer db.Close()
		ready := DatabaseReady(db, func() bool { return true }, func(ctx context.Context, _ *sql.DB) (bool, error) { <-ctx.Done(); return false, ctx.Err() }, 0)
		begun := time.Now()
		if ok, late := ready(); !ok || late {
			t.Errorf("ready %t, late %t", ok, late)
		}
		if waited := time.Since(begun); waited != time.Second {
			t.Errorf("waited %s, want 1s", waited)
		}
	})
}
