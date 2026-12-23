package sched

import (
	"testing"

	"github.com/bbockelm/golang-ap/internal/negotiate"
)

// TestMatchTable: a job counts as matched from reserve until the core either
// releases the match (settle without held) or, having run the job on it, drops
// the run. A surplus match for a job already running does not end its entry.
func TestMatchTable(t *testing.T) {
	mt := newMatchTable()
	k := jobKey{1, 0}
	if mt.has(k) {
		t.Fatal("empty table has a match")
	}

	// A match the core turns down.
	mt.reserve(k)
	if !mt.has(k) {
		t.Fatal("reserved job has no match")
	}
	mt.settle(k, false)
	if mt.has(k) {
		t.Fatal("released match still counted")
	}

	// A match the core runs, then a surplus one for the same job.
	mt.reserve(k)
	mt.reserve(k)
	mt.settle(k, true)
	mt.settle(k, false)
	if !mt.has(k) {
		t.Fatal("running job lost its match to a surplus one")
	}
	mt.release(k)
	if mt.has(k) {
		t.Fatal("job still matched after its run was dropped")
	}

	// A run started without a match (startup reconnect), and a settle the
	// table never reserved (an evMatch submitted directly).
	mt.hold(k)
	mt.settle(k, false)
	if !mt.has(k) {
		t.Fatal("reconnected job lost its match")
	}
	mt.release(k)
	if mt.has(k) || len(mt.pending) != 0 || len(mt.held) != 0 {
		t.Fatalf("table not empty: pending=%v held=%v", mt.pending, mt.held)
	}
}

// TestOnMatchDroppedEventIsNotMatched: when the event queue is full, OnMatch's
// evMatch is dropped and handleMatch never runs, so OnMatch itself must undo
// the reservation; otherwise the job would count as matched until restart and
// never be offered to the negotiator again.
func TestOnMatchDroppedEventIsNotMatched(t *testing.T) {
	s := New(Options{}) // core not started: nothing drains the queue
	for i := 0; i < cap(s.events); i++ {
		s.Submit(evReschedule{})
	}
	s.OnMatch(negotiate.Match{Cluster: 1, Proc: 0, ClaimID: "<127.0.0.1:1>#1#1#1"})
	if s.HasMatch(1, 0) {
		t.Fatal("job counts as matched after its match was dropped")
	}

	// With room in the queue the match is reserved until the core handles it.
	<-s.events
	s.OnMatch(negotiate.Match{Cluster: 1, Proc: 1, ClaimID: "<127.0.0.1:1>#1#1#2"})
	if !s.HasMatch(1, 1) {
		t.Fatal("queued match not reserved")
	}
}
