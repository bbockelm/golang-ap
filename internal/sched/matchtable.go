package sched

import "sync"

// matchTable records which jobs the schedd holds a match for: the C++
// schedd's match records looked up by job (Scheduler::FindMrecByJobID). The
// NEGOTIATE handler reads it from its own goroutine (HasMatch) to keep a
// matched job out of later resource-request lists and to give a later match to
// another job, so it is guarded by its own lock rather than living on the core
// goroutine.
//
// A job is in the table from the moment OnMatch hands its match to the core
// (pending) until the core drops the job's run (held, a mirror of the running
// map's keys). Taking the job at OnMatch, not when the core gets to the event,
// closes the window in which a second match could be given to the same job.
type matchTable struct {
	mu      sync.Mutex
	pending map[jobKey]int      // matches handed to OnMatch the core has not handled yet
	held    map[jobKey]struct{} // keys of the core's running map
}

func newMatchTable() *matchTable {
	return &matchTable{pending: map[jobKey]int{}, held: map[jobKey]struct{}{}}
}

// reserve notes a match on its way to the core for key.
func (t *matchTable) reserve(key jobKey) {
	t.mu.Lock()
	t.pending[key]++
	t.mu.Unlock()
}

// settle notes the core has handled a match reserve noted: it now runs the job
// (held) or released the match.
func (t *matchTable) settle(key jobKey, held bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if n := t.pending[key]; n > 1 {
		t.pending[key] = n - 1
	} else {
		delete(t.pending, key)
	}
	if held {
		t.held[key] = struct{}{}
	}
}

// hold notes a run the core started without a match (startup reconnect).
func (t *matchTable) hold(key jobKey) {
	t.mu.Lock()
	t.held[key] = struct{}{}
	t.mu.Unlock()
}

// release notes the core dropped key's run.
func (t *matchTable) release(key jobKey) {
	t.mu.Lock()
	delete(t.held, key)
	t.mu.Unlock()
}

func (t *matchTable) has(key jobKey) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	_, held := t.held[key]
	return held || t.pending[key] > 0
}
