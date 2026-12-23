package negotiate

import (
	"fmt"
	"testing"

	"github.com/PelicanPlatform/classad/classad"

	"github.com/bbockelm/golang-ap/internal/queue"
)

func TestBuildProjection(t *testing.T) {
	header := classad.New()
	_ = header.Set("AutoClusterAttrs", "RequestMemory, DiskUsage,RequestCpus")
	got := buildProjection(header)
	// Negotiator attrs first (order-preserving, trimmed), then the always-significant
	// set, de-duplicated (RequestMemory/RequestCpus already present are not repeated).
	want := []string{
		"RequestMemory", "DiskUsage", "RequestCpus",
		"Requirements", "Rank", "ConcurrencyLimits", "RequestDisk",
	}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("buildProjection = %v, want %v", got, want)
	}
}

func TestBuildProjectionNoHeaderAttrs(t *testing.T) {
	got := buildProjection(classad.New())
	want := []string{"Requirements", "Rank", "ConcurrencyLimits", "RequestCpus", "RequestMemory", "RequestDisk"}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("buildProjection (empty) = %v, want %v", got, want)
	}
}

func TestParseRejectSuffix(t *testing.T) {
	acid, rep, ok := parseRejectSuffix("no match found |987|12.3|")
	if !ok || acid != 987 || rep != (queue.JobID{Cluster: 12, Proc: 3}) {
		t.Fatalf("parseRejectSuffix = %d %+v ok=%v, want 987 {12 3} true", acid, rep, ok)
	}
	if _, _, ok := parseRejectSuffix("plain reason with no suffix"); ok {
		t.Fatalf("parseRejectSuffix should fail on a reason without the |ac|c.p| suffix")
	}
}

// TestGroupStateNextSkipsUnusable verifies a batched group assigns matches to
// successive jobs that can take one, skipping any member that left Idle
// (held/removed) or already has a match, and stops once the group is exhausted.
func TestGroupStateNextSkipsUnusable(t *testing.T) {
	dir := t.TempDir()
	q, err := queue.Open(queue.Options{Dir: dir, ScheddName: "s", UIDDomain: "example.net"})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer func() { _ = q.Close() }()

	txn := q.Begin("alice")
	c, err := txn.NewCluster()
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 4; i++ {
		if _, err := txn.NewProc(c); err != nil {
			t.Fatal(err)
		}
	}
	if err := txn.Commit(); err != nil {
		t.Fatal(err)
	}

	// Hold proc 1 so it is no longer Idle; the scheduler holds a match for proc 2.
	if !q.Modify(c, 1, func(ad *classad.ClassAd) { _ = ad.Set("JobStatus", int64(queue.StatusHeld)) }) {
		t.Fatal("hold failed")
	}
	h := New(q, nil, nil)
	h.SetHasMatch(func(cl, p int) bool { return cl == c && p == 2 })
	r := &round{h: h, owner: "alice", assigned: map[queue.JobID]bool{}}

	gs := &groupState{
		rep: queue.JobID{Cluster: c, Proc: 0},
		ids: []queue.JobID{{Cluster: c, Proc: 0}, {Cluster: c, Proc: 1}, {Cluster: c, Proc: 2}, {Cluster: c, Proc: 3}},
	}

	got1, ok := gs.next(r.canTake)
	if !ok || got1 != (queue.JobID{Cluster: c, Proc: 0}) {
		t.Fatalf("first next = %+v ok=%v, want {%d 0} true", got1, ok, c)
	}
	got2, ok := gs.next(r.canTake) // must skip held proc 1 and matched proc 2
	if !ok || got2 != (queue.JobID{Cluster: c, Proc: 3}) {
		t.Fatalf("second next = %+v ok=%v, want {%d 3} true (skipping procs 1 and 2)", got2, ok, c)
	}
	if _, ok := gs.next(r.canTake); ok {
		t.Fatalf("third next should report the group exhausted")
	}
}
