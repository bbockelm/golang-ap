package main

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/PelicanPlatform/classad/classad"
	"github.com/htcondor/cedar/commands"
	"github.com/htcondor/cedar/message"
	"github.com/htcondor/cedar/stream"

	"github.com/bbockelm/golang-ap/internal/negotiate"
	"github.com/bbockelm/golang-ap/internal/queue"
)

// TestNegotiateBareNoMoreJobsEndsRound: a request batch answered with only
// NO_MORE_JOBS ends the round, as in the C++ schedd, and the negotiator sends no
// END_NEGOTIATE after it. The socket must go straight back to waiting for the
// next NEGOTIATE, which a negotiator sends on the warm socket as a bare command
// int plus the header in one message.
func TestNegotiateBareNoMoreJobsEndsRound(t *testing.T) {
	as := startAuthzSchedd(t, map[string]string{
		"ALLOW_NEGOTIATOR": "negotiator@pool",
		"ALLOW_READ":       "*",
	})
	cl, ctx, err := as.dial(t, as.as(t, "negotiator@pool"), commands.NEGOTIATE)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	stream := cl.GetStream()
	header := mustParse(t, `[Owner="alice@pool"]`)

	for round := 0; round < 2; round++ {
		m := message.NewMessageForStream(stream)
		if round > 0 {
			if err := m.PutInt(ctx, commands.NEGOTIATE); err != nil {
				t.Fatalf("round %d: sending NEGOTIATE: %v", round, err)
			}
		}
		if err := m.PutClassAd(ctx, header); err != nil {
			t.Fatalf("round %d: sending header: %v", round, err)
		}
		if err := m.FinishMessage(ctx); err != nil {
			t.Fatalf("round %d: finishing header: %v", round, err)
		}
		m = message.NewMessageForStream(stream)
		if err := m.PutInt(ctx, commands.SEND_RESOURCE_REQUEST_LIST); err != nil {
			t.Fatalf("round %d: sending SEND_RESOURCE_REQUEST_LIST: %v", round, err)
		}
		if err := m.PutInt(ctx, 10); err != nil {
			t.Fatalf("round %d: sending count: %v", round, err)
		}
		if err := m.FinishMessage(ctx); err != nil {
			t.Fatalf("round %d: finishing request: %v", round, err)
		}
		op, err := message.NewMessageFromStream(stream).GetInt(ctx)
		if err != nil {
			t.Fatalf("round %d: reading reply: %v", round, err)
		}
		if op != commands.NO_MORE_JOBS {
			t.Fatalf("round %d: reply %d, want NO_MORE_JOBS", round, op)
		}
	}
	if n := as.stats.Snapshot().NegotiationCycles; n != 2 {
		t.Fatalf("NegotiationCycles = %d, want 2 (one per round on the same socket)", n)
	}
}

// fakeNegotiator drives the negotiator side of NEGOTIATE on one kept socket,
// the way golang-collector's and the C++ negotiator's prefetch do: a prefetch
// round that only fetches the request list, then a delivery round that sends
// the matches for those requests.
type fakeNegotiator struct {
	t      *testing.T
	ctx    context.Context
	stream *stream.Stream
	header *classad.ClassAd
	rounds int
}

func newFakeNegotiator(t *testing.T, as *authzSchedd) *fakeNegotiator {
	t.Helper()
	cl, ctx, err := as.dial(t, as.as(t, "negotiator@pool"), commands.NEGOTIATE)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	return &fakeNegotiator{t: t, ctx: ctx, stream: cl.GetStream(), header: mustParse(t, `[Owner="alice@pool"]`)}
}

// begin opens a round: the header, preceded on a warm socket by a bare
// NEGOTIATE command int in the same message.
func (n *fakeNegotiator) begin() {
	n.t.Helper()
	m := message.NewMessageForStream(n.stream)
	if n.rounds > 0 {
		if err := m.PutInt(n.ctx, commands.NEGOTIATE); err != nil {
			n.t.Fatalf("sending NEGOTIATE: %v", err)
		}
	}
	if err := m.PutClassAd(n.ctx, n.header); err != nil {
		n.t.Fatalf("sending header: %v", err)
	}
	if err := m.FinishMessage(n.ctx); err != nil {
		n.t.Fatalf("finishing header: %v", err)
	}
	n.rounds++
}

// fetch asks for up to max requests and returns the request ads the schedd
// sends before NO_MORE_JOBS (or before max is reached).
func (n *fakeNegotiator) fetch(max int) []*classad.ClassAd {
	n.t.Helper()
	m := message.NewMessageForStream(n.stream)
	if err := m.PutInt(n.ctx, commands.SEND_RESOURCE_REQUEST_LIST); err != nil {
		n.t.Fatalf("sending SEND_RESOURCE_REQUEST_LIST: %v", err)
	}
	if err := m.PutInt(n.ctx, max); err != nil {
		n.t.Fatalf("sending count: %v", err)
	}
	if err := m.FinishMessage(n.ctx); err != nil {
		n.t.Fatalf("finishing request: %v", err)
	}
	var out []*classad.ClassAd
	for len(out) < max {
		rm := message.NewMessageFromStream(n.stream)
		op, err := rm.GetInt(n.ctx)
		if err != nil {
			n.t.Fatalf("reading reply: %v", err)
		}
		if op == commands.NO_MORE_JOBS {
			break
		}
		if op != commands.JOB_INFO {
			n.t.Fatalf("reply %d, want JOB_INFO or NO_MORE_JOBS", op)
		}
		ad, err := rm.GetClassAd(n.ctx)
		if err != nil {
			n.t.Fatalf("reading request ad: %v", err)
		}
		out = append(out, ad)
	}
	return out
}

// match sends PERMISSION_AND_AD for the request whose representative is
// cluster.proc, from a slot with memory MB of memory.
func (n *fakeNegotiator) match(cluster, proc int, claim string, memory int) {
	n.t.Helper()
	ad := mustParse(n.t, fmt.Sprintf(`[Name="slot1_%s@ep"; MyType="Machine"; Requirements=true; Memory=%d; `+
		`_condor_RESOURCE_CLUSTER=%d; _condor_RESOURCE_PROC=%d]`, claim, memory, cluster, proc))
	m := message.NewMessageForStream(n.stream)
	if err := m.PutInt(n.ctx, commands.PERMISSION_AND_AD); err != nil {
		n.t.Fatalf("sending PERMISSION_AND_AD: %v", err)
	}
	if err := m.PutString(n.ctx, claim); err != nil {
		n.t.Fatalf("sending claim: %v", err)
	}
	if err := m.PutClassAd(n.ctx, ad); err != nil {
		n.t.Fatalf("sending match ad: %v", err)
	}
	if err := m.FinishMessage(n.ctx); err != nil {
		n.t.Fatalf("finishing PERMISSION_AND_AD: %v", err)
	}
}

// reject sends REJECTED_WITH_REASON for the request whose representative is
// cluster.proc and whose autocluster id is acid.
func (n *fakeNegotiator) reject(acid int64, cluster, proc int) {
	n.t.Helper()
	m := message.NewMessageForStream(n.stream)
	if err := m.PutInt(n.ctx, commands.REJECTED_WITH_REASON); err != nil {
		n.t.Fatalf("sending REJECTED_WITH_REASON: %v", err)
	}
	if err := m.PutString(n.ctx, fmt.Sprintf("no match found |%d|%d.%d|", acid, cluster, proc)); err != nil {
		n.t.Fatalf("sending reason: %v", err)
	}
	if err := m.FinishMessage(n.ctx); err != nil {
		n.t.Fatalf("finishing REJECTED_WITH_REASON: %v", err)
	}
}

func (n *fakeNegotiator) end() {
	n.t.Helper()
	m := message.NewMessageForStream(n.stream)
	if err := m.PutInt(n.ctx, commands.END_NEGOTIATE); err != nil {
		n.t.Fatalf("sending END_NEGOTIATE: %v", err)
	}
	if err := m.FinishMessage(n.ctx); err != nil {
		n.t.Fatalf("finishing END_NEGOTIATE: %v", err)
	}
}

// submitIdle queues n idle jobs for alice in one cluster, all alike and asking
// for memory MB, and returns the cluster id.
func submitIdle(t *testing.T, q *queue.Queue, n, memory int) int {
	t.Helper()
	txn := q.Begin("alice")
	c, err := txn.NewCluster()
	if err != nil {
		t.Fatal(err)
	}
	for name, v := range map[string]string{
		"Cmd": `"/bin/true"`, "Requirements": "TARGET.Memory >= RequestMemory",
		"RequestMemory": fmt.Sprint(memory), "RequestCpus": "1",
	} {
		if err := txn.SetAttribute(c, -1, name, v); err != nil {
			t.Fatal(err)
		}
	}
	for i := 0; i < n; i++ {
		if _, err := txn.NewProc(c); err != nil {
			t.Fatal(err)
		}
	}
	if err := txn.Commit(); err != nil {
		t.Fatal(err)
	}
	return c
}

// takeMatches reads n forwarded matches, then checks no more arrive.
func takeMatches(t *testing.T, as *authzSchedd, n int) []negotiate.Match {
	t.Helper()
	var out []negotiate.Match
	for len(out) < n {
		select {
		case m := <-as.matches:
			out = append(out, m)
		case <-time.After(5 * time.Second):
			t.Fatalf("got %d forwarded matches, want %d", len(out), n)
		}
	}
	select {
	case m := <-as.matches:
		t.Fatalf("unexpected extra match for %d.%d", m.Cluster, m.Proc)
	case <-time.After(100 * time.Millisecond):
	}
	return out
}

func matchedJobs(ms []negotiate.Match) []string {
	out := make([]string, len(ms))
	for i, m := range ms {
		out[i] = fmt.Sprintf("%d.%d", m.Cluster, m.Proc)
	}
	return out
}

// TestNegotiatePrefetchThenDeliver: with prefetch, the negotiator fetches the
// request list in one round and sends the matches for it in the next. Each
// match must go to its own job of the matched request, as when the matches
// arrive in the round that sent the request.
func TestNegotiatePrefetchThenDeliver(t *testing.T) {
	as := startAuthzSchedd(t, map[string]string{
		"ALLOW_NEGOTIATOR": "negotiator@pool",
		"ALLOW_READ":       "*",
	})
	c := submitIdle(t, as.q, 3, 128)
	n := newFakeNegotiator(t, as)

	// Prefetch round.
	n.begin()
	reqs := n.fetch(10)
	if len(reqs) != 1 {
		t.Fatalf("prefetch got %d requests, want 1 (one group of 3)", len(reqs))
	}
	if cnt, _ := reqs[0].EvaluateAttrInt("_condor_RESOURCE_COUNT"); cnt != 3 {
		t.Fatalf("request count %d, want 3", cnt)
	}
	n.end()

	// Delivery round: three matches for the one request.
	n.begin()
	for i := 0; i < 3; i++ {
		n.match(c, 0, fmt.Sprintf("claim%d", i), 1024)
	}
	n.end()

	got := matchedJobs(takeMatches(t, as, 3))
	want := []string{fmt.Sprintf("%d.0", c), fmt.Sprintf("%d.1", c), fmt.Sprintf("%d.2", c)}
	if strings.Join(got, " ") != strings.Join(want, " ") {
		t.Fatalf("delivery-round matches went to %v, want %v", got, want)
	}
}

// TestNegotiateDeliverAfterQueueChanged: jobs removed, held or matched between
// the prefetch and the delivery round get no match. A match goes to the
// request's representative if it still can take one, else to the next job of
// the request, else to any other idle job of the submitter that the slot fits
// (FindRunnableJob), else it is released (job -1.-1).
func TestNegotiateDeliverAfterQueueChanged(t *testing.T) {
	as := startAuthzSchedd(t, map[string]string{
		"ALLOW_NEGOTIATOR": "negotiator@pool",
		"ALLOW_READ":       "*",
	})
	a := submitIdle(t, as.q, 4, 128)
	b := submitIdle(t, as.q, 1, 256)
	n := newFakeNegotiator(t, as)

	n.begin()
	if reqs := n.fetch(10); len(reqs) != 2 {
		t.Fatalf("prefetch got %d requests, want 2", len(reqs))
	}
	n.end()

	// Between the rounds: hold a.0 (the representative), remove a.1, and the
	// schedd gets a match for a.2 elsewhere.
	if !as.q.Modify(a, 0, func(ad *classad.ClassAd) { _ = ad.Set("JobStatus", int64(queue.StatusHeld)) }) {
		t.Fatal("hold failed")
	}
	txn := as.q.Begin("alice")
	if err := txn.DestroyProc(a, 1); err != nil {
		t.Fatal(err)
	}
	if err := txn.Commit(); err != nil {
		t.Fatal(err)
	}
	as.matched.Store(queue.JobID{Cluster: a, Proc: 2}, true)

	n.begin()
	n.match(a, 0, "a1", 200) // a.3: the one job of the request left
	n.match(a, 0, "a2", 200) // none left; b.0 does not fit 200 MB: released
	n.match(a, 0, "a3", 512) // none left; b.0 fits
	n.match(b, 0, "b1", 512) // b.0 has its match: released
	n.end()

	got := matchedJobs(takeMatches(t, as, 4))
	want := []string{fmt.Sprintf("%d.3", a), "-1.-1", fmt.Sprintf("%d.0", b), "-1.-1"}
	if strings.Join(got, " ") != strings.Join(want, " ") {
		t.Fatalf("delivery-round matches went to %v, want %v", got, want)
	}
}

// TestNegotiateDeliveryRoundFetchesMore: when the prefetched list filled the
// batch, the negotiator asks for more in the delivery round, after the
// matches and rejections for the prefetched requests. The schedd must not
// offer again the jobs that just got matches or an autocluster just rejected,
// and the next cycle's prefetch must leave out the matched jobs.
func TestNegotiateDeliveryRoundFetchesMore(t *testing.T) {
	as := startAuthzSchedd(t, map[string]string{
		"ALLOW_NEGOTIATOR": "negotiator@pool",
		"ALLOW_READ":       "*",
	})
	a := submitIdle(t, as.q, 2, 128)
	b := submitIdle(t, as.q, 2, 256)
	c := submitIdle(t, as.q, 1, 512)
	n := newFakeNegotiator(t, as)

	// Prefetch round: a full batch of 2 (no NO_MORE_JOBS).
	n.begin()
	reqs := n.fetch(2)
	if len(reqs) != 2 {
		t.Fatalf("prefetch got %d requests, want 2", len(reqs))
	}
	bACID, _ := reqs[1].EvaluateAttrInt("AutoClusterId")
	n.end()

	// Delivery round: both a jobs matched, b rejected, then more requests.
	n.begin()
	n.match(a, 0, "a1", 1024)
	n.match(a, 0, "a2", 1024)
	n.reject(bACID, b, 0)
	more := n.fetch(10)
	n.end()
	if got := matchedJobs(takeMatches(t, as, 2)); strings.Join(got, " ") != fmt.Sprintf("%d.0 %d.1", a, a) {
		t.Fatalf("matches went to %v, want %d.0 %d.1", got, a, a)
	}
	if len(more) != 1 || reqID(more[0]) != fmt.Sprintf("%d.0", c) {
		t.Fatalf("delivery round offered %v, want only %d.0", reqIDs(more), c)
	}

	// Next cycle's prefetch: the a jobs hold matches; b and c are offered.
	n.begin()
	next := n.fetch(10)
	n.end()
	if got, want := reqIDs(next), []string{fmt.Sprintf("%d.0", b), fmt.Sprintf("%d.0", c)}; strings.Join(got, " ") != strings.Join(want, " ") {
		t.Fatalf("next prefetch offered %v, want %v", got, want)
	}
}

func reqID(ad *classad.ClassAd) string {
	c, _ := ad.EvaluateAttrInt("ClusterId")
	p, _ := ad.EvaluateAttrInt("ProcId")
	return fmt.Sprintf("%d.%d", c, p)
}

func reqIDs(ads []*classad.ClassAd) []string {
	out := make([]string, len(ads))
	for i, ad := range ads {
		out[i] = reqID(ad)
	}
	return out
}
