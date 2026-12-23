package main

import (
	"testing"

	"github.com/htcondor/cedar/commands"
	"github.com/htcondor/cedar/message"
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
