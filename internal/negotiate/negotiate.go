// Package negotiate implements the schedd side of the NEGOTIATE (416) protocol:
// the inner matchmaking loop a condor_negotiator drives after it locates the
// schedd's Submitter ad. The handler reads the negotiation header, offers the
// submitter's idle jobs as batched resource requests (a resource-request list),
// and, for each PERMISSION_AND_AD the negotiator hands back, forwards the (claim
// id, match ad) to the scheduler core so it can claim the startd and run a shadow.
//
// Wire behavior is a faithful port of ScheddNegotiate (schedd_negotiate.cpp) and
// Scheduler::negotiate (schedd.cpp), driven against the modern
// ResourceRequestList negotiator (matchmaker_negotiate.cpp):
//
//   - header: NEGOTIATE + ClassAd{Owner, AutoClusterAttrs, SubmitterTag, ...} + EOM
//   - inner opcodes, one CEDAR message each:
//     SEND_JOB_INFO(417)                 -> JOB_INFO(419)+ad+EOM | NO_MORE_JOBS(418)+EOM
//     SEND_RESOURCE_REQUEST_LIST(518)+N  -> up to N JOB_INFO ads, then NO_MORE_JOBS
//     PERMISSION_AND_AD(472)             -> secret claim id + match ad (a match!)
//     REJECTED(426) / REJECTED_WITH_REASON(476)
//     END_NEGOTIATE(425)                 -> round over; keep the socket for next cycle
//
// A request batch answered with NO_MORE_JOBS and no JOB_INFO also ends the round
// (sendResourceRequestList / sendJobInfo set m_negotiation_finished): the
// negotiator sends no END_NEGOTIATE after it (ResourceRequestList::tryRetrieve),
// so the socket goes straight back to waiting for the next NEGOTIATE.
//
// Resource-request-list batching (BuildPrioRecArray + resource_request_list in
// schedd.cpp, sendResourceRequestList/nextJob in schedd_negotiate.cpp): idle jobs
// are streamed from the queue in negotiator priority order and folded into groups
// of consecutive jobs sharing a significant-attribute projection. Each group is
// offered as ONE request carrying ResourceRequestCount = the group size, so the
// negotiator may hand back several matches for a single request. Jobs that already
// have a match are left out of the list, and a group whose autocluster the
// negotiator rejected is not offered again in the round.
//
// A PERMISSION_AND_AD echoes the representative job's _condor_RESOURCE_CLUSTER/PROC
// and nothing else about the request. As in MainScheddNegotiate::scheduler_handleMatch
// (schedd.cpp), the match goes to the representative if it is still idle and has no
// match; otherwise to another idle, unmatched job of the submitter. The handler keeps
// no request state between rounds, so this works the same whether the request was
// sent in this round or, with the negotiator's prefetch (NEGOTIATOR_PREFETCH_REQUESTS),
// in an earlier round that ended right after the request list: the prefetch round
// fetches the list and ends, and the matches for it arrive in the next NEGOTIATE.
//
// The negotiator reuses one cached socket across cycles (matchmaker.cpp: on a warm
// socket it writes a bare command int with no re-handshake), so at END_NEGOTIATE we
// Conn.KeepAlive() and return nil: cedar's server then reads the next NEGOTIATE
// command integer on the same encrypted session.
package negotiate

import (
	"context"
	"errors"
	"fmt"
	"io"
	"iter"
	"strconv"
	"strings"

	"github.com/PelicanPlatform/classad/classad"
	"github.com/PelicanPlatform/classad/collections"
	"github.com/htcondor/cedar/commands"
	"github.com/htcondor/cedar/message"
	cedarserver "github.com/htcondor/cedar/server"
	"github.com/htcondor/golang-htcondor/logging"

	"github.com/bbockelm/golang-ap/internal/queue"
	"github.com/bbockelm/golang-ap/internal/stats"
)

// HTCondor resource-request / diagnostic attribute names (condor_attributes.h).
const (
	attrResourceRequestCount     = "_condor_RESOURCE_COUNT"
	attrResourceRequestCluster   = "_condor_RESOURCE_CLUSTER"
	attrResourceRequestProc      = "_condor_RESOURCE_PROC"
	attrAutoClusterID            = "AutoClusterId"
	attrWantMatchDiagnostics     = "WantMatchDiagnostics"
	attrWantPslotPreemption      = "WantPslotPreemption"
	attrAutoClusterAttrs         = "AutoClusterAttrs"
	attrMatchedConcurrencyLimits = "MatchedConcurrencyLimits"
)

// alwaysSignificant are the job attributes the schedd always folds into the RRL
// projection regardless of what the negotiator names in AutoClusterAttrs. This
// mirrors the C++ schedd's MinimalSigAttrs (Requirements, Rank, ConcurrencyLimits)
// plus the Request* resources, so jobs differing in a resource ask never collapse
// into one request even if the negotiator's significant-attribute set omits them.
var alwaysSignificant = []string{
	"Requirements", "Rank", "ConcurrencyLimits",
	"RequestCpus", "RequestMemory", "RequestDisk",
}

// Match is one negotiator-granted match handed to the scheduler core.
type Match struct {
	Cluster, Proc int
	ClaimID       string // primary startd claim id
	ExtraClaims   string // space-separated extra claim ids (pslot splitting)
	SlotName      string // matched slot's ATTR_NAME
	MatchAd       *classad.ClassAd
}

// Handler answers NEGOTIATE for one schedd. It reads idle jobs from the queue and
// forwards granted matches to onMatch (the scheduler core's Submit path).
type Handler struct {
	q        *queue.Queue
	log      *logging.Logger
	onMatch  func(Match)
	hasMatch func(cluster, proc int) bool
	stats    *stats.Collector
}

// New builds a NEGOTIATE handler. onMatch is invoked (from the handler goroutine)
// for every PERMISSION_AND_AD the negotiator sends.
func New(q *queue.Queue, log *logging.Logger, onMatch func(Match)) *Handler {
	return &Handler{q: q, log: log, onMatch: onMatch}
}

// SetHasMatch wires the scheduler's record of which jobs it holds a match for
// (the C++ schedd's FindMrecByJobID). Jobs it reports are left out of resource
// requests and are not given another match. It must count a match from the
// moment onMatch is called. nil (the default) reports none, leaving only the
// matches given in the current round.
func (h *Handler) SetHasMatch(fn func(cluster, proc int) bool) { h.hasMatch = fn }

// SetStats wires the stats collector so each negotiation round the schedd handles
// is counted (NegotiationCycles). nil-safe.
func (h *Handler) SetStats(s *stats.Collector) { h.stats = s }

// Register installs Handle for NEGOTIATE on srv at NEGOTIATOR, the only level
// the C++ schedd accepts it at (Scheduler::Register, schedd.cpp).
func (h *Handler) Register(srv *cedarserver.Server) {
	srv.Handle(commands.NEGOTIATE, h.Handle, "NEGOTIATOR")
}

// groupState tracks, for the duration of a round, the jobs of one resource
// request in priority order and how far match assignment has got through them.
// It is a group offered in this round, or one rebuilt from the queue for a match
// to a request sent in an earlier round.
type groupState struct {
	rep       queue.JobID
	acid      int64
	ids       []queue.JobID
	assignIdx int
}

// round is the per-negotiation state, discarded when the round ends as the C++
// ScheddNegotiate is: the open priority cursor over the submitter's idle jobs
// plus the bookkeeping to assign batched matches. Nothing carries over to the
// next round except, through the scheduler (Handler.hasMatch), which jobs hold
// a match.
type round struct {
	h          *Handler
	owner      string
	projection []string
	next       func() (queue.RequestGroup, bool)
	stop       func()
	byRep      map[queue.JobID]*groupState
	last       *groupState          // most recently offered group (for a reasonless REJECTED)
	rejected   map[int64]bool       // autoclusters the negotiator rejected this round
	assigned   map[queue.JobID]bool // jobs given a match this round
	sent       int
	matched    int
}

// Handle serves one NEGOTIATE command (one negotiation round). It runs the inner
// opcode loop until END_NEGOTIATE or a bare NO_MORE_JOBS (then keeps the socket
// alive for the next cycle) or the negotiator closes the connection.
func (h *Handler) Handle(ctx context.Context, c *cedarserver.Conn) error {
	// Header: the leading command int was already consumed (by the handshake on a
	// fresh socket, or by cedar's keepalive read on a warm one). Read the header
	// ClassAd from the same message on a warm socket, or a fresh one otherwise.
	rm := c.Message
	if rm == nil {
		rm = message.NewMessageFromStream(c.Stream)
	}
	header, err := rm.GetClassAd(ctx)
	if err != nil {
		return fmt.Errorf("negotiate: reading header: %w", err)
	}
	owner, _ := header.EvaluateAttrString("Owner")
	if owner == "" {
		return fmt.Errorf("negotiate: header missing Owner (submitter)")
	}
	projection := buildProjection(header)
	h.stats.IncNegotiationCycles()
	h.log.Info(logging.DestinationGeneral, "NEGOTIATE started",
		"submitter", owner, "remote", c.RemoteAddr, "sig_attrs", strings.Join(projection, ","))

	r := &round{
		h:          h,
		owner:      owner,
		projection: projection,
		byRep:      map[queue.JobID]*groupState{},
		rejected:   map[int64]bool{},
		assigned:   map[queue.JobID]bool{},
	}
	r.next, r.stop = iter.Pull(h.q.IdleRequestGroupsExcept(owner, projection, r.matchedJob))
	defer r.stop()

	for {
		msg := message.NewMessageFromStream(c.Stream)
		op, err := msg.GetInt(ctx)
		if err != nil {
			if errors.Is(err, io.EOF) {
				h.log.Debug(logging.DestinationGeneral, "NEGOTIATE socket closed by negotiator", "submitter", owner)
				return nil
			}
			return fmt.Errorf("negotiate: reading opcode: %w", err)
		}

		switch op {
		case commands.SEND_JOB_INFO, commands.SEND_RESOURCE_REQUEST_LIST:
			n := 1
			if op == commands.SEND_RESOURCE_REQUEST_LIST {
				v, err := msg.GetInt(ctx)
				if err != nil {
					return fmt.Errorf("negotiate: reading resource-request count: %w", err)
				}
				n = int(v)
			}
			ended, err := r.sendRequests(ctx, c, n)
			if err != nil {
				return err
			}
			if ended {
				r.finish(c)
				return nil
			}

		case commands.PERMISSION_AND_AD:
			m, err := h.readMatch(ctx, msg)
			if err != nil {
				return err
			}
			r.handleMatch(m)

		case commands.REJECTED:
			r.handleReject("")

		case commands.REJECTED_WITH_REASON:
			reason, err := msg.GetString(ctx)
			if err != nil {
				return fmt.Errorf("negotiate: reading reject reason: %w", err)
			}
			// We advertise WantMatchDiagnostics=2 (string, no diagnostics ad), so
			// no ClassAd follows the reason.
			r.handleReject(reason)

		case commands.END_NEGOTIATE:
			r.finish(c)
			return nil

		default:
			return fmt.Errorf("negotiate: unexpected opcode %d (%s)", op, commands.GetCommandName(op))
		}
	}
}

// buildProjection derives the significant-attribute projection for the round from
// the negotiator's AutoClusterAttrs header (a comma-separated list) unioned with
// the always-significant attributes, order-preserving and de-duplicated.
func buildProjection(header *classad.ClassAd) []string {
	seen := map[string]bool{}
	var out []string
	add := func(name string) {
		name = strings.TrimSpace(name)
		if name == "" || seen[name] {
			return
		}
		seen[name] = true
		out = append(out, name)
	}
	if s, ok := header.EvaluateAttrString(attrAutoClusterAttrs); ok {
		for _, name := range strings.Split(s, ",") {
			add(name)
		}
	}
	for _, name := range alwaysSignificant {
		add(name)
	}
	return out
}

// finish ends the round and keeps the socket for the negotiator's next cycle (it
// reuses it with a bare NEGOTIATE command int, no re-handshake).
func (r *round) finish(c *cedarserver.Conn) {
	r.h.log.Info(logging.DestinationGeneral, "NEGOTIATE round finished",
		"submitter", r.owner, "matched", r.matched, "requests_sent", r.sent)
	c.KeepAlive()
}

// sendRequests answers a SEND_JOB_INFO (n==1) or SEND_RESOURCE_REQUEST_LIST (n
// requests) by pulling up to n groups off the priority cursor and sending each as
// one JOB_INFO. A group whose autocluster the negotiator rejected this round is
// skipped (ScheddNegotiate::nextJob). When the cursor is exhausted mid-batch it
// sends a single NO_MORE_JOBS and stops (matching sendResourceRequestList in
// schedd_negotiate.cpp). ended reports that the batch was a bare NO_MORE_JOBS,
// which ends the round.
func (r *round) sendRequests(ctx context.Context, c *cedarserver.Conn, n int) (ended bool, err error) {
	for i := 0; i < n; {
		g, ok := r.next()
		if !ok {
			return i == 0, r.sendNoMoreJobs(ctx, c)
		}
		if r.rejected[groupACID(g)] {
			continue
		}
		if err := r.sendGroup(ctx, c, g); err != nil {
			return false, err
		}
		i++
	}
	return false, nil
}

// groupACID is the autocluster id offered for a group: its projection checksum,
// folded to a positive int as the negotiator reads it.
func groupACID(g queue.RequestGroup) int64 { return int64(uint32(g.Checksum) & 0x7fffffff) }

// sendGroup registers a group for match reassignment and sends its representative
// job ad with ResourceRequestCount = the group size.
func (r *round) sendGroup(ctx context.Context, c *cedarserver.Conn, g queue.RequestGroup) error {
	rep := g.JobIDs[0]
	acid := groupACID(g)
	gs := &groupState{rep: rep, acid: acid, ids: g.JobIDs}
	r.byRep[rep] = gs
	r.last = gs

	ad := r.h.buildRequestAd(g.Rep, rep, len(g.JobIDs), acid)
	out := message.NewMessageForStream(c.Stream)
	if err := out.PutInt(ctx, commands.JOB_INFO); err != nil {
		return fmt.Errorf("negotiate: sending JOB_INFO: %w", err)
	}
	if err := out.PutClassAd(ctx, ad); err != nil {
		return fmt.Errorf("negotiate: sending job ad: %w", err)
	}
	if err := out.FinishMessage(ctx); err != nil {
		return fmt.Errorf("negotiate: finishing JOB_INFO: %w", err)
	}
	r.sent++
	// A batched request (count>1) is logged at Info so the grouping is always
	// visible (and assertable) regardless of debug verbosity; singletons stay quiet.
	logReq := r.h.log.Debug
	if len(g.JobIDs) > 1 {
		logReq = r.h.log.Info
	}
	logReq(logging.DestinationGeneral, "sent resource request",
		"submitter", r.owner, "representative", fmt.Sprintf("%d.%d", rep.Cluster, rep.Proc),
		"count", len(g.JobIDs), "autocluster", acid)
	return nil
}

func (r *round) sendNoMoreJobs(ctx context.Context, c *cedarserver.Conn) error {
	out := message.NewMessageForStream(c.Stream)
	if err := out.PutInt(ctx, commands.NO_MORE_JOBS); err != nil {
		return fmt.Errorf("negotiate: sending NO_MORE_JOBS: %w", err)
	}
	if err := out.FinishMessage(ctx); err != nil {
		return fmt.Errorf("negotiate: finishing NO_MORE_JOBS: %w", err)
	}
	return nil
}

// handleMatch assigns one PERMISSION_AND_AD to a job and forwards it to the
// scheduler core. The match ad names only the request's representative job
// (_condor_RESOURCE_CLUSTER/PROC). As MainScheddNegotiate::scheduler_handleMatch
// does, the match goes to the representative when it can take it (still idle, no
// match); otherwise to another job (pickJob). With no job for it, the match goes
// to the core with job -1.-1, and the core releases the claim.
func (r *round) handleMatch(m Match) {
	rep := queue.JobID{Cluster: m.Cluster, Proc: m.Proc}
	job, ok := r.pickJob(rep, m.MatchAd)
	if !ok {
		r.h.log.Info(logging.DestinationGeneral, "NEGOTIATE match has no idle job to run; releasing",
			"submitter", r.owner, "representative", fmt.Sprintf("%d.%d", rep.Cluster, rep.Proc), "slot", m.SlotName)
		m.Cluster, m.Proc = -1, -1
	} else {
		m.Cluster, m.Proc = job.Cluster, job.Proc
		r.assigned[job] = true
		r.matched++
		r.h.log.Info(logging.DestinationGeneral, "NEGOTIATE match granted",
			"submitter", r.owner, "job", fmt.Sprintf("%d.%d", m.Cluster, m.Proc), "slot", m.SlotName)
	}
	if r.h.onMatch != nil {
		r.h.onMatch(m)
	}
}

// pickJob chooses the job a match runs: the representative if it can take the
// match; else the next job of the representative's request that can, in
// priority order; else, as FindRunnableJob (qmgmt.cpp) does, the submitter's
// highest-priority job that can and that matches the slot.
func (r *round) pickJob(rep queue.JobID, slot *classad.ClassAd) (queue.JobID, bool) {
	if rep.Cluster >= 0 && rep.Proc >= 0 {
		if r.canTake(rep) {
			return rep, true
		}
		if gs := r.groupFor(rep); gs != nil {
			if id, ok := gs.next(r.canTake); ok {
				return id, true
			}
		}
	}
	return r.findRunnable(slot)
}

// matchedJob reports whether job id already has a match: one given this round,
// or one the scheduler holds. Such a job is left out of resource requests (the
// C++ schedd skips PrioRec entries with match_in_flight) and given no other match.
func (r *round) matchedJob(id queue.JobID) bool {
	if r.assigned[id] {
		return true
	}
	return r.h.hasMatch != nil && r.h.hasMatch(id.Cluster, id.Proc)
}

// canTake reports whether job id can take a match: it is idle and has none
// (MainScheddNegotiate::scheduler_skipJob).
func (r *round) canTake(id queue.JobID) bool {
	return !r.matchedJob(id) && r.h.q.JobStatus(id.Cluster, id.Proc) == queue.StatusIdle
}

// groupFor returns the request group whose representative is rep. A group not
// offered in this round -- the negotiator's prefetch sent the request in an
// earlier round -- is rebuilt from the queue: the submitter's idle jobs whose
// significant attributes equal the representative's, in priority order. There is
// none if the representative is gone from the queue.
func (r *round) groupFor(rep queue.JobID) *groupState {
	if gs := r.byRep[rep]; gs != nil {
		return gs
	}
	ad, ok := r.h.q.Get(rep.Cluster, rep.Proc)
	if !ok {
		return nil
	}
	sum := collections.ProjectionChecksum(ad, r.projection)
	gs := &groupState{rep: rep, acid: int64(uint32(sum) & 0x7fffffff)}
	for id, jad := range r.h.q.IdleJobs(r.owner) {
		if collections.ProjectionChecksum(jad, r.projection) == sum {
			gs.ids = append(gs.ids, id)
		}
	}
	r.byRep[rep] = gs
	return gs
}

// next returns the next job of the group, in priority order, for which ok
// reports true, advancing the assignment cursor past every job it inspects.
func (gs *groupState) next(ok func(queue.JobID) bool) (queue.JobID, bool) {
	for gs.assignIdx < len(gs.ids) {
		id := gs.ids[gs.assignIdx]
		gs.assignIdx++
		if ok(id) {
			return id, true
		}
	}
	return queue.JobID{}, false
}

// findRunnable is FindRunnableJob (qmgmt.cpp) for a match: the submitter's
// highest-priority idle job without a match whose Requirements and the slot's
// both accept the other and whose ConcurrencyLimits are the ones the negotiator
// matched (MatchedConcurrencyLimits). Once one job of an autocluster fails, the
// rest of that autocluster is passed over.
func (r *round) findRunnable(slot *classad.ClassAd) (queue.JobID, bool) {
	if slot == nil {
		return queue.JobID{}, false
	}
	limits, _ := slot.EvaluateAttrString(attrMatchedConcurrencyLimits)
	failed := map[uint64]bool{}
	for id, ad := range r.h.q.IdleJobs(r.owner) {
		if r.matchedJob(id) {
			continue
		}
		sum := collections.ProjectionChecksum(ad, r.projection)
		if failed[sum] {
			continue
		}
		if !isAMatch(ad, slot) || !strings.EqualFold(jobLimits(ad, slot), limits) {
			failed[sum] = true
			continue
		}
		return id, true
	}
	return queue.JobID{}, false
}

// isAMatch reports whether the job's and the slot's Requirements each evaluate
// to true against the other (IsAMatch). Neither ad is modified.
func isAMatch(job, slot *classad.ClassAd) bool {
	return requirementsMet(job, slot) && requirementsMet(slot, job)
}

func requirementsMet(my, target *classad.ClassAd) bool {
	expr, ok := my.Lookup("Requirements")
	if !ok || expr == nil {
		return false
	}
	v := my.EvaluateExprAgainst(expr.AST(), target)
	b, err := v.BoolValue()
	return v.IsBool() && err == nil && b
}

// jobLimits is the job's ConcurrencyLimits evaluated against the slot, "" if
// it has none.
func jobLimits(job, slot *classad.ClassAd) string {
	expr, ok := job.Lookup("ConcurrencyLimits")
	if !ok || expr == nil {
		return ""
	}
	s, err := job.EvaluateExprAgainst(expr.AST(), slot).StringValue()
	if err != nil {
		return ""
	}
	return s
}

// handleReject notes a rejected autocluster so the round offers no more of it
// (ScheddNegotiate::setAutoClusterRejected). With WantMatchDiagnostics set, the
// negotiator appends "|autocluster|cluster.proc|" to the reason; the autocluster
// it names is the one rejected, whichever round offered it. A reasonless REJECTED
// (or one without the suffix) falls back to the most recently offered group.
func (r *round) handleReject(reason string) {
	rep := "?"
	if acid, id, ok := parseRejectSuffix(reason); ok {
		r.rejected[acid] = true
		rep = fmt.Sprintf("%d.%d", id.Cluster, id.Proc)
	} else if r.last != nil {
		r.rejected[r.last.acid] = true
		rep = fmt.Sprintf("%d.%d", r.last.rep.Cluster, r.last.rep.Proc)
	}
	r.h.log.Debug(logging.DestinationGeneral, "NEGOTIATE request rejected",
		"submitter", r.owner, "representative", rep, "reason", trimReason(reason))
}

// buildRequestAd builds the ad offered to the negotiator for a group: the full
// flattened representative job ad plus the attributes sendJobInfo always adds. rep
// is the representative's id (echoed back in matches); count is the group size.
func (h *Handler) buildRequestAd(job *classad.ClassAd, rep queue.JobID, count int, acid int64) *classad.ClassAd {
	ad := classad.New()
	for _, name := range job.GetAttributes() {
		if expr, ok := job.Lookup(name); ok {
			ad.InsertExpr(name, expr)
		}
	}
	_ = ad.Set("ClusterId", int64(rep.Cluster))
	_ = ad.Set("ProcId", int64(rep.Proc))
	_ = ad.Set(attrResourceRequestCount, int64(count))
	_ = ad.Set(attrAutoClusterID, acid)
	_ = ad.Set(attrWantMatchDiagnostics, int64(2))
	_ = ad.Set(attrWantPslotPreemption, true)
	return ad
}

// readMatch reads a PERMISSION_AND_AD body: secret claim id (a string on the
// encrypted session) + the startd match ad. The claim id may carry extra claims
// after a space. The representative job id lives in the match ad's
// _condor_RESOURCE_CLUSTER/PROC.
func (h *Handler) readMatch(ctx context.Context, msg *message.Message) (Match, error) {
	claimBlob, err := msg.GetString(ctx)
	if err != nil {
		return Match{}, fmt.Errorf("negotiate: reading claim id: %w", err)
	}
	matchAd, err := msg.GetClassAd(ctx)
	if err != nil {
		return Match{}, fmt.Errorf("negotiate: reading match ad: %w", err)
	}
	claimID, extra := claimBlob, ""
	if i := strings.IndexByte(claimBlob, ' '); i >= 0 {
		claimID = claimBlob[:i]
		extra = strings.TrimSpace(claimBlob[i+1:])
	}
	m := Match{ClaimID: claimID, ExtraClaims: extra, MatchAd: matchAd, Cluster: -1, Proc: -1}
	if v, ok := matchAd.EvaluateAttrInt(attrResourceRequestCluster); ok {
		m.Cluster = int(v)
	}
	if v, ok := matchAd.EvaluateAttrInt(attrResourceRequestProc); ok {
		m.Proc = int(v)
	}
	m.SlotName, _ = matchAd.EvaluateAttrString("Name")
	return m, nil
}

// parseRejectSuffix extracts the autocluster id and the representative
// "cluster.proc" from a reject reason of the form "reason |autocluster|cluster.proc|"
// (the suffix the negotiator appends when WantMatchDiagnostics is set).
func parseRejectSuffix(reason string) (acid int64, rep queue.JobID, ok bool) {
	parts := strings.Split(reason, "|")
	if len(parts) < 3 {
		return 0, queue.JobID{}, false
	}
	acid, err := strconv.ParseInt(strings.TrimSpace(parts[1]), 10, 64)
	if err != nil {
		return 0, queue.JobID{}, false
	}
	jid := strings.TrimSpace(parts[2])
	dot := strings.IndexByte(jid, '.')
	if dot < 0 {
		return 0, queue.JobID{}, false
	}
	c, err1 := strconv.Atoi(jid[:dot])
	p, err2 := strconv.Atoi(jid[dot+1:])
	if err1 != nil || err2 != nil {
		return 0, queue.JobID{}, false
	}
	return acid, queue.JobID{Cluster: c, Proc: p}, true
}

// trimReason drops the " |autocluster|cluster.proc|" job-id suffix the negotiator
// appends to a reject reason when WantMatchDiagnostics is set.
func trimReason(reason string) string {
	if i := strings.IndexByte(reason, '|'); i >= 0 {
		return strings.TrimSpace(reason[:i])
	}
	return reason
}
