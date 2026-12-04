//go:build linux

package ebpfcollector

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"

	"github.com/melancholiakh/kintegrity/internal/fingerprint"
)

type fakeLink struct {
	infoErr error
	progID  ebpf.ProgramID
}

func (f fakeLink) Info() (*link.Info, error) {
	if f.infoErr != nil {
		return nil, f.infoErr
	}
	return &link.Info{Program: f.progID}, nil
}

func (f fakeLink) Close() error { return nil }

func TestLinuxCollectorFiltersStaleSnapshotGenEvents(t *testing.T) {
	c := &LinuxCollector{
		observedLoads: make(map[string]fingerprint.KernelTelemetryEvent),
		hasModFree:    true,
		hasSnapGenMap: true,
		activeGen:     2,
		snapDoneCh:    make(chan snapResult, 1),
		triggerCh:     make(chan struct{}, 1),
	}

	// Late snapshot event and EVT_SNAPSHOT_END from timed-out gen=1 must be ignored.
	c.handleRingbufEvent(fingerprint.KernelTelemetryEvent{EventType: 1, Index: 5, SnapshotGen: 1})
	c.handleRingbufEvent(fingerprint.KernelTelemetryEvent{EventType: 10, SnapshotGen: 1})
	select {
	case g := <-c.snapDoneCh:
		t.Fatalf("expected late EVT_SNAPSHOT_END gen=1 to be ignored, got %+v", g)
	default:
	}

	// Current gen=2 snapshot event and async EVT_MODULE_LOAD (gen=0) must be kept.
	c.handleRingbufEvent(fingerprint.KernelTelemetryEvent{EventType: 1, Index: 12, SnapshotGen: 2})
	c.handleRingbufEvent(fingerprint.KernelTelemetryEvent{EventType: 9, Flags: 1, Name: "evil_lkm"})
	c.handleRingbufEvent(fingerprint.KernelTelemetryEvent{EventType: 10, SnapshotGen: 2})

	select {
	case res := <-c.snapDoneCh:
		if res.gen != 2 || res.dropped != 0 {
			t.Fatalf("expected EVT_SNAPSHOT_END gen=2 dropped=0, got %+v", res)
		}
	default:
		t.Fatal("expected EVT_SNAPSHOT_END gen=2 signal")
	}

	if len(c.pending) != 2 || c.pending[0].Index != 12 || c.pending[1].Name != "evil_lkm" {
		t.Fatalf("unexpected pending events after generation filtering: %+v", c.pending)
	}

	// Aborting gen=2 must purge snapshot events while preserving async module load events.
	c.abortSnapshot(2)
	if c.activeGen != 0 {
		t.Fatalf("expected activeGen=0 after abort, got %d", c.activeGen)
	}
	if len(c.pending) != 1 || c.pending[0].EventType != 9 || c.pending[0].Name != "evil_lkm" {
		t.Fatalf("expected only async EVT_MODULE_LOAD retained after abort, got %+v", c.pending)
	}
}

func TestLinuxCollectorPollSnapshotTimeoutDetachedLinkAndDroppedEvents(t *testing.T) {
	c := &LinuxCollector{
		observedLoads: make(map[string]fingerprint.KernelTelemetryEvent),
		hasSnapGenMap: true,
		snapDoneCh:    make(chan snapResult, 1),
		triggerCh:     make(chan struct{}, 1),
	}
	// Inject a stale pending snapshot event; PollSnapshot without EVT_SNAPSHOT_END must time out and return an error.
	c.pending = append(c.pending, fingerprint.KernelTelemetryEvent{EventType: 1, Index: 1, SnapshotGen: 99})
	events, dyn, err := c.PollSnapshot(context.Background())
	if err == nil {
		t.Fatalf("expected PollSnapshot timeout error, got nil (events=%d dyn=%v)", len(events), dyn)
	}
	if len(c.pending) != 0 || c.activeGen != 0 {
		t.Fatalf("expected stale snapshot events purged and activeGen reset on timeout, got pending=%d activeGen=%d", len(c.pending), c.activeGen)
	}

	// Ringbuf dropped events signaled in EVT_SNAPSHOT_END.Flags must reject incomplete snapshot.
	go func() {
		time.Sleep(15 * time.Millisecond)
		c.handleRingbufEvent(fingerprint.KernelTelemetryEvent{EventType: 10, SnapshotGen: 2, Flags: 3})
	}()
	if _, _, err := c.PollSnapshot(context.Background()); err == nil {
		t.Fatal("expected PollSnapshot to reject snapshot when ringbuf reported dropped events")
	}

	// Healthy attached links with matching program ID pass verifyLinks.
	c.links = []attachedLink{
		{name: "tp/sched_process_fork", link: fakeLink{progID: 42}, programID: 42},
	}
	if err := c.verifyLinks(); err != nil {
		t.Fatalf("expected verifyLinks to pass for matching program ID, got %v", err)
	}

	// BPF_LINK_DETACH (program=0) must fail verifyLinks immediately.
	c.links = []attachedLink{
		{name: "tp/sched_process_fork", link: fakeLink{progID: 0}, programID: 42},
	}
	if err := c.verifyLinks(); err == nil {
		t.Fatal("expected verifyLinks to fail on BPF_LINK_DETACH (program=0)")
	}

	// Program ID replacement on existing link must fail verifyLinks immediately.
	c.links = []attachedLink{
		{name: "tp/sched_process_fork", link: fakeLink{progID: 99}, programID: 42},
	}
	if err := c.verifyLinks(); err == nil {
		t.Fatal("expected verifyLinks to fail when attached program ID is replaced")
	}

	// Detached link (BPF_PROG_DETACH simulation) must fail PollSnapshot immediately before emitting healthy heartbeat.
	c.links = []attachedLink{
		{name: "healthy", link: fakeLink{progID: 10}, programID: 10},
		{name: "detached", link: fakeLink{infoErr: errors.New("bad file descriptor")}, programID: 11},
	}
	if _, _, err := c.PollSnapshot(context.Background()); err == nil {
		t.Fatal("expected PollSnapshot to fail when an attached eBPF link is detached")
	}

	// Graceful fallback when coll/telemetry_counters is nil or missing.
	c.coll = nil
	if got := c.readAsyncDropDelta(); got != 0 {
		t.Fatalf("expected readAsyncDropDelta() == 0 when coll is nil, got %d", got)
	}
	c.coll = &ebpf.Collection{Maps: map[string]*ebpf.Map{}}
	if got := c.readAsyncDropDelta(); got != 0 {
		t.Fatalf("expected readAsyncDropDelta() == 0 when telemetry_counters missing, got %d", got)
	}
	c.coll = nil

	// Non-zero delta of async module drops must fail PollSnapshot even when EVT_SNAPSHOT_END reports Flags=0.
	c.links = []attachedLink{{name: "healthy", link: fakeLink{progID: 10}, programID: 10}}
	c.asyncDropDeltaFn = func() uint64 {
		return c.applyCounterDelta(3, &c.prevAsyncDropped)
	}
	go func() {
		time.Sleep(15 * time.Millisecond)
		c.handleRingbufEvent(fingerprint.KernelTelemetryEvent{EventType: 10, SnapshotGen: 3, Flags: 0})
	}()
	if _, _, err := c.PollSnapshot(context.Background()); err == nil || !strings.Contains(err.Error(), "async module") {
		t.Fatalf("expected PollSnapshot async module drop error when drop delta > 0, got %v", err)
	}
	// Once delta returns to 0 (no new drops), delta helper stays idempotent.
	if delta := c.applyCounterDelta(3, &c.prevAsyncDropped); delta != 0 {
		t.Fatalf("expected zero subsequent delta for unchanged counter total, got %d", delta)
	}

	// EVT_SNAPSHOT_END.AuxAddr carries modScanEndNs cleanly when no overflow occurred.
	c.asyncDropDeltaFn = func() uint64 { return 0 }
	go func() {
		time.Sleep(15 * time.Millisecond)
		c.handleRingbufEvent(fingerprint.KernelTelemetryEvent{EventType: 10, SnapshotGen: 4, AuxAddr: 987654321})
	}()
	evs, _, err := c.PollSnapshot(context.Background())
	if err != nil {
		t.Fatalf("expected healthy PollSnapshot, got %v", err)
	}
	foundEnd := false
	for _, ev := range evs {
		if ev.EventType == 10 && ev.AuxAddr == 987654321 {
			foundEnd = true
			break
		}
	}
	if !foundEnd {
		t.Fatalf("expected PollSnapshot to propagate EVT_SNAPSHOT_END modScanEndNs=987654321, got %+v", evs)
	}

	// Userspace pending queue overflow (> maxPendingEvents) must fail PollSnapshot instead of silent drop.
	for i := 0; i <= maxPendingEvents; i++ {
		c.handleRingbufEvent(fingerprint.KernelTelemetryEvent{EventType: 1, Index: uint32(i), SnapshotGen: 5})
	}
	go func() {
		time.Sleep(15 * time.Millisecond)
		c.handleRingbufEvent(fingerprint.KernelTelemetryEvent{EventType: 10, SnapshotGen: 5, AuxAddr: 1000})
	}()
	if _, _, err := c.PollSnapshot(context.Background()); err == nil || !strings.Contains(err.Error(), "overflowed") {
		t.Fatalf("expected userspace pending queue overflow error, got %v", err)
	}

	// DisableAsyncTrigger=true must suppress pushing EVT_MODULE_LOAD notifications to triggerCh.
	cNoTrig := &LinuxCollector{
		cfg:           Config{DisableAsyncTrigger: true},
		observedLoads: make(map[string]fingerprint.KernelTelemetryEvent),
		snapDoneCh:    make(chan snapResult, 1),
		triggerCh:     make(chan struct{}, 1),
	}
	cNoTrig.handleRingbufEvent(fingerprint.KernelTelemetryEvent{EventType: 9, Flags: 1, Name: "evil_lkm"})
	select {
	case <-cNoTrig.triggerCh:
		t.Fatal("expected DisableAsyncTrigger=true not to push EVT_MODULE_LOAD to triggerCh")
	default:
	}
}

func TestValidateRequiredPrograms(t *testing.T) {
	if err := validateRequiredPrograms(nil); err == nil {
		t.Fatal("expected error for nil program map")
	}

	for _, omitted := range requiredBPFPrograms {
		progs := map[string]*ebpf.Program{
			"collect_kernel_snapshot": &ebpf.Program{},
			"trace_module_load":       &ebpf.Program{},
			"trace_sys_enter_bpf":     &ebpf.Program{},
		}
		delete(progs, omitted)
		err := validateRequiredPrograms(progs)
		if err == nil || !strings.Contains(err.Error(), omitted) {
			t.Fatalf("missing %s: expected error mentioning %q, got %v", omitted, omitted, err)
		}

		progs[omitted] = nil
		errNil := validateRequiredPrograms(progs)
		if errNil == nil || !strings.Contains(errNil.Error(), omitted) {
			t.Fatalf("nil %s: expected error mentioning %q, got %v", omitted, omitted, errNil)
		}
	}

	valid := map[string]*ebpf.Program{
		"collect_kernel_snapshot": &ebpf.Program{},
		"trace_module_load":       &ebpf.Program{},
		"trace_sys_enter_bpf":     &ebpf.Program{},
	}
	if err := validateRequiredPrograms(valid); err != nil {
		t.Fatalf("expected nil error when all required programs present (without optional trace_module_free / audit_kernel_load_data), got %v", err)
	}
}
