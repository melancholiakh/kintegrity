//go:build linux

package ebpfcollector

import (
	"context"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
	"github.com/cilium/ebpf/rlimit"

	"github.com/melancholiakh/kintegrity/internal/fingerprint"
)

const maxPendingEvents = 4096

// requiredBPFPrograms перелічує eBPF-програми, без яких агент не може гарантувати
// повноту зрізу та перехоплення базової телеметрії.
var requiredBPFPrograms = []string{
	"collect_kernel_snapshot",
	"trace_module_load",
	"trace_sys_enter_bpf",
}

// validateRequiredPrograms перевіряє наявність усіх обов’язкових програм у завантаженій колекції.
// Повертає помилку з переліком відсутніх символів; опціональні програми
// ("trace_module_free", "audit_kernel_load_data") не перевіряються як обов’язкові.
func validateRequiredPrograms(progs map[string]*ebpf.Program) error {
	var missing []string
	for _, name := range requiredBPFPrograms {
		if progs == nil || progs[name] == nil {
			missing = append(missing, name)
		}
	}
	if len(missing) > 0 {
		return fmt.Errorf("missing required eBPF program(s): %s", strings.Join(missing, ", "))
	}
	return nil
}

type managedLink interface {
	Info() (*link.Info, error)
	Close() error
}

type attachedLink struct {
	name      string
	link      managedLink
	programID ebpf.ProgramID
}

type snapResult struct {
	gen          uint32
	dropped      uint32
	modScanEndNs uint64
}

// LinuxCollector loads kintegrity.bpf.o via cilium/ebpf, populates kernel_anchors,
// attaches tracepoint/LSM hooks, and drains live kernel events from the eBPF ringbuf.
type LinuxCollector struct {
	cfg     Config
	anchors KernelAnchors
	layout  fingerprint.KernelLayout

	coll   *ebpf.Collection
	links  []attachedLink
	reader *ringbuf.Reader

	mu               sync.Mutex
	pending          []fingerprint.KernelTelemetryEvent
	pendingOverflow  uint32
	observedLoads    map[string]fingerprint.KernelTelemetryEvent
	hasModFree    bool
	hasSnapGenMap bool
	snapshotGen      uint32
	activeGen        uint32
	prevStat         ProcStatSample
	prevBPF          uint64
	prevAsyncDropped uint64
	asyncDropDeltaFn func() uint64
	doneCh           chan struct{}
	triggerCh        chan struct{}
	snapDoneCh       chan snapResult
}

// NewLinuxCollector initializes the live eBPF collector against the running Linux kernel.
func NewLinuxCollector(cfg Config) (*LinuxCollector, error) {
	if err := rlimit.RemoveMemlock(); err != nil {
		// Linux >= 5.11 accounts eBPF memory via cgroups rather than RLIMIT_MEMLOCK;
		// least-privilege pods with CAP_BPF/CAP_PERFMON (without CAP_SYS_RESOURCE) proceed normally.
		log.Printf("note: memlock rlimit adjustment skipped (cgroup eBPF memory >= 5.11): %v", err)
	}

	anchors, err := readAnchorsFromProc()
	if err != nil {
		return nil, err
	}
	buildID, err := readKernelBuildID()
	if err != nil {
		return nil, fmt.Errorf("read /sys/kernel/notes build-id: %w", err)
	}
	kernelVer, err := readKernelRelease()
	if err != nil {
		return nil, fmt.Errorf("read kernel release: %w", err)
	}
	modules, err := readLoadedModules()
	if err != nil {
		return nil, fmt.Errorf("read /proc/modules: %w", err)
	}

	spec, err := ebpf.LoadCollectionSpec(cfg.BPFObjectPath)
	if err != nil {
		return nil, fmt.Errorf("load eBPF ELF object %q: %w", cfg.BPFObjectPath, err)
	}
	coll, err := ebpf.NewCollection(spec)
	if err != nil {
		return nil, fmt.Errorf("load eBPF collection into kernel: %w", err)
	}

	cleanupOnErr := func(cause error) (*LinuxCollector, error) {
		coll.Close()
		return nil, cause
	}

	if err := validateRequiredPrograms(coll.Programs); err != nil {
		return cleanupOnErr(err)
	}

	anchorMap, ok := coll.Maps["kernel_anchors"]
	if !ok {
		return cleanupOnErr(errors.New("missing eBPF map kernel_anchors"))
	}
	anchorEntries := map[uint32]uint64{
		AnchorStext:       anchors.Stext,
		AnchorSyscallTbl:  anchors.SyscallTable,
		AnchorModulesHead: anchors.ModulesHead,
		AnchorFtraceList:  anchors.FtraceOpsList,
		AnchorVFSOps:      anchors.ProcRootOps,
		AnchorLSMHeads:    anchors.SecurityHooks,
		AnchorIDTTable:    anchors.IDTTable,
		AnchorKprobeTbl:   anchors.KprobeTable,
		AnchorX64Syscall:       anchors.X64Syscall,
		AnchorSyscallCnt:       anchors.SyscallCount,
		AnchorX64SyscallChunks: anchors.X64SyscallChunks,
		AnchorModTree:          anchors.ModTree,
	}
	for i, addr := range anchors.CoreText {
		if addr != 0 {
			anchorEntries[AnchorCoreText0+uint32(i)] = addr
		}
	}
	for k, addr := range anchorEntries {
		if addr == 0 {
			continue
		}
		if err := anchorMap.Put(k, addr); err != nil {
			return cleanupOnErr(fmt.Errorf("populate kernel_anchors[%d]: %w", k, err))
		}
	}

	var attached []attachedLink
	closeLinks := func() {
		for _, al := range attached {
			if al.link != nil {
				_ = al.link.Close()
			}
		}
	}
	attach := func(name string, l link.Link) {
		var progID ebpf.ProgramID
		if info, err := l.Info(); err == nil && info != nil {
			progID = info.Program
		}
		attached = append(attached, attachedLink{name: name, link: l, programID: progID})
	}

	tpMod := coll.Programs["trace_module_load"]
	{
		l, err := link.Tracepoint("module", "module_load", tpMod, nil)
		if err != nil {
			closeLinks()
			return cleanupOnErr(fmt.Errorf("attach tp/module/module_load: %w", err))
		}
		attach("tp/module/module_load", l)
	}
	hasModFree := false
	if tpModFree, ok := coll.Programs["trace_module_free"]; ok {
		l, err := link.Tracepoint("module", "module_free", tpModFree, nil)
		if err != nil {
			closeLinks()
			return cleanupOnErr(fmt.Errorf("attach tp/module/module_free: %w", err))
		}
		attach("tp/module/module_free", l)
		hasModFree = true
	}
	tpBPF := coll.Programs["trace_sys_enter_bpf"]
	{
		l, err := link.Tracepoint("syscalls", "sys_enter_bpf", tpBPF, nil)
		if err != nil {
			closeLinks()
			return cleanupOnErr(fmt.Errorf("attach tp/syscalls/sys_enter_bpf: %w", err))
		}
		attach("tp/syscalls/sys_enter_bpf", l)
	}
	if lsmMod, ok := coll.Programs["audit_kernel_load_data"]; ok {
		l, err := link.AttachLSM(link.LSMOptions{Program: lsmMod})
		if err != nil {
			// BPF LSM requires CONFIG_BPF_LSM=y and lsm=...,bpf boot cmdline; tracepoints remain active.
			log.Printf("warning: lsm/kernel_load_data attach skipped (BPF LSM unavailable): %v", err)
		} else {
			attach("lsm/kernel_load_data", l)
		}
	}

	eventsMap, ok := coll.Maps["events"]
	if !ok {
		closeLinks()
		return cleanupOnErr(errors.New("missing eBPF ringbuf map events"))
	}
	rd, err := ringbuf.NewReader(eventsMap)
	if err != nil {
		closeLinks()
		return cleanupOnErr(fmt.Errorf("open eBPF ringbuf reader: %w", err))
	}

	arch := cfg.Arch
	if arch == "" {
		arch = runtime.GOARCH
	}
	layout := BuildKernelLayout(cfg, anchors, buildID, kernelVer, arch, modules)

	_, hasSnapGenMap := coll.Maps["snapshot_gen_map"]
	initStat, _ := readProcStatFile()
	c := &LinuxCollector{
		cfg:           cfg,
		anchors:       anchors,
		layout:        layout,
		coll:          coll,
		links:         attached,
		reader:        rd,
		observedLoads: make(map[string]fingerprint.KernelTelemetryEvent),
		hasModFree:    hasModFree,
		hasSnapGenMap: hasSnapGenMap,
		prevStat:      initStat,
		doneCh:        make(chan struct{}),
		triggerCh:     make(chan struct{}, 1),
		snapDoneCh:    make(chan snapResult, 1),
	}
	go c.consumeRingbuf()
	return c, nil
}

// TriggerCh returns a non-blocking notification channel pulsed when an asynchronous
// module-load tracepoint or LSM event arrives from the eBPF ringbuf.
func (c *LinuxCollector) TriggerCh() <-chan struct{} {
	return c.triggerCh
}

// Layout returns the runtime KernelLayout populated from live kernel state.
func (c *LinuxCollector) Layout() fingerprint.KernelLayout {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.layout
}

func (c *LinuxCollector) consumeRingbuf() {
	defer close(c.doneCh)
	backoff := 10 * time.Millisecond
	for {
		rec, err := c.reader.Read()
		if err != nil {
			if errors.Is(err, ringbuf.ErrClosed) {
				return
			}
			log.Printf("warning: eBPF ringbuf read error (backing off %s): %v", backoff, err)
			time.Sleep(backoff)
			if backoff < 200*time.Millisecond {
				backoff *= 2
				if backoff > 200*time.Millisecond {
					backoff = 200 * time.Millisecond
				}
			}
			continue
		}
		backoff = 10 * time.Millisecond
		ev, err := DecodeTelemetryEvent(rec.RawSample)
		if err != nil {
			continue
		}
		c.handleRingbufEvent(ev)
	}
}

func (c *LinuxCollector) handleRingbufEvent(ev fingerprint.KernelTelemetryEvent) {
	if ev.EventType == 10 { // EVT_SNAPSHOT_END
		c.mu.Lock()
		expected := c.activeGen
		checkGen := c.hasSnapGenMap
		c.mu.Unlock()
		if checkGen && (expected == 0 || ev.SnapshotGen != expected) {
			return
		}
		select {
		case c.snapDoneCh <- snapResult{gen: ev.SnapshotGen, dropped: ev.Flags, modScanEndNs: ev.AuxAddr}:
		default:
		}
		return
	}
	c.mu.Lock()
	if ev.EventType != 9 && c.hasSnapGenMap {
		if c.activeGen == 0 || ev.SnapshotGen != c.activeGen {
			c.mu.Unlock()
			return
		}
	}
	if len(c.pending) >= maxPendingEvents {
		c.pendingOverflow++
		copy(c.pending, c.pending[1:])
		c.pending[len(c.pending)-1] = ev
	} else {
		c.pending = append(c.pending, ev)
	}
	if ev.EventType == 9 && ev.Name != "" && c.hasModFree {
		switch ev.Flags {
		case 1:
			c.observedLoads[ev.Name] = ev
		case 4:
			delete(c.observedLoads, ev.Name)
		}
	}
	c.mu.Unlock()
	if !c.cfg.DisableAsyncTrigger && ev.EventType == 9 && (ev.Flags == 1 || ev.Flags == 2 || ev.Flags == 3) { // EVT_MODULE_LOAD (tp/module/module_load or lsm/kernel_load_data)
		select {
		case c.triggerCh <- struct{}{}:
		default:
		}
	}
}

func (c *LinuxCollector) abortSnapshot(gen uint32) {
	c.mu.Lock()
	if c.activeGen == gen {
		c.activeGen = 0
	}
	c.dropPendingSnapshotEventsLocked()
	c.mu.Unlock()
}

func (c *LinuxCollector) dropPendingSnapshotEventsLocked() {
	kept := c.pending[:0]
	for _, ev := range c.pending {
		if ev.EventType == 9 {
			kept = append(kept, ev)
		}
	}
	c.pending = kept
	c.pendingOverflow = 0
}

func (c *LinuxCollector) verifyLinks() error {
	for i, al := range c.links {
		if al.link == nil {
			return fmt.Errorf("eBPF link[%d] (%s) is nil/detached", i, al.name)
		}
		info, err := al.link.Info()
		if err != nil {
			return fmt.Errorf("eBPF link[%d] (%s) detached (BPF_PROG_DETACH): %w", i, al.name, err)
		}
		if info == nil || info.Program == 0 {
			return fmt.Errorf("eBPF link[%d] (%s) detached (BPF_LINK_DETACH: program=0)", i, al.name)
		}
		if al.programID != 0 && info.Program != al.programID {
			return fmt.Errorf("eBPF link[%d] (%s) program replaced: got id=%d want id=%d", i, al.name, info.Program, al.programID)
		}
	}
	return nil
}

// PollSnapshot triggers the eBPF kernel snapshot iterator, drains live ringbuf events,
// refreshes dynamic module inventory, and returns behavioral kernel metrics.
func (c *LinuxCollector) PollSnapshot(ctx context.Context) ([]fingerprint.KernelTelemetryEvent, []float64, error) {
	if err := c.verifyLinks(); err != nil {
		return nil, nil, err
	}

drain:
	for {
		select {
		case <-c.snapDoneCh:
		default:
			break drain
		}
	}

	c.mu.Lock()
	c.snapshotGen++
	if c.snapshotGen == 0 {
		c.snapshotGen = 1
	}
	gen := c.snapshotGen
	c.activeGen = gen
	c.dropPendingSnapshotEventsLocked()
	c.mu.Unlock()

	if c.hasSnapGenMap && c.coll != nil {
		if genMap, ok := c.coll.Maps["snapshot_gen_map"]; ok {
			if err := genMap.Put(uint32(0), gen); err != nil {
				c.abortSnapshot(gen)
				return nil, nil, fmt.Errorf("update snapshot_gen_map: %w", err)
			}
		}
	}

	if c.coll != nil {
		if snapProg, ok := c.coll.Programs["collect_kernel_snapshot"]; ok {
			if _, err := snapProg.Run(&ebpf.RunOptions{}); err != nil {
				c.abortSnapshot(gen)
				return nil, nil, fmt.Errorf("run collect_kernel_snapshot eBPF program: %w", err)
			}
		}
	}

	// Synchronize deterministically on EVT_SNAPSHOT_END emitted at the end of collect_kernel_snapshot.
	// Reject incomplete snapshots on timeout or ringbuf drop instead of emitting partial slots into BuildFingerprint.
	var modScanEndNs uint64
	timer := time.NewTimer(500 * time.Millisecond)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			c.abortSnapshot(gen)
			return nil, nil, ctx.Err()
		case done := <-c.snapDoneCh:
			if c.hasSnapGenMap && done.gen != gen {
				continue
			}
			if done.dropped > 0 {
				c.abortSnapshot(gen)
				return nil, nil, fmt.Errorf("eBPF ringbuf dropped %d snapshot events (gen=%d)", done.dropped, gen)
			}
			modScanEndNs = done.modScanEndNs
			goto snapshotReady
		case <-timer.C:
			c.abortSnapshot(gen)
			return nil, nil, fmt.Errorf("timed out waiting for EVT_SNAPSHOT_END (gen=%d)", gen)
		}
	}

snapshotReady:
	bpfDelta := c.readBPFCounterDelta()
	cpuBusy, ctxtDelta := c.sampleBehavioralMetrics()
	dyn := []float64{
		float64(bpfDelta),
		float64(ctxtDelta),
		cpuBusy,
	}

	c.mu.Lock()
	if c.activeGen == gen {
		c.activeGen = 0
	}
	events := c.pending
	c.pending = nil
	overflow := c.pendingOverflow
	c.pendingOverflow = 0
	if len(c.observedLoads) > 0 {
		seenLoad := make(map[string]struct{}, len(events))
		for _, ev := range events {
			if ev.EventType == 9 && ev.Flags == 1 && ev.Name != "" {
				seenLoad[ev.Name] = struct{}{}
			}
		}
		for name, ev := range c.observedLoads {
			if _, ok := seenLoad[name]; !ok {
				events = append(events, ev)
			}
		}
	}
	c.mu.Unlock()

	if overflow > 0 {
		log.Printf("CRITICAL: userspace pending ringbuf queue overflowed (%d dropped events, max=%d)", overflow, maxPendingEvents)
		return nil, nil, fmt.Errorf("userspace pending ringbuf queue overflowed (%d dropped events)", overflow)
	}
	if modScanEndNs > 0 {
		events = append(events, fingerprint.KernelTelemetryEvent{
			EventType:   10,
			AuxAddr:     modScanEndNs,
			SnapshotGen: gen,
		})
	}

	if mods, err := readLoadedModules(); err == nil {
		refined := ApplyModuleTextBounds(mods, events)
		c.mu.Lock()
		c.layout.Modules = refined
		c.mu.Unlock()
	}

	asyncDropDelta := c.readAsyncDropDelta
	if c.asyncDropDeltaFn != nil {
		asyncDropDelta = c.asyncDropDeltaFn
	}
	if dropped := asyncDropDelta(); dropped > 0 {
		log.Printf("CRITICAL: eBPF ringbuf dropped %d async module telemetry events", dropped)
		return nil, nil, fmt.Errorf("eBPF ringbuf dropped %d async module events", dropped)
	}

	return events, dyn, nil
}

// Close stops the ringbuf consumer, detaches eBPF links, and releases kernel maps/programs.
func (c *LinuxCollector) Close() error {
	var errs []error
	if c.reader != nil {
		if err := c.reader.Close(); err != nil {
			errs = append(errs, err)
		}
		<-c.doneCh
	}
	for _, al := range c.links {
		if al.link == nil {
			continue
		}
		if err := al.link.Close(); err != nil {
			errs = append(errs, err)
		}
	}
	if c.coll != nil {
		c.coll.Close()
	}
	return errors.Join(errs...)
}

func (c *LinuxCollector) applyCounterDelta(total uint64, prev *uint64) uint64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	delta := uint64(0)
	if total >= *prev {
		delta = total - *prev
	}
	*prev = total
	return delta
}

func (c *LinuxCollector) readCounterDelta(slot uint32, prev *uint64) uint64 {
	if c.coll == nil {
		return 0
	}
	cntMap, ok := c.coll.Maps["telemetry_counters"]
	if !ok || cntMap == nil || cntMap.MaxEntries() <= slot {
		return 0
	}
	var perCPU []uint64
	if err := cntMap.Lookup(slot, &perCPU); err != nil {
		return 0
	}
	var total uint64
	for _, v := range perCPU {
		total += v
	}
	return c.applyCounterDelta(total, prev)
}

func (c *LinuxCollector) readBPFCounterDelta() uint64 {
	return c.readCounterDelta(0, &c.prevBPF)
}

func (c *LinuxCollector) readAsyncDropDelta() uint64 {
	return c.readCounterDelta(1, &c.prevAsyncDropped)
}

func (c *LinuxCollector) sampleBehavioralMetrics() (cpuBusyPct float64, ctxtDelta uint64) {
	curr, err := readProcStatFile()
	if err != nil {
		load, lerr := readLoadAvg1()
		if lerr != nil {
			return 0.01, 0
		}
		return load, 0
	}
	c.mu.Lock()
	prev := c.prevStat
	c.prevStat = curr
	c.mu.Unlock()

	if curr.TotalJiffies > prev.TotalJiffies {
		dTotal := curr.TotalJiffies - prev.TotalJiffies
		dIdle := curr.IdleJiffies - prev.IdleJiffies
		if dTotal >= dIdle {
			cpuBusyPct = float64(dTotal-dIdle) * 100.0 / float64(dTotal)
		}
	}
	if curr.ContextSw >= prev.ContextSw {
		ctxtDelta = curr.ContextSw - prev.ContextSw
	}
	return cpuBusyPct, ctxtDelta
}

func readAnchorsFromProc() (KernelAnchors, error) {
	f, err := os.Open("/proc/kallsyms")
	if err != nil {
		return KernelAnchors{}, fmt.Errorf("open /proc/kallsyms: %w", err)
	}
	defer f.Close()
	return ParseKallsyms(f)
}

func readKernelBuildID() (string, error) {
	raw, err := os.ReadFile("/sys/kernel/notes")
	if err != nil {
		return "", err
	}
	return ParseELFBuildIDNote(raw)
}

func readKernelRelease() (string, error) {
	raw, err := os.ReadFile("/proc/sys/kernel/osrelease")
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(raw)), nil
}

func readLoadedModules() ([]fingerprint.ModuleRange, error) {
	f, err := os.Open("/proc/modules")
	if err != nil {
		return nil, err
	}
	defer f.Close()

	taintMap := make(map[string]string)
	srcVersionMap := make(map[string]string)
	var sysfsSet map[string]struct{}
	entries, dirErr := os.ReadDir("/sys/module")
	if dirErr != nil {
		log.Printf("warning: read /sys/module failed (skipping sysfs cross-check): %v", dirErr)
	} else {
		sysfsSet = make(map[string]struct{}, len(entries))
		for _, entry := range entries {
			if !entry.IsDir() {
				continue
			}
			sysfsSet[entry.Name()] = struct{}{}
			if taintRaw, err := os.ReadFile(filepath.Join("/sys/module", entry.Name(), "taint")); err == nil {
				taintMap[entry.Name()] = strings.TrimSpace(string(taintRaw))
			}
			if srcRaw, err := os.ReadFile(filepath.Join("/sys/module", entry.Name(), "srcversion")); err == nil {
				srcVersionMap[entry.Name()] = strings.TrimSpace(string(srcRaw))
			}
		}
	}
	return ParseProcModulesWithSysfsAndSrcVersion(f, taintMap, srcVersionMap, sysfsSet)
}

func readProcStatFile() (ProcStatSample, error) {
	f, err := os.Open("/proc/stat")
	if err != nil {
		return ProcStatSample{}, err
	}
	defer f.Close()
	return ParseProcStat(f)
}

func readLoadAvg1() (float64, error) {
	raw, err := os.ReadFile("/proc/loadavg")
	if err != nil {
		return 0, err
	}
	fields := strings.Fields(string(raw))
	if len(fields) == 0 {
		return 0, errors.New("empty /proc/loadavg")
	}
	return strconv.ParseFloat(fields[0], 64)
}
