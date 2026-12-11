package fingerprint

import (
	"bytes"
	"encoding/binary"
	"strings"
	"testing"
)

func makePrologue(seed byte) [32]byte {
	var p [32]byte
	// x86_64 ENDBR64 + push rbp + mov rbp, rsp prologue pattern
	copy(p[:8], []byte{0xf3, 0x0f, 0x1e, 0xfa, 0x55, 0x48, 0x89, 0xe5})
	for i := 8; i < 32; i++ {
		p[i] = seed + byte(i)
	}
	return p
}

func TestKASLRInvarianceAndAltMasks(t *testing.T) {
	offsets := []uint64{0x1000, 0x3a4200, 0x412100, 0x518040}
	bases := []uint64{0xffffffff81000000, 0xffffffff85200000, 0xffffffff93400000}

	var fps []Fingerprint
	for i, base := range bases {
		var altMask [32]byte
		for j := range altMask {
			altMask[j] = 0xff
		}
		// Simulate alternative instruction hot-patching bytes at offsets 12..15 masked out.
		altMask[12], altMask[13], altMask[14], altMask[15] = 0x00, 0x00, 0x00, 0x00

		layout := KernelLayout{
			BaseAddr:   base,
			EndAddr:    base + 0x1400000,
			StaticBase: 0xffffffff81000000,
			ELFBuildID: "e3b0c44298fc1c149afbf4c8",
			KernelVer:  "6.8.0-45-generic",
			NodePool:   "general",
			NodeName:   "worker-0" + string(rune('1'+i)),
			Arch:       "amd64",
			Modules:    []ModuleRange{{ID: "cilium", Base: base + 0x40000000, Size: 0x80000, Signed: true, InSysfs: true}},
			Whitelist:  map[string]struct{}{"cilium": {}, "overlay": {}},
			AltMasks:   map[string][]byte{AltMaskKey("sys_call_table", 78): altMask[:]},
		}

		p78 := makePrologue(0x10)
		p78[12] = byte(i * 17) // differs per CPU microarch altinstruction
		p4 := makePrologue(0x20)
		p5 := makePrologue(0x30)

		events := []KernelTelemetryEvent{
			{EventType: 1, Index: 78, PtrAddr: base + offsets[1], Prologue: p78},
			{EventType: 4, Index: 1, PtrAddr: base + offsets[2], Prologue: p4},
			{EventType: 5, Index: 2, PtrAddr: base + offsets[3], Prologue: p5},
		}
		fp := BuildFingerprint(layout, events, []float64{12.0, 540.0, 14.5}, 1700000000000)
		if len(fp.AnomalyReasons) != 0 {
			t.Fatalf("unexpected anomaly reasons on clean node %d: %v", i, fp.AnomalyReasons)
		}
		fps = append(fps, fp)
	}

	for i := 1; i < len(fps); i++ {
		if fps[i].CohortID != fps[0].CohortID {
			t.Fatalf("cohort mismatch across identical nodes: %s vs %s", fps[i].CohortID, fps[0].CohortID)
		}
		if !bytes.Equal(fps[i].DTables[0], fps[0].DTables[0]) {
			t.Fatalf("KASLR entropy leaked into sys_call_table digest for node %d", i)
		}
		if !bytes.Equal(fps[i].PVFS[0], fps[0].PVFS[0]) || !bytes.Equal(fps[i].PVFS[1], fps[0].PVFS[1]) {
			t.Fatalf("KASLR entropy leaked into VFS/LSM digest for node %d", i)
		}
	}
}

func TestDetectOutOfTextRootkitHook(t *testing.T) {
	base := uint64(0xffffffff81000000)
	layout := KernelLayout{
		BaseAddr:   base,
		EndAddr:    base + 0x1400000,
		ELFBuildID: "build-a",
		NodeName:   "worker-03",
		Arch:       "amd64",
	}

	cleanEvents := []KernelTelemetryEvent{
		{EventType: 1, Index: 78, PtrAddr: base + 0x3a4200, Prologue: makePrologue(1)},
	}
	infectedEvents := []KernelTelemetryEvent{
		{EventType: 1, Index: 78, PtrAddr: 0xffffffffc0991200, Prologue: makePrologue(1)}, // Diamorphine hidden hook
	}

	fpClean := BuildFingerprint(layout, cleanEvents, nil, 1)
	fpInfected := BuildFingerprint(layout, infectedEvents, nil, 1)

	if len(fpInfected.AnomalyReasons) == 0 {
		t.Fatal("expected anomaly reason when syscall pointer falls outside _stext.._etext and known modules")
	}
	if bytes.Equal(fpClean.DTables[0], fpInfected.DTables[0]) {
		t.Fatal("expected DTables digest to diverge under sys_call_table hijack")
	}

	// Verify EVT_CORE_TEXT (7) and EVT_IDT_ENTRY (8) actively drive HText and DTables.
	fpWithText := BuildFingerprint(layout, []KernelTelemetryEvent{
		{EventType: 7, Index: 0, PtrAddr: base + 0x148930, Prologue: makePrologue(2)},
		{EventType: 8, Index: 0, PtrAddr: base + 0x1400950, Prologue: makePrologue(3)},
	}, nil, 1)
	if bytes.Equal(fpWithText.HText[0], fpClean.HText[0]) {
		t.Fatal("expected EVT_CORE_TEXT to change HText digest from empty baseline")
	}
	if bytes.Equal(fpWithText.DTables[0], fpClean.DTables[0]) {
		t.Fatal("expected EVT_IDT_ENTRY to change DTables digest")
	}
}

func TestComputeCohortSeparation(t *testing.T) {
	baseLayout := KernelLayout{
		ELFBuildID: "build-68",
		Arch:       "amd64",
		NodePool:   "compute",
		Modules:    []ModuleRange{{ID: "cilium", Signed: true, InSysfs: true}, {ID: "overlay", Signed: true, InSysfs: true}},
		Whitelist:  map[string]struct{}{"cilium": {}, "overlay": {}, "nvidia": {}},
	}
	gpuLayout := baseLayout
	gpuLayout.Modules = []ModuleRange{{ID: "cilium", Signed: true, InSysfs: true}, {ID: "overlay", Signed: true, InSysfs: true}, {ID: "nvidia", Signed: true, InSysfs: true}}

	if ComputeCohortID(baseLayout) == ComputeCohortID(gpuLayout) {
		t.Fatal("nodes with different whitelisted GPU modules must belong to distinct cohorts")
	}
}

func TestRealLinux68RelocAndAdjacentModulesInvariance(t *testing.T) {
	// Exact byte captures from Linux 6.8.0-149-generic syscalls 70 & 309 across two KASLR boots
	var p70A, p70B, p309A, p309B [32]byte
	copy(p70A[:], []byte{0x0f, 0x1f, 0x44, 0x00, 0x00, 0x55, 0x48, 0x8b, 0x4f, 0x38, 0x49, 0xc7, 0xc1, 0x40, 0x26, 0xed, 0xa3, 0x48, 0x8b, 0x57, 0x60, 0x48, 0x8b, 0x77, 0x68, 0x44, 0x8b, 0x47, 0x48, 0x8b, 0x7f, 0x70})
	copy(p70B[:], []byte{0x0f, 0x1f, 0x44, 0x00, 0x00, 0x55, 0x48, 0x8b, 0x4f, 0x38, 0x49, 0xc7, 0xc1, 0x40, 0x26, 0x2d, 0xac, 0x48, 0x8b, 0x57, 0x60, 0x48, 0x8b, 0x77, 0x68, 0x44, 0x8b, 0x47, 0x48, 0x8b, 0x7f, 0x70})
	copy(p309A[:], []byte{0x0f, 0x1f, 0x44, 0x00, 0x00, 0x55, 0x48, 0x89, 0xe5, 0x41, 0x55, 0x41, 0x54, 0x53, 0x48, 0x83, 0xec, 0x08, 0x4c, 0x8b, 0x6f, 0x68, 0x48, 0x8b, 0x4f, 0x70, 0x65, 0x8b, 0x05, 0xab, 0xa2, 0x70})
	copy(p309B[:], []byte{0x0f, 0x1f, 0x44, 0x00, 0x00, 0x55, 0x48, 0x89, 0xe5, 0x41, 0x55, 0x41, 0x54, 0x53, 0x48, 0x83, 0xec, 0x08, 0x4c, 0x8b, 0x6f, 0x68, 0x48, 0x8b, 0x4f, 0x70, 0x65, 0x8b, 0x05, 0xab, 0xa2, 0x30})

	layA := KernelLayout{
		BaseAddr: 0xffffffffa3800000, EndAddr: 0xffffffffa4e00000, ELFBuildID: "6.8.0-149", Arch: "amd64",
		Modules: []ModuleRange{
			{ID: "e1000", Base: 0xffffffffc051f000, Size: 180224, Signed: true, InSysfs: true},
			{ID: "vgastate", Base: 0xffffffffc0537000, Size: 20480, Signed: true, InSysfs: true},
		},
	}
	layB := KernelLayout{
		BaseAddr: 0xffffffffabc00000, EndAddr: 0xffffffffad200000, ELFBuildID: "6.8.0-149", Arch: "amd64",
		Modules: []ModuleRange{
			{ID: "vgastate", Base: 0xffffffffc066d000, Size: 20480, Signed: true, InSysfs: true},
			{ID: "e1000", Base: 0xffffffffc0671000, Size: 180224, Signed: true, InSysfs: true},
		},
	}

	evA := []KernelTelemetryEvent{
		{EventType: 1, Index: 70, PtrAddr: layA.BaseAddr + 0x6d4460, Prologue: p70A},
		{EventType: 1, Index: 309, PtrAddr: layA.BaseAddr + 0x12a080, Prologue: p309A},
		{EventType: 2, Index: 100, Name: "e1000", PtrAddr: 0xffffffffc051f000},
	}
	evB := []KernelTelemetryEvent{
		{EventType: 1, Index: 70, PtrAddr: layB.BaseAddr + 0x6d4460, Prologue: p70B},
		{EventType: 1, Index: 309, PtrAddr: layB.BaseAddr + 0x12a080, Prologue: p309B},
		{EventType: 2, Index: 106, Name: "e1000", PtrAddr: 0xffffffffc0671000},
	}

	fpA := BuildFingerprint(layA, evA, nil, 1)
	fpB := BuildFingerprint(layB, evB, nil, 1)
	if !bytes.Equal(fpA.DTables[0], fpB.DTables[0]) {
		t.Fatalf("expected identical DTables across Linux 6.8 KASLR boots")
	}
}

func TestModuleLoadEventCleanVsDKOMAndREXReloc(t *testing.T) {
	// REX-prefixed GS-relative operand 65 48 8b 05 <disp32> across two KASLR boots:
	// layA has delta=0 (disp32_static = 0x44332211); layB has delta=+0x10000000 (disp32_runtime = 0x34332211).
	var rexA, rexB [32]byte
	copy(rexA[:], []byte{0x65, 0x48, 0x8b, 0x05, 0x11, 0x22, 0x33, 0x44, 0xc3})
	copy(rexB[:], []byte{0x65, 0x48, 0x8b, 0x05, 0x11, 0x22, 0x33, 0x34, 0xc3})

	layA := KernelLayout{
		BaseAddr: 0xffffffff81000000, EndAddr: 0xffffffff82400000, ELFBuildID: "6.8.0-149", Arch: "amd64",
		Modules: []ModuleRange{{ID: "overlay", Base: 0xffffffffc0100000, Size: 65536, Signed: true, InSysfs: true}},
	}
	layB := KernelLayout{
		BaseAddr: 0xffffffff91000000, EndAddr: 0xffffffff92400000, ELFBuildID: "6.8.0-149", Arch: "amd64",
		Modules: []ModuleRange{{ID: "overlay", Base: 0xffffffffc0200000, Size: 65536, Signed: true, InSysfs: true}},
	}
	evCleanA := []KernelTelemetryEvent{
		{EventType: 7, Index: 10, PtrAddr: layA.BaseAddr + 0x5900, Prologue: rexA},
		{EventType: 2, Index: 0, Flags: 4, Name: "overlay", PtrAddr: 0xffffffffc0100000},
		{EventType: 9, Flags: 1, Name: "overlay", PtrAddr: 0}, // legit load present in modEvents: NO ptr 0x0 false positive
		{EventType: 10},                                       // EVT_SNAPSHOT_END ignored
	}
	evCleanB := []KernelTelemetryEvent{
		{EventType: 7, Index: 10, PtrAddr: layB.BaseAddr + 0x5900, Prologue: rexB},
		{EventType: 2, Index: 1, Flags: 4, Name: "overlay", PtrAddr: 0xffffffffc0200000},
	}
	fpA := BuildFingerprint(layA, evCleanA, nil, 1)
	fpB := BuildFingerprint(layB, evCleanB, nil, 1)
	if len(fpA.AnomalyReasons) != 0 {
		t.Fatalf("expected zero anomalies for legit EVT_MODULE_LOAD + REX reloc, got %v", fpA.AnomalyReasons)
	}
	if !bytes.Equal(fpA.HText[0], fpB.HText[0]) || !bytes.Equal(fpA.DTables[0], fpB.DTables[0]) {
		t.Fatalf("expected matching HText/DTables across REX KASLR boots")
	}

	// Transient legit module scenario: load (flags=1) + clean unload (flags=4) must NOT trigger DKOM
	evTransient := append(append([]KernelTelemetryEvent(nil), evCleanB...),
		KernelTelemetryEvent{EventType: 9, Flags: 1, Name: "tmp_kmod"},
		KernelTelemetryEvent{EventType: 9, Flags: 4, Name: "tmp_kmod"},
	)
	fpTrans := BuildFingerprint(layB, evTransient, nil, 2)
	if len(fpTrans.AnomalyReasons) != 0 || !bytes.Equal(fpTrans.DTables[0], fpB.DTables[0]) {
		t.Fatalf("expected cleanly unloaded transient module not to flag DKOM, got %v", fpTrans.AnomalyReasons)
	}

	// DKOM scenario: EVT_MODULE_LOAD observed for diamorphine, but absent from active modEvents
	evDKOM := append(evCleanB, KernelTelemetryEvent{EventType: 9, Flags: 1, Name: "diamorphine", PtrAddr: 0})
	fpDKOM := BuildFingerprint(layB, evDKOM, nil, 2)
	if len(fpDKOM.AnomalyReasons) == 0 || bytes.Equal(fpDKOM.DTables[0], fpB.DTables[0]) {
		t.Fatalf("expected DKOM hidden module load to mutate DTables and emit anomaly reason")
	}

	// Cycle within one polling window: load (ts=100) -> free (ts=200) -> load (ts=300, DKOM)
	// Even if delivered out-of-order, chronological sort by TimestampNs must flag final state=1 as DKOM.
	evCycle := append(append([]KernelTelemetryEvent(nil), evCleanB...),
		KernelTelemetryEvent{TimestampNs: 300, EventType: 9, Flags: 1, Name: "cycle_rk"},
		KernelTelemetryEvent{TimestampNs: 100, EventType: 9, Flags: 1, Name: "cycle_rk"},
		KernelTelemetryEvent{TimestampNs: 200, EventType: 9, Flags: 4, Name: "cycle_rk"},
	)
	fpCycle := BuildFingerprint(layB, evCycle, nil, 3)
	if len(fpCycle.AnomalyReasons) == 0 || bytes.Equal(fpCycle.DTables[0], fpB.DTables[0]) {
		t.Fatalf("expected load->free->load (DKOM) cycle within one window to mutate DTables and emit anomaly reason, got %v", fpCycle.AnomalyReasons)
	}
}

func TestPVFSCollisionFreeDeterminismAndFlagsAuxAddr(t *testing.T) {
	base := uint64(0xffffffff81000000)
	lay := KernelLayout{
		BaseAddr: base, EndAddr: base + 0x1400000, ELFBuildID: "6.8.0-149", Arch: "amd64",
	}
	// Colliding Index=0 between EventType=5 (LSM) and EventType=3 (ftrace) in reversed order
	ev1 := []KernelTelemetryEvent{
		{EventType: 5, Index: 0, PtrAddr: base + 0x350000, Prologue: makePrologue(1)},
		{EventType: 3, Index: 0, Flags: 0x0, PtrAddr: base + 0x120000, Prologue: makePrologue(2)},
		{EventType: 3, Index: 1000, Flags: 0x1, PtrAddr: base + 0x130000, AuxAddr: base + 0x200000, Prologue: makePrologue(3)},
	}
	ev2 := []KernelTelemetryEvent{ev1[2], ev1[1], ev1[0]}
	fp1 := BuildFingerprint(lay, ev1, nil, 1)
	fp2 := BuildFingerprint(lay, ev2, nil, 1)
	if !bytes.Equal(fp1.PVFS[1], fp2.PVFS[1]) {
		t.Fatal("expected deterministic PVFS[1] regardless of event arrival order")
	}

	// Changing FTRACE_OPS_FL_IPMODIFY (Flags) or kprobe.addr (AuxAddr) must mutate PVFS[1]
	evFlag := []KernelTelemetryEvent{
		ev1[0],
		{EventType: 3, Index: 0, Flags: 0x1000, PtrAddr: base + 0x120000, Prologue: makePrologue(2)},
		ev1[2],
	}
	fpFlag := BuildFingerprint(lay, evFlag, nil, 1)
	if bytes.Equal(fp1.PVFS[1], fpFlag.PVFS[1]) {
		t.Fatal("expected FTRACE_OPS_FL_IPMODIFY flag change to mutate PVFS[1]")
	}

	evAux := []KernelTelemetryEvent{
		ev1[0],
		ev1[1],
		{EventType: 3, Index: 1000, Flags: 0x1, PtrAddr: base + 0x130000, AuxAddr: base + 0x200500, Prologue: makePrologue(3)},
	}
	fpAux := BuildFingerprint(lay, evAux, nil, 1)
	if bytes.Equal(fp1.PVFS[1], fpAux.PVFS[1]) {
		t.Fatal("expected kprobe AuxAddr change to mutate PVFS[1]")
	}
}

func TestHashNamedModuleTableChecksSignedAndSysfs(t *testing.T) {
	base := uint64(0xffffffff81000000)
	lay := KernelLayout{
		BaseAddr: base, EndAddr: base + 0x1400000, ELFBuildID: "6.8.0-149", Arch: "amd64",
		Modules: []ModuleRange{
			{ID: "evil_lkm", Base: 0xffffffffc0900000, Size: 65536, Signed: false, InSysfs: false},
		},
	}
	ev := []KernelTelemetryEvent{
		{EventType: 2, Index: 0, Name: "evil_lkm", PtrAddr: 0xffffffffc0900000},
	}
	fp := BuildFingerprint(lay, ev, nil, 1)
	if len(fp.AnomalyReasons) < 2 {
		t.Fatalf("expected both sysfs DKOM and unsigned module anomaly reasons, got %v", fp.AnomalyReasons)
	}
}

func TestARM64SkipsX86OperandMasking(t *testing.T) {
	// 48 c7 c0 11 22 33 80 would be masked on amd64, but must remain verbatim on arm64
	var armBytes [32]byte
	copy(armBytes[:], []byte{0x48, 0xc7, 0xc0, 0x11, 0x22, 0x33, 0x80, 0xd6})
	var mutated [32]byte
	copy(mutated[:], armBytes[:])
	mutated[3] = 0x99

	norm := NormalizedPointer{Scope: "core", Offset: 0x1000}
	dArmA := HashHandlerPrologueForArch(armBytes[:], nil, norm, "arm64")
	dArmB := HashHandlerPrologueForArch(mutated[:], nil, norm, "arm64")
	if bytes.Equal(dArmA, dArmB) {
		t.Fatal("arm64 prologue must not apply x86_64 KASLR operand masking")
	}
	dX86A := HashHandlerPrologueForArch(armBytes[:], nil, norm, "amd64")
	dX86B := HashHandlerPrologueForArch(mutated[:], nil, norm, "amd64")
	if !bytes.Equal(dX86A, dX86B) {
		t.Fatal("amd64 prologue must mask x86_64 mov imm32 upper-half operand")
	}
}

func TestX64SyscallChunkStitchingAndImm32TamperDetection(t *testing.T) {
	// Place a 7-byte `mov rax, sign_ext(imm32)` (48 c7 c0 <imm32>) straddling chunks 10 and 11 at byte 28..34
	baseA := uint64(0xffffffff85000000) // Delta_A = +0x04000000 vs 0xffffffff81000000
	baseB := uint64(0xffffffff93000000) // Delta_B = +0x12000000 vs 0xffffffff81000000
	layA := KernelLayout{BaseAddr: baseA, EndAddr: baseA + 0x1400000, StaticBase: 0xffffffff81000000, ELFBuildID: "6.8.0-149", Arch: "amd64"}
	layB := KernelLayout{BaseAddr: baseB, EndAddr: baseB + 0x1400000, StaticBase: 0xffffffff81000000, ELFBuildID: "6.8.0-149", Arch: "amd64"}

	mkChunks := func(base uint64, targetSymOffset uint32) []KernelTelemetryEvent {
		buf := make([]byte, 64)
		for i := range buf {
			buf[i] = 0x90
		}
		// 48 c7 c0 <imm32> at byte offset 28..34 (straddles 32-byte boundary)
		buf[28], buf[29], buf[30] = 0x48, 0xc7, 0xc0
		imm := uint32(base) + targetSymOffset
		binary.LittleEndian.PutUint32(buf[31:35], imm)
		var p10, p11 [32]byte
		copy(p10[:], buf[:32])
		copy(p11[:], buf[32:64])
		return []KernelTelemetryEvent{
			{EventType: 7, Index: 10, Flags: 1, PtrAddr: base + 0x2000, AuxAddr: base + 0x2000, Prologue: p10},
			{EventType: 7, Index: 11, Flags: 1, PtrAddr: base + 0x2020, AuxAddr: base + 0x2000, Prologue: p11},
		}
	}

	fpA := BuildFingerprint(layA, mkChunks(baseA, 0x3a4200), nil, 1)
	fpB := BuildFingerprint(layB, mkChunks(baseB, 0x3a4200), nil, 1)
	if !bytes.Equal(fpA.HText[0], fpB.HText[0]) {
		t.Fatal("expected stitched x64_sys_call chunks straddling 32B boundary to match across KASLR boots")
	}

	// Stationary kernel with tampered imm32 constant inside existing mov reg64, imm32 must mutate HText!
	fpTampered := BuildFingerprint(layA, mkChunks(baseA, 0xdead00), nil, 1)
	if bytes.Equal(fpA.HText[0], fpTampered.HText[0]) {
		t.Fatal("expected tampered imm32 operand inside mov reg64, imm32 to change HText when Delta_KASLR is normalized")
	}

	// Small negative error constants (-ENOSYS=-38=0xffffffda, -EISDIR=-21=0xffffffeb) must NOT be subtracted by Delta_KASLR!
	var enosys, eisdir [32]byte
	copy(enosys[:], []byte{0x48, 0xc7, 0xc0, 0xda, 0xff, 0xff, 0xff, 0xc3})
	copy(eisdir[:], []byte{0x0f, 0x1f, 0x44, 0x00, 0x00, 0x55, 0x48, 0xc7, 0xc0, 0xeb, 0xff, 0xff, 0xff, 0x48, 0x89, 0xe5})
	fpErrA := BuildFingerprint(layA, []KernelTelemetryEvent{
		{EventType: 1, Index: 134, PtrAddr: layA.BaseAddr + 0x7eb0, Prologue: enosys},
		{EventType: 4, Index: 1, PtrAddr: layA.BaseAddr + 0x53c970, Prologue: eisdir},
	}, nil, 1)
	fpErrB := BuildFingerprint(layB, []KernelTelemetryEvent{
		{EventType: 1, Index: 134, PtrAddr: layB.BaseAddr + 0x7eb0, Prologue: enosys},
		{EventType: 4, Index: 1, PtrAddr: layB.BaseAddr + 0x53c970, Prologue: eisdir},
	}, nil, 1)
	if !bytes.Equal(fpErrA.DTables[0], fpErrB.DTables[0]) || !bytes.Equal(fpErrA.PVFS[0], fpErrB.PVFS[0]) {
		t.Fatal("expected -ENOSYS/-EISDIR small negative imm32 constants to remain KASLR-invariant across different StaticBase deltas")
	}
}

func TestTruncatedMovImm32AtPrologueBoundaryKASLRInvariant(t *testing.T) {
	baseA := uint64(0xffffffff81000000)
	baseB := uint64(0xffffffff93000000)
	layA := KernelLayout{BaseAddr: baseA, EndAddr: baseA + 0x1400000, StaticBase: baseA, ELFBuildID: "6.8.0-149", Arch: "amd64"}
	layB := KernelLayout{BaseAddr: baseB, EndAddr: baseB + 0x1400000, StaticBase: baseB, ELFBuildID: "6.8.0-149", Arch: "amd64"}

	var pA, pB [32]byte
	for i := 0; i < 28; i++ {
		pA[i] = 0x90
		pB[i] = 0x90
	}
	// Truncated mov rax, imm32 at offset 28: 48 c7 c0 <low byte of KASLR-relocated imm32>
	copy(pA[28:], []byte{0x48, 0xc7, 0xc0, 0x10})
	copy(pB[28:], []byte{0x48, 0xc7, 0xc0, 0x94})

	fpA := BuildFingerprint(layA, []KernelTelemetryEvent{
		{EventType: 1, Index: 1, PtrAddr: baseA + 0x1200, Prologue: pA},
	}, nil, 1)
	fpB := BuildFingerprint(layB, []KernelTelemetryEvent{
		{EventType: 1, Index: 1, PtrAddr: baseB + 0x1200, Prologue: pB},
	}, nil, 1)
	if !bytes.Equal(fpA.DTables[0], fpB.DTables[0]) {
		t.Fatal("expected truncated mov reg64, imm32 at offset 28 of 32B prologue to remain KASLR-invariant")
	}
}

func TestAltMasksScopedNoCrossTableSlotCollision(t *testing.T) {
	base := uint64(0xffffffff81000000)
	var mask [32]byte
	for i := range mask {
		mask[i] = 0xff
	}
	mask[12], mask[13] = 0x00, 0x00

	layA := KernelLayout{
		BaseAddr:   base,
		EndAddr:    base + 0x1400000,
		StaticBase: base,
		ELFBuildID: "6.8.0-149",
		Arch:       "amd64",
		AltMasks:   map[string][]byte{AltMaskKey("sys_call_table", 0): mask[:]},
	}
	layB := layA

	pSysA, pSysB := makePrologue(0x10), makePrologue(0x10)
	pSysB[12] ^= 0x55
	pCoreA, pCoreB := makePrologue(0x20), makePrologue(0x20)
	pCoreB[12] ^= 0x55
	pVfsA, pVfsB := makePrologue(0x30), makePrologue(0x30)
	pVfsB[12] ^= 0x55

	evA := []KernelTelemetryEvent{
		{EventType: 1, Index: 0, PtrAddr: base + 0x10000, Prologue: pSysA},
		{EventType: 7, Index: 0, PtrAddr: base + 0x1000, Prologue: pCoreA},
		{EventType: 4, Index: 0, PtrAddr: base + 0x20000, Prologue: pVfsA},
	}
	evB := []KernelTelemetryEvent{
		{EventType: 1, Index: 0, PtrAddr: base + 0x10000, Prologue: pSysB},
		{EventType: 7, Index: 0, PtrAddr: base + 0x1000, Prologue: pCoreB},
		{EventType: 4, Index: 0, PtrAddr: base + 0x20000, Prologue: pVfsB},
	}

	fpA := BuildFingerprint(layA, evA, nil, 1)
	fpB := BuildFingerprint(layB, evB, nil, 1)

	if !bytes.Equal(fpA.DTables[0], fpB.DTables[0]) {
		t.Fatal("expected sys_call_table:0 AltMask to normalize sys_call_table slot 0")
	}
	if bytes.Equal(fpA.HText[0], fpB.HText[0]) {
		t.Fatal("sys_call_table:0 AltMask must NOT leak into core_text slot 0")
	}
	if bytes.Equal(fpA.PVFS[0], fpB.PVFS[0]) {
		t.Fatal("sys_call_table:0 AltMask must NOT leak into vfs_file_ops slot 0")
	}

	// Verify HashHandlerPrologueWithLayout matches HashStructTable's per-entry KASLR operand normalization.
	layDelta := KernelLayout{BaseAddr: 0xffffffff85000000, EndAddr: 0xffffffff86400000, StaticBase: 0xffffffff81000000, Arch: "amd64"}
	var immPro [32]byte
	copy(immPro[:], []byte{0x48, 0xc7, 0xc0})
	binary.LittleEndian.PutUint32(immPro[3:7], uint32(layDelta.BaseAddr+0x2000))
	norm := NormalizedPointer{Scope: "core", Offset: 0x1000}
	dWith := HashHandlerPrologueWithLayout(immPro[:], nil, norm, layDelta)
	layZero := KernelLayout{BaseAddr: 0xffffffff81000000, EndAddr: 0xffffffff82400000, StaticBase: 0xffffffff81000000, Arch: "amd64"}
	var immBase [32]byte
	copy(immBase[:], []byte{0x48, 0xc7, 0xc0})
	binary.LittleEndian.PutUint32(immBase[3:7], uint32(layZero.BaseAddr+0x2000))
	dBase := HashHandlerPrologueWithLayout(immBase[:], nil, norm, layZero)
	if !bytes.Equal(dWith, dBase) {
		t.Fatal("HashHandlerPrologueWithLayout must normalize Delta_KASLR imm32 consistently with HashStructTable")
	}
}

func TestCanonicalHookTableKASLRAndOrderInvariance(t *testing.T) {
	staticBase := uint64(0xffffffff81000000)
	base1 := uint64(0xffffffff83200000)
	base2 := uint64(0xffffffff91800000)

	lay1 := KernelLayout{
		BaseAddr:   base1,
		EndAddr:    base1 + 0x1400000,
		StaticBase: staticBase,
		ELFBuildID: "6.8.0-149",
		Arch:       "amd64",
	}
	lay2 := KernelLayout{
		BaseAddr:   base2,
		EndAddr:    base2 + 0x1400000,
		StaticBase: staticBase,
		ELFBuildID: "6.8.0-149",
		Arch:       "amd64",
	}

	// Empty slice returns deterministic digest and nil reasons
	dEmpty1, rEmpty1 := HashCanonicalHookTable("ftrace_kprobe_hooks", nil, lay1)
	dEmpty2, rEmpty2 := HashCanonicalHookTable("ftrace_kprobe_hooks", nil, lay2)
	if !bytes.Equal(dEmpty1, dEmpty2) || len(rEmpty1) != 0 || len(rEmpty2) != 0 {
		t.Fatalf("expected identical deterministic digest and no reasons for empty slice, got r1=%v r2=%v", rEmpty1, rEmpty2)
	}

	// Build two runs with different KASLR bases, different kprobe hash buckets (1004 vs 1188),
	// reversed ftrace_ops_list registration order (Index 0,1 vs 1,0), and differing .data AuxAddr for ftrace.
	ftraceA := KernelTelemetryEvent{
		EventType: 3, Index: 0, Flags: 0x0,
		PtrAddr: base1 + 0x120000, AuxAddr: base1 + 0x1800000,
		Prologue: makePrologue(0x10),
	}
	ftraceB := KernelTelemetryEvent{
		EventType: 3, Index: 1, Flags: 0x10,
		PtrAddr: base1 + 0x125000, AuxAddr: base1 + 0x1900000,
		Prologue: makePrologue(0x20),
	}
	kprobe1 := KernelTelemetryEvent{
		EventType: 3, Index: 1004, Flags: 0x1,
		PtrAddr: base1 + 0x130000, AuxAddr: base1 + 0x200000,
		Prologue: makePrologue(0x30),
	}

	ev1 := []KernelTelemetryEvent{
		{EventType: 5, Index: 0, PtrAddr: base1 + 0x350000, Prologue: makePrologue(0x01)},
		ftraceA,
		ftraceB,
		kprobe1,
	}

	// Second node: reversed ftrace indices & event order, different ftrace AuxAddr in heap/data, different kprobe bucket 1188
	ev2 := []KernelTelemetryEvent{
		{EventType: 5, Index: 0, PtrAddr: base2 + 0x350000, Prologue: makePrologue(0x01)},
		{
			EventType: 3, Index: 1188, Flags: 0x1,
			PtrAddr: base2 + 0x130000, AuxAddr: base2 + 0x200000,
			Prologue: makePrologue(0x30),
		},
		{
			EventType: 3, Index: 0, Flags: 0x10,
			PtrAddr: base2 + 0x125000, AuxAddr: base2 + 0x2a00000,
			Prologue: makePrologue(0x20),
		},
		{
			EventType: 3, Index: 1, Flags: 0x0,
			PtrAddr: base2 + 0x120000, AuxAddr: base2 + 0x2b00000,
			Prologue: makePrologue(0x10),
		},
	}

	fp1 := BuildFingerprint(lay1, ev1, nil, 1)
	fp2 := BuildFingerprint(lay2, ev2, nil, 1)
	if len(fp1.AnomalyReasons) != 0 || len(fp2.AnomalyReasons) != 0 {
		t.Fatalf("expected no anomalies (including for ftrace .data AuxAddr), got r1=%v r2=%v", fp1.AnomalyReasons, fp2.AnomalyReasons)
	}
	if !bytes.Equal(fp1.PVFS[1], fp2.PVFS[1]) {
		t.Fatal("expected PVFS[1] invariant across KASLR bases, kprobe buckets, ftrace registration order, and ftrace .data AuxAddr")
	}

	// Mutating Flags, kprobe AuxAddr, or Prologue bytes must mutate PVFS[1]
	evBadFlag := append([]KernelTelemetryEvent(nil), ev1...)
	evBadFlag[1].Flags |= 0x1000
	if bytes.Equal(fp1.PVFS[1], BuildFingerprint(lay1, evBadFlag, nil, 1).PVFS[1]) {
		t.Fatal("expected Flags change on ftrace hook to mutate PVFS[1]")
	}

	evBadAux := append([]KernelTelemetryEvent(nil), ev1...)
	evBadAux[3].AuxAddr += 0x100
	if bytes.Equal(fp1.PVFS[1], BuildFingerprint(lay1, evBadAux, nil, 1).PVFS[1]) {
		t.Fatal("expected AuxAddr change on kprobe to mutate PVFS[1]")
	}

	evBadPro := append([]KernelTelemetryEvent(nil), ev1...)
	evBadPro[3].Prologue[10] ^= 0xff
	if bytes.Equal(fp1.PVFS[1], BuildFingerprint(lay1, evBadPro, nil, 1).PVFS[1]) {
		t.Fatal("expected Prologue mutation to mutate PVFS[1]")
	}

	// Out-of-bounds PtrAddr (ftrace) and kprobe AuxAddr must append AnomalyReasons
	evAnom := []KernelTelemetryEvent{
		{EventType: 3, Index: 0, PtrAddr: 0xffffffffc9990000, Prologue: makePrologue(0x10)},
		{EventType: 3, Index: 1004, PtrAddr: base1 + 0x130000, AuxAddr: 0xffffffffc9991000, Prologue: makePrologue(0x30)},
	}
	_, rAnom := HashCanonicalHookTable("ftrace_kprobe_hooks", evAnom, lay1)
	if len(rAnom) != 2 {
		t.Fatalf("expected 2 anomaly reasons (out-of-bounds PtrAddr + kprobe AuxAddr), got %d: %v", len(rAnom), rAnom)
	}
}

func BenchmarkBuildFingerprint(b *testing.B) {
	base := uint64(0xffffffff81000000)
	layout := KernelLayout{
		BaseAddr:   base,
		EndAddr:    base + 0x1400000,
		ELFBuildID: "bench-build",
		KernelVer:  "6.8.0-45-generic",
		NodeName:   "bench-node",
		Arch:       "amd64",
	}
	events := make([]KernelTelemetryEvent, 0, 480)
	for i := uint32(0); i < 320; i++ {
		var p [32]byte
		binary.LittleEndian.PutUint32(p[:4], i)
		events = append(events, KernelTelemetryEvent{EventType: 1, Index: i, PtrAddr: base + 0x1000 + uint64(i)*0x40, Prologue: p})
	}
	for i := uint32(0); i < 64; i++ {
		events = append(events, KernelTelemetryEvent{EventType: 4, Index: i, PtrAddr: base + 0x200000 + uint64(i)*0x30})
	}
	for i := uint32(0); i < 32; i++ {
		events = append(events, KernelTelemetryEvent{EventType: 5, Index: i, PtrAddr: base + 0x350000 + uint64(i)*0x20})
	}
	dyn := []float64{3.0, 2100.0, 12.4}

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = BuildFingerprint(layout, events, dyn, uint64(i))
	}
}

func TestModprobeAfterModScanEndIgnoredUntilFollowupSnapshot(t *testing.T) {
	base := uint64(0xffffffff81000000)
	layout := KernelLayout{
		BaseAddr:   base,
		EndAddr:    base + 0x1400000,
		StaticBase: base,
		ELFBuildID: "6.8.0-149",
		Arch:       "amd64",
		Modules: []ModuleRange{
			{ID: "overlay", Base: 0xffffffffc0100000, Size: 0x10000, Signed: true, InSysfs: true},
		},
		Whitelist: map[string]struct{}{"overlay": {}},
	}
	common := []KernelTelemetryEvent{
		{EventType: 1, Index: 78, PtrAddr: base + 0x3a4200, Prologue: makePrologue(1)},
		{EventType: 2, Index: 0, Name: "overlay", PtrAddr: 0xffffffffc0101000},
	}

	// Legitimate late modprobe (TimestampNs 2000 > modScanEndNs 1500 in EVT_SNAPSHOT_END.AuxAddr) must NOT raise false DKOM
	eventsLateLoad := append(append([]KernelTelemetryEvent(nil), common...),
		KernelTelemetryEvent{EventType: 9, Flags: 1, Name: "br_netfilter", TimestampNs: 2000},
		KernelTelemetryEvent{EventType: 10, AuxAddr: 1500, SnapshotGen: 1},
	)
	fpLate := BuildFingerprint(layout, eventsLateLoad, nil, 1)
	for _, r := range fpLate.AnomalyReasons {
		if strings.Contains(r, "DKOM") || strings.Contains(r, "br_netfilter") {
			t.Fatalf("expected late modprobe after modScanEndNs ignored on current snapshot, got %v", fpLate.AnomalyReasons)
		}
	}

	// Module load BEFORE scan_modules_plane completion (TimestampNs 1200 <= 1500) yet absent from modEvents IS DKOM
	eventsRealDKOM := append(append([]KernelTelemetryEvent(nil), common...),
		KernelTelemetryEvent{EventType: 9, Flags: 1, Name: "diamorphine", TimestampNs: 1200},
		KernelTelemetryEvent{EventType: 10, AuxAddr: 1500, SnapshotGen: 1},
	)
	fpDKOM := BuildFingerprint(layout, eventsRealDKOM, nil, 1)
	foundDKOM := false
	for _, r := range fpDKOM.AnomalyReasons {
		if strings.Contains(r, "diamorphine") && strings.Contains(r, "DKOM") {
			foundDKOM = true
		}
	}
	if !foundDKOM {
		t.Fatalf("expected real DKOM module loaded before modScanEndNs flagged, got %v", fpDKOM.AnomalyReasons)
	}
}

func TestGSDisp32TamperDetected(t *testing.T) {
	// Real worker-01/worker-02 syscall 309 truncated 3-byte disp32 values:
	// 0x70a2ab + 0x0d800000 -> 0x0df0a2ab (low 3 bytes: 0xf0a2ab)
	// 0x30a2ab + 0x30c00000 -> 0x30f0a2ab (low 3 bytes: 0xf0a2ab)
	lay1 := KernelLayout{
		BaseAddr:   0xffffffff8e800000, // delta = +0x0d800000 vs 0xffffffff81000000
		EndAddr:    0xffffffff8fe00000,
		StaticBase: 0xffffffff81000000,
		ELFBuildID: "6.8.0-149",
		Arch:       "amd64",
	}
	lay2 := KernelLayout{
		BaseAddr:   0xffffffffb1c00000, // delta = +0x30c00000 vs 0xffffffff81000000
		EndAddr:    0xffffffffb3200000,
		StaticBase: 0xffffffff81000000,
		ELFBuildID: "6.8.0-149",
		Arch:       "amd64",
	}

	var p309W1, p309W2 [32]byte
	copy(p309W1[26:], []byte{0x65, 0x8b, 0x05, 0xab, 0xa2, 0x70})
	copy(p309W2[26:], []byte{0x65, 0x8b, 0x05, 0xab, 0xa2, 0x30})

	fpW1 := BuildFingerprint(lay1, []KernelTelemetryEvent{
		{EventType: 1, Index: 309, PtrAddr: lay1.BaseAddr + 0x12a080, Prologue: p309W1},
	}, nil, 1)
	fpW2 := BuildFingerprint(lay2, []KernelTelemetryEvent{
		{EventType: 1, Index: 309, PtrAddr: lay2.BaseAddr + 0x12a080, Prologue: p309W2},
	}, nil, 1)
	if !bytes.Equal(fpW1.DTables[0], fpW2.DTables[0]) {
		t.Fatalf("expected truncated syscall 309 gs:[rip+disp32] to normalize identically across KASLR boots")
	}

	// Mutating any byte of disp32 at fixed delta must change BLAKE3 digest for both 65 8b and 65 48/4c 8b.
	for bytePos := 29; bytePos < 32; bytePos++ {
		tampered := p309W1
		tampered[bytePos] ^= 0x01
		fpTamper := BuildFingerprint(lay1, []KernelTelemetryEvent{
			{EventType: 1, Index: 309, PtrAddr: lay1.BaseAddr + 0x12a080, Prologue: tampered},
		}, nil, 1)
		if bytes.Equal(fpW1.DTables[0], fpTamper.DTables[0]) {
			t.Fatalf("expected tamper at truncated gs:[rip+disp32] byte %d to mutate DTables", bytePos)
		}
	}

	var rexPro [32]byte
	copy(rexPro[:], []byte{0x65, 0x4c, 0x8b, 0x15, 0x10, 0x20, 0x30, 0x40, 0xc3})
	norm := NormalizedPointer{Scope: "core", Offset: 0x5900}
	dOrig := HashHandlerPrologueWithLayout(rexPro[:], nil, norm, lay1)
	for bytePos := 4; bytePos < 8; bytePos++ {
		tampered := rexPro
		tampered[bytePos] ^= 0x01
		dTamper := HashHandlerPrologueWithLayout(tampered[:], nil, norm, lay1)
		if bytes.Equal(dOrig, dTamper) {
			t.Fatalf("expected tamper at REX gs:[rip+disp32] byte %d to mutate prologue digest", bytePos)
		}
	}

	// Layoutless fallback (hasDelta == false) must still zero disp32.
	var rexOther [32]byte
	copy(rexOther[:], []byte{0x65, 0x4c, 0x8b, 0x15, 0x99, 0x88, 0x77, 0x66, 0xc3})
	if !bytes.Equal(HashHandlerPrologue(rexPro[:], nil, norm), HashHandlerPrologue(rexOther[:], nil, norm)) {
		t.Fatal("expected layoutless HashHandlerPrologue fallback to zero gs:[rip+disp32]")
	}
}

func TestSignedAutoloadedModuleExemptVsUnsignedAndDKOM(t *testing.T) {
	base := uint64(0xffffffff81000000)
	baseMods := []ModuleRange{
		{ID: "overlay", Base: 0xffffffffc0100000, Size: 0x10000, Signed: true, InSysfs: true},
	}
	extraMod := ModuleRange{ID: "ip6_tables", Base: 0xffffffffc0200000, Size: 0x20000, Signed: true, InSysfs: true}

	layBase := KernelLayout{
		BaseAddr: base, EndAddr: base + 0x1400000, StaticBase: base,
		ELFBuildID: "6.8.0-149", Arch: "amd64",
		Modules: baseMods, Whitelist: map[string]struct{}{"overlay": {}},
		AllowSignedAutoload: true,
	}
	layWithAutoload := layBase
	layWithAutoload.Modules = append(append([]ModuleRange(nil), baseMods...), extraMod)

	evBase := []KernelTelemetryEvent{
		{EventType: 1, Index: 78, PtrAddr: base + 0x3a4200, Prologue: makePrologue(1)},
		{EventType: 2, Index: 0, Name: "overlay", PtrAddr: 0xffffffffc0100000},
	}
	evWithAutoload := append(append([]KernelTelemetryEvent(nil), evBase...),
		KernelTelemetryEvent{EventType: 2, Index: 1, Name: "ip6_tables", PtrAddr: 0xffffffffc0200000},
	)

	fpBase := BuildFingerprint(layBase, evBase, nil, 1)
	fpAuto := BuildFingerprint(layWithAutoload, evWithAutoload, nil, 1)
	if len(fpAuto.AnomalyReasons) != 0 {
		t.Fatalf("expected zero anomalies for signed in-sysfs autoloaded module, got %v", fpAuto.AnomalyReasons)
	}
	if !bytes.Equal(fpBase.DTables[0], fpAuto.DTables[0]) {
		t.Fatalf("expected AllowSignedAutoload=true to produce identical DTables despite extra signed in-sysfs module")
	}
	if fpBase.CohortID != fpAuto.CohortID {
		t.Fatalf("expected identical CohortID, got %s vs %s", fpBase.CohortID, fpAuto.CohortID)
	}
	// Module remains registered in layout.Modules for NormalizePointer.
	if np := NormalizePointer(0xffffffffc0201000, layWithAutoload); np.Anomaly || np.Scope != "ip6_tables" || np.Offset != 0x1000 {
		t.Fatalf("expected NormalizePointer to resolve autoloaded module, got %+v", np)
	}

	// With AllowSignedAutoload=false, extra non-whitelisted signed module still changes DTables.
	layStrict := layWithAutoload
	layStrict.AllowSignedAutoload = false
	fpStrict := BuildFingerprint(layStrict, evWithAutoload, nil, 1)
	if bytes.Equal(fpBase.DTables[0], fpStrict.DTables[0]) {
		t.Fatal("expected AllowSignedAutoload=false to include non-whitelisted module in DTables")
	}

	// Unsigned module (Signed=false) must STILL be hashed and flagged even with AllowSignedAutoload=true.
	layUnsigned := layBase
	layUnsigned.Modules = append(append([]ModuleRange(nil), baseMods...), ModuleRange{
		ID: "evil_unsigned", Base: 0xffffffffc0300000, Size: 0x10000, Signed: false, InSysfs: true,
	})
	evUnsigned := append(append([]KernelTelemetryEvent(nil), evBase...),
		KernelTelemetryEvent{EventType: 2, Index: 1, Name: "evil_unsigned", PtrAddr: 0xffffffffc0300000},
	)
	fpUnsigned := BuildFingerprint(layUnsigned, evUnsigned, nil, 1)
	if len(fpUnsigned.AnomalyReasons) == 0 || bytes.Equal(fpBase.DTables[0], fpUnsigned.DTables[0]) {
		t.Fatalf("expected unsigned module flagged and hashed even with AllowSignedAutoload=true, reasons=%v", fpUnsigned.AnomalyReasons)
	}

	// Sysfs DKOM (InSysfs=false) even with Signed=true must STILL be hashed and flagged.
	laySysfsDKOM := layBase
	laySysfsDKOM.Modules = append(append([]ModuleRange(nil), baseMods...), ModuleRange{
		ID: "hidden_sysfs", Base: 0xffffffffc0320000, Size: 0x10000, Signed: true, InSysfs: false,
	})
	evSysfsDKOM := append(append([]KernelTelemetryEvent(nil), evBase...),
		KernelTelemetryEvent{EventType: 2, Index: 1, Name: "hidden_sysfs", PtrAddr: 0xffffffffc0320000},
	)
	fpSysfsDKOM := BuildFingerprint(laySysfsDKOM, evSysfsDKOM, nil, 1)
	if len(fpSysfsDKOM.AnomalyReasons) == 0 || bytes.Equal(fpBase.DTables[0], fpSysfsDKOM.DTables[0]) {
		t.Fatalf("expected sysfs DKOM module flagged and hashed even with AllowSignedAutoload=true, reasons=%v", fpSysfsDKOM.AnomalyReasons)
	}

	// Out-of-bounds pointer (norm.Anomaly=true) on Signed && InSysfs module must STILL be hashed and flagged.
	evPtrAnom := append(append([]KernelTelemetryEvent(nil), evBase...),
		KernelTelemetryEvent{EventType: 2, Index: 1, Name: "ip6_tables", PtrAddr: 0xffffffffc0999000},
	)
	fpPtrAnom := BuildFingerprint(layWithAutoload, evPtrAnom, nil, 1)
	if len(fpPtrAnom.AnomalyReasons) == 0 || bytes.Equal(fpBase.DTables[0], fpPtrAnom.DTables[0]) {
		t.Fatalf("expected out-of-bounds pointer module flagged and hashed even with AllowSignedAutoload=true, reasons=%v", fpPtrAnom.AnomalyReasons)
	}

	// detectHiddenLoadedModules (DKOM) must STILL be flagged and hashed.
	evHiddenLoad := append(append([]KernelTelemetryEvent(nil), evBase...),
		KernelTelemetryEvent{EventType: 9, Flags: 1, Name: "diamorphine", TimestampNs: 100},
		KernelTelemetryEvent{EventType: 10, AuxAddr: 200},
	)
	fpHiddenLoad := BuildFingerprint(layBase, evHiddenLoad, nil, 1)
	if len(fpHiddenLoad.AnomalyReasons) == 0 || bytes.Equal(fpBase.DTables[0], fpHiddenLoad.DTables[0]) {
		t.Fatalf("expected DKOM hidden load flagged and hashed even with AllowSignedAutoload=true, reasons=%v", fpHiddenLoad.AnomalyReasons)
	}
}

func TestWhitelistRequiresSignedAndSrcVersionAndBlocksHiddenSpoof(t *testing.T) {
	base := uint64(0xffffffff81000000)
	wl, wlSrc := ParseWhitelist("cilium@ABC123, overlay")
	if _, ok := wl["cilium"]; !ok || wlSrc["cilium"] != "ABC123" {
		t.Fatalf("unexpected ParseWhitelist output: wl=%v src=%v", wl, wlSrc)
	}
	if _, ok := wl["overlay"]; !ok || wlSrc["overlay"] != "" {
		t.Fatalf("unexpected overlay ParseWhitelist output: wl=%v src=%v", wl, wlSrc)
	}

	layClean := KernelLayout{
		BaseAddr: base, EndAddr: base + 0x1400000, StaticBase: base,
		ELFBuildID: "6.8.0-149", Arch: "amd64",
		Modules:             []ModuleRange{{ID: "cilium", Base: 0xffffffffc0100000, Size: 0x10000, Signed: true, InSysfs: true, SrcVersion: "abc123"}},
		Whitelist:           wl,
		WhitelistSrcVersion: wlSrc,
	}
	evClean := []KernelTelemetryEvent{
		{EventType: 2, Index: 0, Name: "cilium", PtrAddr: 0xffffffffc0100000},
	}
	fpClean := BuildFingerprint(layClean, evClean, nil, 1)
	if len(fpClean.AnomalyReasons) != 0 {
		t.Fatalf("expected signed cilium with matching srcversion to pass, got reasons=%v", fpClean.AnomalyReasons)
	}
	if len(fpClean.LoadedWhitelistedModules) != 1 || fpClean.LoadedWhitelistedModules[0] != "cilium" {
		t.Fatalf("expected cilium in LoadedWhitelistedModules, got %v", fpClean.LoadedWhitelistedModules)
	}

	// 1. Unsigned rootkit spoofed as "cilium" must be flagged (taint 'E') and excluded from whitelist/CohortID.
	layUnsigned := layClean
	layUnsigned.Modules = []ModuleRange{{ID: "cilium", Base: 0xffffffffc0100000, Size: 0x10000, Signed: false, InSysfs: true, SrcVersion: "ABC123"}}
	fpUnsigned := BuildFingerprint(layUnsigned, evClean, nil, 1)
	if len(fpUnsigned.AnomalyReasons) == 0 || !strings.Contains(strings.Join(fpUnsigned.AnomalyReasons, ";"), "taint 'E'") {
		t.Fatalf("expected unsigned module named cilium to be flagged with taint 'E', got %v", fpUnsigned.AnomalyReasons)
	}
	if len(fpUnsigned.LoadedWhitelistedModules) != 0 {
		t.Fatalf("expected unsigned module excluded from LoadedWhitelistedModules, got %v", fpUnsigned.LoadedWhitelistedModules)
	}

	// 2. Signed module with mismatched srcversion must be flagged and excluded from whitelist.
	layMismatch := layClean
	layMismatch.Modules = []ModuleRange{{ID: "cilium", Base: 0xffffffffc0100000, Size: 0x10000, Signed: true, InSysfs: true, SrcVersion: "DEAD00"}}
	fpMismatch := BuildFingerprint(layMismatch, evClean, nil, 1)
	if len(fpMismatch.AnomalyReasons) == 0 || !strings.Contains(strings.Join(fpMismatch.AnomalyReasons, ";"), "srcversion mismatch") {
		t.Fatalf("expected srcversion mismatch anomaly, got %v", fpMismatch.AnomalyReasons)
	}
	if len(fpMismatch.LoadedWhitelistedModules) != 0 {
		t.Fatalf("expected mismatched srcversion module excluded from LoadedWhitelistedModules, got %v", fpMismatch.LoadedWhitelistedModules)
	}

	// 3. Hidden DKOM module named "cilium" must NOT be excused by Whitelist.
	layNoMod := layClean
	layNoMod.Modules = nil
	evHiddenSpoof := []KernelTelemetryEvent{
		{EventType: 9, Flags: 1, Name: "cilium", TimestampNs: 100},
		{EventType: 10, AuxAddr: 200},
	}
	fpHidden := BuildFingerprint(layNoMod, evHiddenSpoof, nil, 1)
	if len(fpHidden.AnomalyReasons) == 0 || !strings.Contains(strings.Join(fpHidden.AnomalyReasons, ";"), "DKOM hidden module load") {
		t.Fatalf("expected hidden DKOM module named cilium to be flagged, got %v", fpHidden.AnomalyReasons)
	}
}

func TestPreloadedHiddenModuleInModTreeDetected(t *testing.T) {
	base := uint64(0xffffffff81000000)
	lay := KernelLayout{
		BaseAddr: base, EndAddr: base + 0x1400000, StaticBase: base,
		ELFBuildID: "6.8.0-149", Arch: "amd64",
		Modules: []ModuleRange{{ID: "overlay", Base: 0xffffffffc0100000, Size: 0x10000, Signed: true, InSysfs: true}},
	}
	evBase := []KernelTelemetryEvent{
		{EventType: 2, Index: 0, Name: "overlay", PtrAddr: 0xffffffffc0100000, AuxAddr: 0xffffffffc0105000},
		{EventType: 11, Index: 0, Name: "overlay", PtrAddr: 0xffffffffc0100000, AuxAddr: 0xffffffffc0105000},
	}
	fpClean := BuildFingerprint(lay, evBase, nil, 1)
	if len(fpClean.AnomalyReasons) != 0 {
		t.Fatalf("expected clean mod_tree match, got reasons=%v", fpClean.AnomalyReasons)
	}

	// Preloaded DKOM-hidden module present in mod_tree (EventType 11) but absent from modules list (EventType 2).
	evWithHidden := append(append([]KernelTelemetryEvent(nil), evBase...),
		KernelTelemetryEvent{EventType: 11, Index: 1, Name: "diamorphine", PtrAddr: 0xffffffffc0e00000, AuxAddr: 0xffffffffc0e12140},
		KernelTelemetryEvent{EventType: 11, Index: 2, Name: "diamorphine", PtrAddr: 0xffffffffc0e04000, AuxAddr: 0xffffffffc0e12140}, // duplicate segment
	)
	fpHidden := BuildFingerprint(lay, evWithHidden, nil, 1)
	if len(fpHidden.AnomalyReasons) != 1 || !strings.Contains(fpHidden.AnomalyReasons[0], "preloaded DKOM") {
		t.Fatalf("expected single deduplicated preloaded DKOM reason, got %v", fpHidden.AnomalyReasons)
	}
	if bytes.Equal(fpClean.DTables[0], fpHidden.DTables[0]) {
		t.Fatal("expected preloaded mod_tree DKOM to mutate DTables digest")
	}

	// Name-spoofing DKOM: hidden module copies active module's name ("overlay") but has a distinct struct module AuxAddr.
	evSpoofed := append(append([]KernelTelemetryEvent(nil), evBase...),
		KernelTelemetryEvent{EventType: 11, Index: 1, Name: "overlay", PtrAddr: 0xffffffffc0f00000, AuxAddr: 0xffffffffc0f12340},
	)
	fpSpoofed := BuildFingerprint(lay, evSpoofed, nil, 1)
	if len(fpSpoofed.AnomalyReasons) != 1 || !strings.Contains(fpSpoofed.AnomalyReasons[0], "preloaded DKOM") || !strings.Contains(fpSpoofed.AnomalyReasons[0], "0xffffffffc0f12340") {
		t.Fatalf("expected name-spoofed mod_tree DKOM to be detected by AuxAddr, got %v", fpSpoofed.AnomalyReasons)
	}
	if bytes.Equal(fpClean.DTables[0], fpSpoofed.DTables[0]) {
		t.Fatal("expected name-spoofed mod_tree DKOM to mutate DTables digest")
	}
}

func TestAllowSignedAutoloadDoesNotBypassSrcVersionMismatch(t *testing.T) {
	base := uint64(0xffffffff81000000)
	wl, wlSrc := ParseWhitelist("cilium@ABC123,overlay")
	layClean := KernelLayout{
		BaseAddr: base, EndAddr: base + 0x1400000, StaticBase: base,
		ELFBuildID: "6.8.0-149", Arch: "amd64",
		Modules:             []ModuleRange{{ID: "cilium", Base: 0xffffffffc0100000, Size: 0x10000, Signed: true, InSysfs: true, SrcVersion: "ABC123"}},
		Whitelist:           wl,
		WhitelistSrcVersion: wlSrc,
		AllowSignedAutoload: true,
	}
	ev := []KernelTelemetryEvent{
		{EventType: 2, Index: 0, Name: "cilium", PtrAddr: 0xffffffffc0100000},
	}
	fpClean := BuildFingerprint(layClean, ev, nil, 1)
	if len(fpClean.AnomalyReasons) != 0 {
		t.Fatalf("expected clean signed cilium with matching srcversion, got reasons=%v", fpClean.AnomalyReasons)
	}

	layMismatch := layClean
	layMismatch.Modules = []ModuleRange{{ID: "cilium", Base: 0xffffffffc0100000, Size: 0x10000, Signed: true, InSysfs: true, SrcVersion: "BAD999"}}
	fpMismatch := BuildFingerprint(layMismatch, ev, nil, 1)
	if len(fpMismatch.AnomalyReasons) == 0 || !strings.Contains(strings.Join(fpMismatch.AnomalyReasons, ";"), "srcversion mismatch") {
		t.Fatalf("expected srcversion mismatch reason even with AllowSignedAutoload=true, got %v", fpMismatch.AnomalyReasons)
	}
	if bytes.Equal(fpClean.DTables[0], fpMismatch.DTables[0]) {
		t.Fatal("expected AllowSignedAutoload=true NOT to skip DTables hashing on srcversion mismatch")
	}
}

func TestModTreeDefersLateModprobeRaceButCatchesPreloadedAndNameSpoof(t *testing.T) {
	base := uint64(0xffffffff81000000)
	lay := KernelLayout{
		BaseAddr: base, EndAddr: base + 0x1400000, StaticBase: base,
		ELFBuildID: "6.8.0-149", Arch: "amd64",
		Modules: []ModuleRange{
			{ID: "overlay", Base: 0xffffffffc0100000, Size: 0x10000, Signed: true, InSysfs: true},
		},
		Whitelist: map[string]struct{}{"overlay": {}},
	}
	evBase := []KernelTelemetryEvent{
		{EventType: 2, Index: 0, Name: "overlay", PtrAddr: 0xffffffffc0100000, AuxAddr: 0xffffffffc0105000},
		{EventType: 11, Index: 0, Name: "overlay", PtrAddr: 0xffffffffc0100000, AuxAddr: 0xffffffffc0105000},
	}
	fpClean := BuildFingerprint(lay, append(append([]KernelTelemetryEvent(nil), evBase...),
		KernelTelemetryEvent{EventType: 10, AuxAddr: 1500, SnapshotGen: 1},
	), nil, 1)
	if len(fpClean.AnomalyReasons) != 0 {
		t.Fatalf("expected clean baseline, got reasons=%v", fpClean.AnomalyReasons)
	}

	// 1. Legitimate modprobe between scan_modules_plane and scan_mod_tree_plane:
	// present in modAreaEvents (EventType 11), absent from modEvents (EventType 2),
	// with EventType 9 (Flags=1, TimestampNs=2000 > modScanEndNs=1500) -> 0 anomalies, unchanged DTables.
	evLateRace := append(append([]KernelTelemetryEvent(nil), evBase...),
		KernelTelemetryEvent{EventType: 11, Index: 1, Name: "br_netfilter", PtrAddr: 0xffffffffc0200000, AuxAddr: 0xffffffffc0205000},
		KernelTelemetryEvent{EventType: 9, Flags: 1, Name: "br_netfilter", TimestampNs: 2000},
		KernelTelemetryEvent{EventType: 10, AuxAddr: 1500, SnapshotGen: 1},
	)
	fpLateRace := BuildFingerprint(lay, evLateRace, nil, 1)
	if len(fpLateRace.AnomalyReasons) != 0 {
		t.Fatalf("expected late modprobe race in mod_tree to be deferred (0 anomalies), got %v", fpLateRace.AnomalyReasons)
	}
	if !bytes.Equal(fpClean.DTables[0], fpLateRace.DTables[0]) {
		t.Fatal("expected deferred late modprobe race NOT to mutate DTables")
	}

	// 2. Preloaded DKOM loaded before scan_modules_plane (TimestampNs=1200 <= 1500) -> preloaded DKOM + mutated DTables.
	evPreloaded := append(append([]KernelTelemetryEvent(nil), evBase...),
		KernelTelemetryEvent{EventType: 11, Index: 1, Name: "diamorphine", PtrAddr: 0xffffffffc0e00000, AuxAddr: 0xffffffffc0e12140},
		KernelTelemetryEvent{EventType: 9, Flags: 1, Name: "diamorphine", TimestampNs: 1200},
		KernelTelemetryEvent{EventType: 10, AuxAddr: 1500, SnapshotGen: 1},
	)
	fpPreloaded := BuildFingerprint(lay, evPreloaded, nil, 1)
	if len(fpPreloaded.AnomalyReasons) == 0 || !strings.Contains(strings.Join(fpPreloaded.AnomalyReasons, ";"), "preloaded DKOM") {
		t.Fatalf("expected preloaded DKOM reason, got %v", fpPreloaded.AnomalyReasons)
	}
	if bytes.Equal(fpClean.DTables[0], fpPreloaded.DTables[0]) {
		t.Fatal("expected preloaded DKOM to mutate DTables")
	}

	// 3. Name-spoofing DKOM copying active module name ("overlay") with distinct AuxAddr,
	// even if a late EventType 9 load event exists after modScanEndNs -> preloaded DKOM + mutated DTables.
	evSpoofed := append(append([]KernelTelemetryEvent(nil), evBase...),
		KernelTelemetryEvent{EventType: 11, Index: 1, Name: "overlay", PtrAddr: 0xffffffffc0f00000, AuxAddr: 0xffffffffc0f12340},
		KernelTelemetryEvent{EventType: 9, Flags: 1, Name: "overlay", TimestampNs: 2000},
		KernelTelemetryEvent{EventType: 10, AuxAddr: 1500, SnapshotGen: 1},
	)
	fpSpoofed := BuildFingerprint(lay, evSpoofed, nil, 1)
	if len(fpSpoofed.AnomalyReasons) == 0 || !strings.Contains(strings.Join(fpSpoofed.AnomalyReasons, ";"), "preloaded DKOM") {
		t.Fatalf("expected name-spoofing DKOM to trigger preloaded DKOM, got %v", fpSpoofed.AnomalyReasons)
	}
	if bytes.Equal(fpClean.DTables[0], fpSpoofed.DTables[0]) {
		t.Fatal("expected name-spoofing DKOM to mutate DTables")
	}
}
