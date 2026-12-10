package ebpfcollector

import (
	"bytes"
	"encoding/binary"
	"strings"
	"testing"

	"github.com/melancholiakh/kintegrity/internal/fingerprint"
)

func TestDecodeTelemetryEventBinaryLayout(t *testing.T) {
	var raw [TelemetryEventSize]byte
	binary.LittleEndian.PutUint64(raw[0:8], 987654321)
	binary.LittleEndian.PutUint32(raw[8:12], 2) // EVT_MODULE_META
	binary.LittleEndian.PutUint32(raw[12:16], 78)
	binary.LittleEndian.PutUint64(raw[16:24], 0xffffffffc0991200)
	binary.LittleEndian.PutUint64(raw[24:32], 0xffffffffc0990000)
	binary.LittleEndian.PutUint32(raw[32:36], 1)
	binary.LittleEndian.PutUint32(raw[36:40], 48291)
	copy(raw[40:104], "diamorphine\x00")
	raw[104] = 0xf3
	raw[105] = 0x0f

	ev, err := DecodeTelemetryEvent(raw[:])
	if err != nil {
		t.Fatalf("decode failed: %v", err)
	}
	if ev.TimestampNs != 987654321 || ev.EventType != 2 || ev.Index != 78 || ev.PID != 48291 {
		t.Fatalf("unexpected decoded scalar fields: %+v", ev)
	}
	if ev.PtrAddr != 0xffffffffc0991200 || ev.Name != "diamorphine" {
		t.Fatalf("unexpected decoded ptr/name: %+v", ev)
	}
	if ev.Prologue[0] != 0xf3 || ev.Prologue[1] != 0x0f {
		t.Fatalf("unexpected prologue bytes: %v", ev.Prologue[:4])
	}
}

func TestParseKallsymsAndModulesAndBuildID(t *testing.T) {
	kallsymsData := strings.Join([]string{
		"ffffffff81000000 T _stext",
		"ffffffff82400000 T _etext",
		"ffffffff82600100 R sys_call_table",
		"ffffffff82600f80 r vdso_mapping",
		"ffffffff83100200 D modules",
		"ffffffff83200300 D ftrace_ops_list",
		"ffffffff83300400 R proc_root_operations",
		"ffffffff83400500 D security_hook_heads",
		"ffffffff83500600 b idt_table",
		"ffffffff83600700 b kprobe_table",
		"ffffffff83700800 D mod_tree",
		"ffffffff81005900 T x64_sys_call",
		"ffffffff81007200 T next_text_fn",
		"ffffffff81100000 T commit_creds",
		"ffffffff81200000 T do_syscall_64",
	}, "\n")

	anchors, err := ParseKallsyms(strings.NewReader(kallsymsData))
	if err != nil {
		t.Fatalf("ParseKallsyms error: %v", err)
	}
	if anchors.Stext != 0xffffffff81000000 || anchors.SyscallTable != 0xffffffff82600100 || anchors.ModulesHead != 0xffffffff83100200 {
		t.Fatalf("unexpected parsed anchors: %+v", anchors)
	}
	if anchors.ModTree != 0xffffffff83700800 {
		t.Fatalf("unexpected ModTree anchor: got 0x%x, want 0xffffffff83700800", anchors.ModTree)
	}
	if anchors.IDTTable != 0xffffffff83500600 || anchors.KprobeTable != 0xffffffff83600700 || anchors.X64Syscall != 0xffffffff81005900 || anchors.X64SyscallChunks != 200 || anchors.SyscallCount != 464 || anchors.CoreText[0] != 0xffffffff81100000 || anchors.CoreText[7] != 0xffffffff81200000 {
		t.Fatalf("unexpected IDT/kprobe/x64_sys_call/syscall_count/core-text anchors: %+v", anchors)
	}

	modsData := "cilium_vxlan 65536 1 - Live 0xffffffffc0100000\nzfs 6533120 6 - Live 0xffffffffc0e00000 (PO)\ndiamorphine 16384 0 - Live 0xffffffffc0990000 (OE)\n"
	mods, err := ParseProcModules(strings.NewReader(modsData), map[string]string{"diamorphine": "OE"})
	if err != nil {
		t.Fatalf("ParseProcModules error: %v", err)
	}
	if len(mods) != 3 || mods[0].Base != 0xffffffffc0100000 || !mods[0].Signed {
		t.Fatalf("unexpected parsed cilium module: %+v", mods)
	}
	if mods[1].ID != "zfs" || mods[1].Base != 0xffffffffc0e00000 {
		t.Fatalf("expected 7th taint field not to break zfs base addr parsing: %+v", mods[1])
	}
	if mods[2].ID != "diamorphine" || mods[2].Signed {
		t.Fatalf("expected untrusted unsigned taint flag on diamorphine: %+v", mods[2])
	}

	// Build valid GNU Build ID ELF note (name="GNU\x00", type=3, desc=4 bytes)
	var note bytes.Buffer
	_ = binary.Write(&note, binary.LittleEndian, uint32(4)) // n_namesz
	_ = binary.Write(&note, binary.LittleEndian, uint32(4)) // n_descsz
	_ = binary.Write(&note, binary.LittleEndian, uint32(3)) // NT_GNU_BUILD_ID
	note.Write([]byte("GNU\x00"))
	note.Write([]byte{0xde, 0xad, 0xbe, 0xef})

	buildID, err := ParseELFBuildIDNote(note.Bytes())
	if err != nil || buildID != "deadbeef" {
		t.Fatalf("ParseELFBuildIDNote got (%q, %v), want deadbeef", buildID, err)
	}
}

func TestParseProcStat(t *testing.T) {
	statRaw := "cpu  1000 10 300 8000 50 0 20 0 0 0\nctxt 4500123\n"
	s, err := ParseProcStat(strings.NewReader(statRaw))
	if err != nil {
		t.Fatalf("ParseProcStat error: %v", err)
	}
	if s.TotalJiffies != 9380 || s.IdleJiffies != 8050 || s.ContextSw != 4500123 {
		t.Fatalf("unexpected ProcStatSample: %+v", s)
	}
}

func TestDecodeTelemetryEventWithSnapshotGen(t *testing.T) {
	var raw [TelemetryEventWithGenSize]byte
	binary.LittleEndian.PutUint64(raw[0:8], 123456)
	binary.LittleEndian.PutUint32(raw[8:12], 1) // EVT_SYSCALL_ENTRY
	binary.LittleEndian.PutUint32(raw[12:16], 12)
	binary.LittleEndian.PutUint64(raw[16:24], 0xffffffff81001000)
	binary.LittleEndian.PutUint32(raw[136:140], 42)

	ev, err := DecodeTelemetryEvent(raw[:])
	if err != nil {
		t.Fatalf("DecodeTelemetryEvent with snapshot_gen failed: %v", err)
	}
	if ev.SnapshotGen != 42 || ev.Index != 12 || ev.EventType != 1 {
		t.Fatalf("unexpected decoded event with snapshot_gen: %+v", ev)
	}
}

func TestBuildKernelLayoutToFingerprintReal68AndModuleTextBounds(t *testing.T) {
	// Real syscall 70 & syscall 134 (-ENOSYS) captures from worker-01 (0xffffffff81800000) & worker-02 (0xffffffff8bc00000)
	var p70W1, p70W2, p134 [32]byte
	copy(p70W1[:], []byte{0x0f, 0x1f, 0x44, 0x00, 0x00, 0x55, 0x48, 0x8b, 0x4f, 0x38, 0x49, 0xc7, 0xc1, 0x40, 0x26, 0xed, 0x81, 0x48, 0x8b, 0x57, 0x60})
	copy(p70W2[:], []byte{0x0f, 0x1f, 0x44, 0x00, 0x00, 0x55, 0x48, 0x8b, 0x4f, 0x38, 0x49, 0xc7, 0xc1, 0x40, 0x26, 0x2d, 0x8c, 0x48, 0x8b, 0x57, 0x60})
	copy(p134[:], []byte{0x48, 0xc7, 0xc0, 0xda, 0xff, 0xff, 0xff, 0xc3, 0xcc, 0xcc})

	layW1 := BuildKernelLayout(Config{NodeName: "worker-01", StaticBase: 0}, KernelAnchors{Stext: 0xffffffff81800000, Etext: 0xffffffff82e00000}, "6.8.0-149", "6.8.0-149-generic", "amd64", nil)
	layW2 := BuildKernelLayout(Config{NodeName: "worker-02", StaticBase: 0}, KernelAnchors{Stext: 0xffffffff8bc00000, Etext: 0xffffffff8d200000}, "6.8.0-149", "6.8.0-149-generic", "amd64", nil)
	if layW1.StaticBase != 0xffffffff81000000 || layW2.StaticBase != 0xffffffff81000000 {
		t.Fatalf("expected StaticBase=0xffffffff81000000 when unset, got w1=0x%x w2=0x%x", layW1.StaticBase, layW2.StaticBase)
	}

	fpW1 := fingerprint.BuildFingerprint(layW1, []fingerprint.KernelTelemetryEvent{
		{EventType: 1, Index: 70, PtrAddr: layW1.BaseAddr + 0x6d4460, Prologue: p70W1},
		{EventType: 1, Index: 134, PtrAddr: layW1.BaseAddr + 0x7eb0, Prologue: p134},
	}, nil, 1)
	fpW2 := fingerprint.BuildFingerprint(layW2, []fingerprint.KernelTelemetryEvent{
		{EventType: 1, Index: 70, PtrAddr: layW2.BaseAddr + 0x6d4460, Prologue: p70W2},
		{EventType: 1, Index: 134, PtrAddr: layW2.BaseAddr + 0x7eb0, Prologue: p134},
	}, nil, 1)
	if !bytes.Equal(fpW1.DTables[0], fpW2.DTables[0]) {
		t.Fatalf("expected identical DTables across worker-01/worker-02 KASLR boots with unset Config.StaticBase")
	}

	// Simulate Linux >= 6.4 overlapping /proc/modules sizes refined by exact MOD_TEXT sizes from EVT_MODULE_META.
	procMods := []fingerprint.ModuleRange{
		{ID: "polyval_generic", Base: 0xffffffffc0519000, Size: 65536, Signed: true, InSysfs: true},
		{ID: "e1000", Base: 0xffffffffc051b000, Size: 180224, Signed: true, InSysfs: true},
	}
	evMods := []fingerprint.KernelTelemetryEvent{
		{EventType: 2, Name: "polyval_generic", PtrAddr: 0xffffffffc0519000, PID: 4096},
		{EventType: 2, Name: "e1000", PtrAddr: 0xffffffffc051b000, PID: 98304},
	}
	refined := ApplyModuleTextBounds(procMods, evMods)
	norm := fingerprint.NormalizePointer(0xffffffffc051b000, fingerprint.KernelLayout{Modules: refined})
	if norm.Scope != "e1000" || norm.Offset != 0 {
		t.Fatalf("expected non-overlapping e1000 MOD_TEXT resolution, got %+v", norm)
	}

	// BuildKernelLayout propagates AllowSignedAutoload.
	layAutoload := BuildKernelLayout(Config{NodeName: "worker-01", AllowSignedAutoload: true}, KernelAnchors{Stext: 0xffffffff81800000, Etext: 0xffffffff82e00000}, "6.8.0-149", "6.8.0-149-generic", "amd64", nil)
	if !layAutoload.AllowSignedAutoload {
		t.Fatal("expected BuildKernelLayout to propagate AllowSignedAutoload=true")
	}
}
