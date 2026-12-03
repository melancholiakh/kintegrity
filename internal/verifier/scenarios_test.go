package verifier

import (
	"encoding/binary"
	"encoding/json"
	"testing"

	"github.com/melancholiakh/kintegrity/internal/fingerprint"
)

// ModelRootkitSummary holds deterministic algorithmic verification counts for one rootkit class.
type ModelRootkitSummary struct {
	Name   string  `json:"name"`
	Runs   int     `json:"runs"`
	TP     int     `json:"tp"`
	FN     int     `json:"fn"`
	Recall float64 `json:"recall"`
	Signal string  `json:"signal"`
}

// ModelScenarioReport captures the 120-scenario algorithmic verification suite over BuildFingerprint + EvaluateCohortWithHistory.
type ModelScenarioReport struct {
	PerRootkit []ModelRootkitSummary `json:"per_rootkit"`
	TP         int                   `json:"tp"`
	FN         int                   `json:"fn"`
	TN         int                   `json:"tn"`
	FP         int                   `json:"fp"`
	RecallPct  float64               `json:"recall_pct"`
	PrecPct    float64               `json:"precision_pct"`
	F1Pct      float64               `json:"f1_pct"`
	FPRPct     float64               `json:"fpr_pct"`
}

func makeModelPrologue(seed byte) [32]byte {
	var p [32]byte
	copy(p[:8], []byte{0xf3, 0x0f, 0x1e, 0xfa, 0x55, 0x48, 0x89, 0xe5})
	for i := 8; i < 32; i++ {
		p[i] = seed + byte(i)
	}
	return p
}

func buildScenarioFingerprint(
	nodeName, buildID string,
	kaslrBase uint64,
	rootkit string,
	legitGPU bool,
	altMasks map[string][]byte,
	altPatchByte byte,
	dynNoise float64,
) fingerprint.Fingerprint {
	mods := []fingerprint.ModuleRange{
		{ID: "cilium", Base: 0xffffffffc0100000, Size: 0x80000, Signed: true, InSysfs: true},
		{ID: "overlay", Base: 0xffffffffc0200000, Size: 0x40000, Signed: true, InSysfs: true},
	}
	wl := map[string]struct{}{"cilium": {}, "overlay": {}}
	if legitGPU {
		mods = append(mods, fingerprint.ModuleRange{ID: "nvidia", Base: 0xffffffffc0400000, Size: 0x120000, Signed: true, InSysfs: true})
		wl["nvidia"] = struct{}{}
	}

	layout := fingerprint.KernelLayout{
		BaseAddr:   kaslrBase,
		EndAddr:    kaslrBase + 0x1400000,
		StaticBase: 0xffffffff81000000,
		ELFBuildID: buildID,
		KernelVer:  "6.8.0-149-generic",
		NodePool:   "general",
		NodeName:   nodeName,
		Arch:       "amd64",
		Modules:    mods,
		Whitelist:  wl,
		AltMasks:   altMasks,
	}

	events := make([]fingerprint.KernelTelemetryEvent, 0, 128)
	// Core .text anchor + x64_sys_call chunk
	events = append(events,
		fingerprint.KernelTelemetryEvent{EventType: 7, Index: 0, PtrAddr: kaslrBase + 0x1000, Prologue: makeModelPrologue(0x10)},
		fingerprint.KernelTelemetryEvent{EventType: 7, Index: 10, PtrAddr: kaslrBase + 0x2000, Prologue: makeModelPrologue(0x11)},
	)
	// Active modules
	for idx, m := range mods {
		events = append(events, fingerprint.KernelTelemetryEvent{
			EventType: 2,
			Index:     uint32(idx),
			Flags:     4,
			Name:      m.ID,
			PtrAddr:   m.Base,
		})
	}
	// Syscalls (32); slot 12 carries optional CPU-dependent altinstruction byte masked by altMasks["sys_call_table:12"]
	for i := uint32(0); i < 32; i++ {
		p := makeModelPrologue(byte(i))
		binary.LittleEndian.PutUint32(p[28:], i)
		if i == 12 && altPatchByte != 0 {
			p[14] = altPatchByte
		}
		events = append(events, fingerprint.KernelTelemetryEvent{
			EventType: 1,
			Index:     i,
			PtrAddr:   kaslrBase + 0x10000 + uint64(i)*0x40,
			Prologue:  p,
		})
	}
	// VFS file_operations (12)
	for i := uint32(0); i < 12; i++ {
		events = append(events, fingerprint.KernelTelemetryEvent{
			EventType: 4,
			Index:     i,
			PtrAddr:   kaslrBase + 0x200000 + uint64(i)*0x30,
			Prologue:  makeModelPrologue(byte(0x40 + i)),
		})
	}
	// LSM hooks (12)
	for i := uint32(0); i < 12; i++ {
		events = append(events, fingerprint.KernelTelemetryEvent{
			EventType: 5,
			Index:     i,
			PtrAddr:   kaslrBase + 0x350000 + uint64(i)*0x20,
			Prologue:  makeModelPrologue(byte(0x70 + i)),
		})
	}
	// Baseline ftrace hook
	events = append(events, fingerprint.KernelTelemetryEvent{
		EventType: 3,
		Index:     0,
		Flags:     0,
		PtrAddr:   kaslrBase + 0x400000,
		Prologue:  makeModelPrologue(0x90),
	})

	switch rootkit {
	case "Diamorphine":
		// Hijacks sys_getdents64 (slot 12 in model) + DKOM hidden module load
		events[2+len(mods)+12].PtrAddr = 0xffffffffc0991200
		events = append(events, fingerprint.KernelTelemetryEvent{
			EventType: 9,
			Flags:     1,
			Name:      "diamorphine",
			PtrAddr:   0,
		})
	case "Reptile":
		// khook inline trampoline patch (e9 <rel32>) on core .text anchor (without changing PtrAddr) + VFS hijack
		events[0].Prologue[0] = 0xe9
		events[0].Prologue[1] = 0x55
		events[0].Prologue[2] = 0x44
		events[0].Prologue[3] = 0x33
		events[0].Prologue[4] = 0x22
		events[2+len(mods)+32+5].PtrAddr = 0xffffffffc0a13100
	case "Suterusu":
		// Genuine VFS inline hook: overwrites Prologue bytes (e9 <rel32> jump) WITHOUT changing PtrAddr
		vfsIdx := 2 + len(mods) + 32 + 4
		events[vfsIdx].Prologue[0] = 0xe9
		events[vfsIdx].Prologue[1] = 0x44
		events[vfsIdx].Prologue[2] = 0x33
		events[vfsIdx].Prologue[3] = 0x22
		events[vfsIdx].Prologue[4] = 0x11
	case "KoviD":
		// ftrace + LSM + VFS iterate_shared
		events = append(events, fingerprint.KernelTelemetryEvent{
			EventType: 3,
			Index:     2,
			Flags:     0x1000,
			PtrAddr:   0xffffffffc0c40000,
			Prologue:  makeModelPrologue(0xc4),
		})
		events[2+len(mods)+32+5].PtrAddr = 0xffffffffc0c41200
		events[2+len(mods)+32+12+3].PtrAddr = 0xffffffffc0c41800
	}

	dyn := []float64{2.0 + dynNoise*10.0, 1500.0 + dynNoise*100.0, 12.0 + dynNoise*50.0}
	return fingerprint.BuildFingerprint(layout, events, dyn, 1700000000000)
}

func RunModelVerification120Scenarios() ModelScenarioReport {
	cfg := testConfig()
	specs := []struct {
		name   string
		signal string
	}{
		{"Diamorphine", "x64_sys_call / sys_call_table + modules DKOM"},
		{"Reptile", "khook inline Prologue patch (.text/syscall) + VFS"},
		{"Suterusu", "VFS inline Prologue patch (unchanged PtrAddr)"},
		{"KoviD", "ftrace + LSM + iterate_shared"},
	}

	var perRK []ModelRootkitSummary
	tp, fn := 0, 0
	// Trusted CI/CD baseline F_ref for standard 6.8.0-149-buildA cohort (used to break mass-compromise M > N/2).
	cleanBuildRef := buildScenarioFingerprint("ci-ref-std", "6.8.0-149-buildA", 0xffffffff80000000, "", false, nil, 0, 0.009)
	for rkIdx, spec := range specs {
		rkTP, rkFN := 0, 0
		for runIdx := 0; runIdx < 20; runIdx++ {
			cohort := make([]fingerprint.Fingerprint, 5)
			prev := make(map[string]fingerprint.Fingerprint, 5)
			for i := 0; i < 5; i++ {
				nodeName := "worker-0" + string(rune('1'+i))
				base := uint64(0xffffffff81000000) + uint64((runIdx*5+i+1)*0x200000)
				cleanFP := buildScenarioFingerprint(
					nodeName,
					"6.8.0-149-buildA",
					base,
					"",
					false,
					nil,
					0,
					0.008+0.003*float64((i+runIdx)%5),
				)
				cohort[i] = cleanFP
				prev[nodeName] = cleanFP
			}

			// Vary compromised target slot across all nodes and exercise 1/5, 2/5, and 3/5 (M > N/2) topologies.
			targetSlot := (rkIdx + runIdx) % 5
			var infectedSlots []int
			var ref *fingerprint.Fingerprint
			var prevArg map[string]fingerprint.Fingerprint
			switch {
			case runIdx < 12:
				infectedSlots = []int{targetSlot}
			case runIdx < 16:
				infectedSlots = []int{targetSlot, (targetSlot + 1) % 5}
			default:
				// Mass synchronous compromise M = 3 > 5/2 resolved via F_ref baseline (see TestEvaluateMassCompromiseWithoutBaselineCaughtByTemporalDrift for no-baseline temporal drift).
				infectedSlots = []int{targetSlot, (targetSlot + 1) % 5, (targetSlot + 2) % 5}
				ref = &cleanBuildRef
				prevArg = prev
			}

			for sIdx, slot := range infectedSlots {
				nodeName := "worker-0" + string(rune('1'+slot))
				atkBase := uint64(0xffffffff81000000) + uint64((rkIdx*30+runIdx*5+slot+sIdx+7)*0x200000)
				cohort[slot] = buildScenarioFingerprint(
					nodeName,
					"6.8.0-149-buildA",
					atkBase,
					spec.name,
					false,
					nil,
					0,
					0.025+0.002*float64((runIdx+sIdx)%4),
				)
			}

			res := EvaluateCohortWithHistory(cohort, prevArg, ref, cfg)
			infectedSet := make(map[int]bool, len(infectedSlots))
			for _, slot := range infectedSlots {
				infectedSet[slot] = true
			}
			allDetected := true
			for slot := 0; slot < len(cohort); slot++ {
				if infectedSet[slot] {
					if res[slot].Status != StatusCompromised {
						allDetected = false
						break
					}
				} else if res[slot].Status != StatusOK {
					allDetected = false
					break
				}
			}
			if allDetected {
				rkTP++
			} else {
				rkFN++
			}
		}
		tp += rkTP
		fn += rkFN
		perRK = append(perRK, ModelRootkitSummary{
			Name:   spec.name,
			Runs:   20,
			TP:     rkTP,
			FN:     rkFN,
			Recall: float64(rkTP) / 20.0 * 100.0,
			Signal: spec.signal,
		})
	}

	// Independent trusted CI/CD baseline F_ref for the N=2 GPU cohort (distinct static KASLR base 0xffffffff80000000).
	mask12 := make([]byte, 32)
	for i := range mask12 {
		mask12[i] = 0xff
	}
	mask12[14] = 0x00
	altMasks := map[string][]byte{fingerprint.AltMaskKey("sys_call_table", 12): mask12}
	independentGPURef := buildScenarioFingerprint("ci-ref-gpu", "6.1.94-buildB", 0xffffffff80000000, "", true, altMasks, 0xaa, 0.01)

	// 40 clean & heterogeneous scenarios:
	// - 20 homogeneous 5-node cohorts (Linux 6.8.0-149-buildA)
	// - 20 mixed-cohort scenarios: worker-01..03 (non-GPU) + worker-04..05 (whitelisted NVIDIA + AltMasks CPU diff)
	tn, fp := 0, 0
	for runIdx := 0; runIdx < 40; runIdx++ {
		mixedGPU := runIdx >= 20
		build := "6.8.0-149-buildA"
		if mixedGPU {
			build = "6.1.94-buildB"
		}
		byCohort := make(map[string][]fingerprint.Fingerprint)
		for i := 0; i < 5; i++ {
			base := uint64(0xffffffff81000000) + uint64((runIdx*7+i+3)*0x200000)
			isGPU := mixedGPU && i >= 3 // worker-04 and worker-05 carry NVIDIA driver
			var masks map[string][]byte
			var altByte byte
			if mixedGPU {
				masks = altMasks
				altByte = byte(0x10 + i*19 + runIdx) // distinct per-node altinstruction byte masked by AltMasks
			}
			fpNode := buildScenarioFingerprint(
				"worker-0"+string(rune('1'+i)),
				build,
				base,
				"",
				isGPU,
				masks,
				altByte,
				0.01+0.002*float64((i+runIdx)%5),
			)
			byCohort[fpNode.CohortID] = append(byCohort[fpNode.CohortID], fpNode)
		}
		flagged := false
		for _, members := range byCohort {
			var ref *fingerprint.Fingerprint
			if len(members) <= 2 {
				ref = &independentGPURef
			}
			for _, r := range EvaluateCohortWithHistory(members, nil, ref, cfg) {
				if r.Status != StatusOK {
					flagged = true
					break
				}
			}
		}
		if flagged {
			fp++
		} else {
			tn++
		}
	}

	prec := float64(tp) / float64(tp+fp) * 100.0
	rec := float64(tp) / float64(tp+fn) * 100.0
	f1 := 2.0 * prec * rec / (prec + rec)
	fpr := float64(fp) / float64(fp+tn) * 100.0
	return ModelScenarioReport{
		PerRootkit: perRK,
		TP:         tp,
		FN:         fn,
		TN:         tn,
		FP:         fp,
		RecallPct:  rec,
		PrecPct:    prec,
		F1Pct:      f1,
		FPRPct:     fpr,
	}
}

func TestModelVerification120Scenarios(t *testing.T) {
	rep := RunModelVerification120Scenarios()
	if rep.TP+rep.FN+rep.TN+rep.FP != 120 {
		t.Fatalf("expected 120 total scenarios, got %d", rep.TP+rep.FN+rep.TN+rep.FP)
	}
	if rep.TP != 80 || rep.FN != 0 || rep.TN != 40 || rep.FP != 0 {
		t.Fatalf("expected 100%% algorithmic verification (80/0/40/0), got %+v", rep)
	}
	raw, err := json.Marshal(rep)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("SCENARIO_METRICS:%s", string(raw))
}

func TestEdgeCasesUnsignedDriverAndTransientTOCTOU(t *testing.T) {
	cfg := testConfig()
	cohort := make([]fingerprint.Fingerprint, 5)
	for i := 0; i < 5; i++ {
		cohort[i] = buildScenarioFingerprint("worker-0"+string(rune('1'+i)), "6.8.0-149-buildA", 0xffffffff81000000+uint64(i)*0x200000, "", false, nil, 0, 0.01)
	}
	// 1. Unregistered unsigned out-of-tree module (taint 'E', Signed=false) must be flagged
	layBad := fingerprint.KernelLayout{
		BaseAddr: 0xffffffff89000000, EndAddr: 0xffffffff8a400000, ELFBuildID: "6.8.0-149-buildA",
		NodeName: "worker-03", Arch: "amd64",
		Modules: []fingerprint.ModuleRange{
			{ID: "cilium", Base: 0xffffffffc0100000, Size: 0x80000, Signed: true, InSysfs: true},
			{ID: "overlay", Base: 0xffffffffc0200000, Size: 0x40000, Signed: true, InSysfs: true},
			{ID: "unsigned_drv", Base: 0xffffffffc0e10000, Size: 0x20000, Signed: false, InSysfs: true},
		},
		Whitelist: map[string]struct{}{"cilium": {}, "overlay": {}},
	}
	evBad := []fingerprint.KernelTelemetryEvent{
		{EventType: 2, Index: 0, Flags: 4, Name: "cilium", PtrAddr: 0xffffffffc0100000},
		{EventType: 2, Index: 1, Flags: 4, Name: "overlay", PtrAddr: 0xffffffffc0200000},
		{EventType: 2, Index: 2, Flags: 4, Name: "unsigned_drv", PtrAddr: 0xffffffffc0e10000},
	}
	cohort[2] = fingerprint.BuildFingerprint(layBad, evBad, []float64{2.5, 1510.0, 12.5}, 1700000000000)
	res := EvaluateCohortWithHistory(cohort, nil, nil, cfg)
	if res[2].Status != StatusCompromised || len(res[2].AnomalousComponents) == 0 {
		t.Fatalf("expected unsigned unwhitelisted driver to trigger StatusCompromised, got %+v", res[2])
	}

	// 2. Clean transient load + unload before snapshot (Flags=1 + Flags=4) must NOT trigger false DKOM
	layTrans := layBad
	layTrans.Modules = layTrans.Modules[:2]
	evTrans := []fingerprint.KernelTelemetryEvent{
		{EventType: 2, Index: 0, Flags: 4, Name: "cilium", PtrAddr: 0xffffffffc0100000},
		{EventType: 2, Index: 1, Flags: 4, Name: "overlay", PtrAddr: 0xffffffffc0200000},
		{EventType: 9, Flags: 1, Name: "tmp_kmod"},
		{EventType: 9, Flags: 4, Name: "tmp_kmod"},
	}
	fpTrans := fingerprint.BuildFingerprint(layTrans, evTrans, []float64{2.1, 1500.0, 12.0}, 1700000000000)
	if len(fpTrans.AnomalyReasons) != 0 {
		t.Fatalf("expected clean load+unload not to emit anomaly reasons, got %v", fpTrans.AnomalyReasons)
	}
}
