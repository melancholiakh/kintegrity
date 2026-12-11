// Package fingerprint implements KASLR-invariant kernel state normalization
// and cryptographic BLAKE3 digest aggregation for Kubernetes worker nodes.
package fingerprint

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"sort"
	"strings"

	"github.com/zeebo/blake3"
)

// ModuleRange describes a loaded legitimate kernel module's virtual address bounds.
type ModuleRange struct {
	ID         string
	Base       uint64
	Size       uint64
	Signed     bool
	InSysfs    bool
	SrcVersion string
}

// KernelLayout captures runtime memory boundaries used to strip KASLR entropy.
// AltMasks keys follow "<table_tag>:<slot_index>" (e.g., "sys_call_table:78", "core_text:10")
// to prevent slot-index collisions across kernel integrity tables.
type KernelLayout struct {
	BaseAddr            uint64 // Runtime _stext (A_base)
	EndAddr             uint64 // Runtime _etext (A_end)
	StaticBase          uint64 // Link-time _stext (A_static)
	ELFBuildID          string
	KernelVer           string
	NodePool            string
	NodeName            string
	Arch                string
	Modules             []ModuleRange
	Whitelist           map[string]struct{}
	WhitelistSrcVersion map[string]string
	AltMasks            map[string][]byte
	AllowSignedAutoload bool // R6: true виключає Signed && InSysfs && !Anomaly модулі з dMod
}

// ParseWhitelist parses a comma-separated whitelist of "<name>" or "<name>@<srcversion>" entries.
func ParseWhitelist(csv string) (map[string]struct{}, map[string]string) {
	names := make(map[string]struct{})
	srcVersions := make(map[string]string)
	for _, entry := range strings.Split(csv, ",") {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		if name, srcVer, ok := strings.Cut(entry, "@"); ok {
			name = strings.TrimSpace(name)
			srcVer = strings.TrimSpace(srcVer)
			if name == "" {
				continue
			}
			names[name] = struct{}{}
			if srcVer != "" {
				srcVersions[name] = srcVer
			}
		} else {
			names[entry] = struct{}{}
		}
	}
	return names, srcVersions
}

// IsModuleWhitelisted returns true only when mod is in Whitelist, signed (no taint 'E'),
// present in sysfs, and matches any pinned srcversion in WhitelistSrcVersion.
func IsModuleWhitelisted(mod ModuleRange, layout KernelLayout) bool {
	if layout.Whitelist == nil {
		return false
	}
	if _, ok := layout.Whitelist[mod.ID]; !ok {
		return false
	}
	if !mod.Signed || !mod.InSysfs {
		return false
	}
	if expected, pinned := layout.WhitelistSrcVersion[mod.ID]; pinned && expected != "" {
		return mod.SrcVersion != "" && strings.EqualFold(mod.SrcVersion, expected)
	}
	return true
}

// AltMaskKey builds a table-scoped AltMasks key "<table_tag>:<slot_index>".
func AltMaskKey(tag string, index uint32) string {
	return fmt.Sprintf("%s:%d", tag, index)
}

// NormalizedPointer represents N(p) per Eq. (3.2).
type NormalizedPointer struct {
	Scope   string // "core", module ID, or "ANOMALY"
	Offset  uint64
	Anomaly bool
}

// KernelTelemetryEvent mirrors struct kernel_telemetry_event from kintegrity.bpf.c.
type KernelTelemetryEvent struct {
	TimestampNs uint64
	EventType   uint32
	Index       uint32
	PtrAddr     uint64
	AuxAddr     uint64
	Flags       uint32
	PID         uint32
	Name        string
	Prologue    [32]byte
	SnapshotGen uint32
}

// Fingerprint represents F_i(t) = <M_i, H_text, D_tables, P_vfs, E_dyn>.
type Fingerprint struct {
	NodeName                 string    `json:"node_name"`
	CohortID                 string    `json:"cohort_id"`
	ELFBuildID               string    `json:"elf_build_id"`
	KernelVer                string    `json:"kernel_ver"`
	Arch                     string    `json:"arch"`
	NodePool                           string            `json:"node_pool"`
	LoadedWhitelistedModules           []string          `json:"loaded_whitelisted_modules,omitempty"`
	LoadedWhitelistedModuleSrcVersions map[string]string `json:"loaded_whitelisted_module_srcversions,omitempty"`
	HText                    [][]byte  `json:"h_text"`
	DTables                  [][]byte  `json:"d_tables"`
	PVFS                     [][]byte  `json:"p_vfs"`
	EDyn                     []float64 `json:"e_dyn"`
	TimestampMs              uint64    `json:"timestamp_ms"`
	AnomalyReasons           []string  `json:"anomaly_reasons,omitempty"`
}

// ComputeKASLROffset implements Eq. (3.1): Delta_KASLR = A_base - A_static.
func ComputeKASLROffset(runtimeBase, staticBase uint64) int64 {
	return int64(runtimeBase) - int64(staticBase)
}

// NormalizePointer implements Eq. (3.2): maps a raw kernel virtual address p
// into a KASLR-independent relative offset (core, module, or anomaly sentinel).
func NormalizePointer(p uint64, layout KernelLayout) NormalizedPointer {
	if p >= layout.BaseAddr && p < layout.EndAddr {
		return NormalizedPointer{
			Scope:  "core",
			Offset: p - layout.BaseAddr,
		}
	}
	for _, mod := range layout.Modules {
		if p >= mod.Base && p < mod.Base+mod.Size {
			return NormalizedPointer{
				Scope:  mod.ID,
				Offset: p - mod.Base,
			}
		}
	}
	return NormalizedPointer{
		Scope:   "ANOMALY",
		Offset:  p,
		Anomaly: true,
	}
}

// HashHandlerPrologue implements Eq. (3.3) assuming amd64 relocation masking.
func HashHandlerPrologue(prologue []byte, altMask []byte, norm NormalizedPointer) []byte {
	return HashHandlerPrologueForArch(prologue, altMask, norm, "amd64")
}

// HashHandlerPrologueForArch implements Eq. (3.3):
// h_code(f_j) = BLAKE3( (B(f_j) & mask_j) || N_entry(f_j) ), applying x86_64 KASLR operand masking only on amd64.
func HashHandlerPrologueForArch(prologue []byte, altMask []byte, norm NormalizedPointer, arch string) []byte {
	return hashPreparedPrologue(applyPrologueMask(prologue, altMask, arch, 0, 0, false), norm)
}

// HashHandlerPrologueWithLayout applies altMask and layout-aware KASLR operand normalization
// identically to HashStructTable -> prepareTablePrologues.
func HashHandlerPrologueWithLayout(prologue []byte, altMask []byte, norm NormalizedPointer, layout KernelLayout) []byte {
	delta, hasDelta := effectiveDeltaKASLR(layout)
	return hashPreparedPrologue(applyPrologueMask(prologue, altMask, layout.Arch, layout.BaseAddr, delta, hasDelta), norm)
}

func effectiveDeltaKASLR(layout KernelLayout) (int64, bool) {
	if layout.BaseAddr == 0 {
		return 0, false
	}
	if layout.StaticBase != 0 {
		return ComputeKASLROffset(layout.BaseAddr, layout.StaticBase), true
	}
	if isX86Arch(layout.Arch) && layout.BaseAddr >= 0xffffffff80000000 {
		return ComputeKASLROffset(layout.BaseAddr, 0xffffffff81000000), true
	}
	return 0, false
}

func isX86Arch(arch string) bool {
	return arch == "" || arch == "amd64" || arch == "x86_64"
}

func applyAltMask(prologue []byte, altMask []byte) []byte {
	masked := make([]byte, len(prologue))
	for i := range prologue {
		m := byte(0xFF)
		if i < len(altMask) {
			m = altMask[i]
		}
		masked[i] = prologue[i] & m
	}
	return masked
}

func applyPrologueMask(prologue []byte, altMask []byte, arch string, baseAddr uint64, delta int64, hasDelta bool) []byte {
	masked := applyAltMask(prologue, altMask)
	if isX86Arch(arch) {
		normalizeKASLRRelocOperands(masked, baseAddr, delta, hasDelta)
	}
	return masked
}

func hashPreparedPrologue(masked []byte, norm NormalizedPointer) []byte {
	h := blake3.New()
	_, _ = h.Write(masked)
	_, _ = h.Write([]byte(norm.Scope))
	var buf [8]byte
	binary.LittleEndian.PutUint64(buf[:], norm.Offset)
	_, _ = h.Write(buf[:])
	return h.Sum(nil)
}

// normalizeKASLRRelocOperands normalizes x86_64 32-bit KASLR-relocated operands inside
// handler prologues (or stitched contiguous code buffers) while preserving instruction opcodes:
//   - mov reg64, sign_ext(imm32): skips small negative constants/errno (-ENOSYS=-38, -EISDIR=-21,
//     i.e. rawImm >= 0xffff0000) and normalizes kernel-image pointers in [baseAddr, baseAddr+512MiB)
//     by subtracting Delta_KASLR when known (or zeroing imm32 when layoutless).
//   - gs:[rip+disp32] percpu loads: normalizes disp32 by adding uint32(delta) when hasDelta is true
//     (since disp32_runtime = disp32_static - uint32(delta) on x86-64 SMP), or zeroes disp32 when layoutless.
// Linear byte-pattern pass for x86-64 KASLR-relocated immediates and per-CPU GS-relative loads.
func normalizeGSDisp32(b []byte, dispOff int, delta int64, hasDelta bool) {
	if dispOff >= len(b) {
		return
	}
	avail := len(b) - dispOff
	if avail > 4 {
		avail = 4
	}
	if !hasDelta {
		for k := 0; k < avail; k++ {
			b[dispOff+k] = 0
		}
		return
	}
	var raw uint32
	for k := 0; k < avail; k++ {
		raw |= uint32(b[dispOff+k]) << (8 * k)
	}
	norm := raw + uint32(delta)
	for k := 0; k < avail; k++ {
		b[dispOff+k] = byte(norm >> (8 * k))
	}
}

func normalizeKASLRRelocOperands(b []byte, baseAddr uint64, delta int64, hasDelta bool) {
	const kernelImageSpan = uint64(0x20000000)
	for i := 0; i+3 < len(b); i++ {
		// mov reg64, sign_ext(imm32) targeting kernel image addresses: 48/49 c7 c0..c7 <imm32>
		if (b[i] == 0x48 || b[i] == 0x49) && b[i+1] == 0xc7 && b[i+2] >= 0xc0 && b[i+2] <= 0xc7 {
			if i+6 >= len(b) {
				for k := i + 3; k < len(b); k++ {
					b[k] = 0
				}
				break
			}
			if (b[i+6] & 0x80) != 0 {
				rawImm := binary.LittleEndian.Uint32(b[i+3 : i+7])
				isSmallNegConst := rawImm >= 0xffff0000
				if !isSmallNegConst {
					if hasDelta {
						signExt := uint64(int64(int32(rawImm)))
						inImage := baseAddr == 0 || (signExt >= baseAddr && signExt < baseAddr+kernelImageSpan)
						if inImage {
							binary.LittleEndian.PutUint32(b[i+3:i+7], rawImm-uint32(delta))
						}
					} else {
						for k := i + 3; k <= i+6; k++ {
							b[k] = 0
						}
					}
				}
				i += 6
				continue
			}
		}
		// mov eax, gs:[rip+disp32] (65 8b 05/0d/... <disp32>)
		if b[i] == 0x65 && b[i+1] == 0x8b && (b[i+2]&0xc7) == 0x05 {
			normalizeGSDisp32(b, i+3, delta, hasDelta)
			i += 6
			continue
		}
		// mov reg64, gs:[rip+disp32] (65 48/4c 8b 05/0d/15/1d/25/2d/35/3d <disp32>)
		if i+4 <= len(b) && b[i] == 0x65 && (b[i+1] == 0x48 || b[i+1] == 0x4c) && b[i+2] == 0x8b && (b[i+3]&0xc7) == 0x05 {
			normalizeGSDisp32(b, i+4, delta, hasDelta)
			i += 7
			continue
		}
	}
}

func prepareTablePrologues(tag string, sorted []KernelTelemetryEvent, layout KernelLayout, altMasks map[string][]byte) [][]byte {
	delta, hasDelta := effectiveDeltaKASLR(layout)
	out := make([][]byte, len(sorted))
	isX86 := isX86Arch(layout.Arch)

	for i := 0; i < len(sorted); {
		ev := sorted[i]
		// Stitch contiguous x64_sys_call chunks (EventType=7, Flags=1, Index>=10) so 7/8-byte
		// KASLR-relocated instructions spanning a 32-byte chunk boundary are normalized seamlessly.
		if isX86 && ev.EventType == 7 && ev.Flags == 1 && ev.Index >= 10 {
			j := i + 1
			for j < len(sorted) &&
				sorted[j].EventType == 7 &&
				sorted[j].Flags == 1 &&
				sorted[j].Index == sorted[j-1].Index+1 {
				j++
			}
			if j-i > 1 {
				const chunkSize = 32
				stitched := make([]byte, (j-i)*chunkSize)
				for k := i; k < j; k++ {
					part := applyAltMask(sorted[k].Prologue[:], altMasks[AltMaskKey(tag, sorted[k].Index)])
					copy(stitched[(k-i)*chunkSize:], part)
				}
				normalizeKASLRRelocOperands(stitched, layout.BaseAddr, delta, hasDelta)
				for k := i; k < j; k++ {
					off := (k - i) * chunkSize
					sliceCopy := make([]byte, chunkSize)
					copy(sliceCopy, stitched[off:off+chunkSize])
					out[k] = sliceCopy
				}
				i = j
				continue
			}
		}
		out[i] = applyPrologueMask(ev.Prologue[:], altMasks[AltMaskKey(tag, ev.Index)], layout.Arch, layout.BaseAddr, delta, hasDelta)
		i++
	}
	return out
}

// HashStructTable implements Eq. (3.4) for fixed-index structural tables:
// H_struct(T_r) = BLAKE3( tag(T_r) || concat_j(EventType || Index || Flags || N(p_{r,j}) || h_code(f_{r,j})) ).
// Note: AuxAddr is intentionally excluded here (for kprobe targets it is normalized exclusively in HashCanonicalHookTable).
func HashStructTable(tag string, entries []KernelTelemetryEvent, layout KernelLayout, altMasks map[string][]byte) ([]byte, []string) {
	sorted := make([]KernelTelemetryEvent, len(entries))
	copy(sorted, entries)
	sort.Slice(sorted, func(i, j int) bool {
		if sorted[i].EventType != sorted[j].EventType {
			return sorted[i].EventType < sorted[j].EventType
		}
		if sorted[i].Index != sorted[j].Index {
			return sorted[i].Index < sorted[j].Index
		}
		if sorted[i].PtrAddr != sorted[j].PtrAddr {
			return sorted[i].PtrAddr < sorted[j].PtrAddr
		}
		return sorted[i].AuxAddr < sorted[j].AuxAddr
	})

	preparedPrologues := prepareTablePrologues(tag, sorted, layout, altMasks)

	h := blake3.New()
	_, _ = h.Write([]byte(tag))

	var reasons []string
	for idx, ev := range sorted {
		norm := NormalizePointer(ev.PtrAddr, layout)
		if norm.Anomaly {
			reasons = append(reasons, fmt.Sprintf("%s[%d]: pointer 0x%x outside _stext.._etext and known modules", tag, ev.Index, ev.PtrAddr))
		}
		codeDigest := hashPreparedPrologue(preparedPrologues[idx], norm)

		var u32Buf [4]byte
		binary.LittleEndian.PutUint32(u32Buf[:], ev.EventType)
		_, _ = h.Write(u32Buf[:])
		binary.LittleEndian.PutUint32(u32Buf[:], ev.Index)
		_, _ = h.Write(u32Buf[:])
		binary.LittleEndian.PutUint32(u32Buf[:], ev.Flags)
		_, _ = h.Write(u32Buf[:])
		_, _ = h.Write([]byte(norm.Scope))

		var offBuf [8]byte
		binary.LittleEndian.PutUint64(offBuf[:], norm.Offset)
		_, _ = h.Write(offBuf[:])

		_, _ = h.Write(codeDigest)
	}
	return h.Sum(nil), reasons
}

type canonicalHookEntry struct {
	kindByte   byte // 0 = ftrace (Index < 1000), 1 = kprobe (Index >= 1000)
	eventType  uint32
	flags      uint32
	normPtr    NormalizedPointer
	hasAux     bool
	normAux    NormalizedPointer
	codeDigest []byte
}

// HashCanonicalHookTable канонічно гешує ftrace_ops_list (Index < 1000) та kprobe_table (Index >= 1000)
// без прив'язки до позиційного індексу чи KASLR-залежного номера хеш-бакета kprobe_table.
func HashCanonicalHookTable(
	tag string,
	entries []KernelTelemetryEvent,
	layout KernelLayout,
) ([]byte, []string) {
	delta, hasDelta := effectiveDeltaKASLR(layout)
	var reasons []string
	items := make([]canonicalHookEntry, 0, len(entries))

	for _, ev := range entries {
		isKprobe := ev.Index >= 1000
		kindByte := byte(0)
		kindName := "ftrace"
		if isKprobe {
			kindByte = 1
			kindName = "kprobe"
		}

		normPtr := NormalizePointer(ev.PtrAddr, layout)
		if normPtr.Anomaly {
			reasons = append(reasons, fmt.Sprintf("%s[%s]: pointer 0x%x outside _stext.._etext and known modules", tag, kindName, ev.PtrAddr))
		}

		var normAux NormalizedPointer
		hasAux := false
		if isKprobe && ev.AuxAddr != 0 {
			normAux = NormalizePointer(ev.AuxAddr, layout)
			hasAux = true
			if normAux.Anomaly {
				reasons = append(reasons, fmt.Sprintf("%s[kprobe]: kprobe target 0x%x outside _stext.._etext and known modules", tag, ev.AuxAddr))
			}
		}

		masked := applyPrologueMask(ev.Prologue[:], nil, layout.Arch, layout.BaseAddr, delta, hasDelta)
		codeDigest := hashPreparedPrologue(masked, normPtr)

		items = append(items, canonicalHookEntry{
			kindByte:   kindByte,
			eventType:  ev.EventType,
			flags:      ev.Flags,
			normPtr:    normPtr,
			hasAux:     hasAux,
			normAux:    normAux,
			codeDigest: codeDigest,
		})
	}

	sort.Slice(items, func(i, j int) bool {
		a, b := items[i], items[j]
		if a.kindByte != b.kindByte {
			return a.kindByte < b.kindByte
		}
		if a.eventType != b.eventType {
			return a.eventType < b.eventType
		}
		if a.flags != b.flags {
			return a.flags < b.flags
		}
		if a.normPtr.Scope != b.normPtr.Scope {
			return a.normPtr.Scope < b.normPtr.Scope
		}
		if a.normPtr.Offset != b.normPtr.Offset {
			return a.normPtr.Offset < b.normPtr.Offset
		}
		if a.hasAux != b.hasAux {
			return !a.hasAux && b.hasAux
		}
		if a.normAux.Scope != b.normAux.Scope {
			return a.normAux.Scope < b.normAux.Scope
		}
		if a.normAux.Offset != b.normAux.Offset {
			return a.normAux.Offset < b.normAux.Offset
		}
		return bytes.Compare(a.codeDigest, b.codeDigest) < 0
	})

	h := blake3.New()
	_, _ = h.Write([]byte(tag))

	var u32Buf [4]byte
	var offBuf [8]byte
	for _, it := range items {
		_, _ = h.Write([]byte{it.kindByte})
		binary.LittleEndian.PutUint32(u32Buf[:], it.eventType)
		_, _ = h.Write(u32Buf[:])
		binary.LittleEndian.PutUint32(u32Buf[:], it.flags)
		_, _ = h.Write(u32Buf[:])

		_, _ = h.Write([]byte(it.normPtr.Scope))
		_, _ = h.Write([]byte{0x00})
		binary.LittleEndian.PutUint64(offBuf[:], it.normPtr.Offset)
		_, _ = h.Write(offBuf[:])

		if it.hasAux {
			_, _ = h.Write([]byte{0x01})
			_, _ = h.Write([]byte(it.normAux.Scope))
			_, _ = h.Write([]byte{0x00})
			binary.LittleEndian.PutUint64(offBuf[:], it.normAux.Offset)
			_, _ = h.Write(offBuf[:])
		} else {
			_, _ = h.Write([]byte{0x00})
		}

		_, _ = h.Write(it.codeDigest)
	}

	return h.Sum(nil), reasons
}

// ComputeCohortIDFromMeta derives the canonical CohortID from verified kernel metadata
// and an explicitly approved slice of whitelisted module names.
func ComputeCohortIDFromMeta(elfBuildID, arch, nodePool string, whitelistedMods []string) string {
	seen := make(map[string]struct{}, len(whitelistedMods))
	wl := make([]string, 0, len(whitelistedMods))
	for _, m := range whitelistedMods {
		if m == "" {
			continue
		}
		if _, ok := seen[m]; ok {
			continue
		}
		seen[m] = struct{}{}
		wl = append(wl, m)
	}
	sort.Strings(wl)
	raw := fmt.Sprintf("%s|%s|%s|%s", elfBuildID, arch, nodePool, strings.Join(wl, ","))
	sum := sha256.Sum256([]byte(raw))
	return fmt.Sprintf("cohort-%x", sum[:6])
}

// ComputeCohortID delegates to ComputeCohortIDFromMeta using layout.Modules verified against layout.Whitelist.
func ComputeCohortID(layout KernelLayout) string {
	var wl []string
	for _, m := range layout.Modules {
		if IsModuleWhitelisted(m, layout) {
			wl = append(wl, m.ID)
		}
	}
	return ComputeCohortIDFromMeta(layout.ELFBuildID, layout.Arch, layout.NodePool, wl)
}

// BuildFingerprint aggregates raw kernel telemetry events into a normalized F_i(t).
func BuildFingerprint(layout KernelLayout, events []KernelTelemetryEvent, dynMetrics []float64, tsMs uint64) Fingerprint {
	var syscallEvents, modEvents, loadEvents, modAreaEvents, ftraceEvents, vfsEvents, lsmEvents, textEvents, idtEvents []KernelTelemetryEvent
	var reasons []string
	var modScanEndNs uint64

	for _, ev := range events {
		switch ev.EventType {
		case 1:
			syscallEvents = append(syscallEvents, ev)
		case 2:
			modEvents = append(modEvents, ev)
		case 3:
			ftraceEvents = append(ftraceEvents, ev)
		case 4:
			vfsEvents = append(vfsEvents, ev)
		case 5:
			lsmEvents = append(lsmEvents, ev)
		case 6: // EVT_BPF_AUDIT is tracked in EDyn via telemetry_counters rather than static HText
			continue
		case 7: // EVT_CORE_TEXT immutable .text kernel anchors and x64_sys_call chunks
			textEvents = append(textEvents, ev)
		case 8: // EVT_IDT_ENTRY interrupt descriptor table vectors
			idtEvents = append(idtEvents, ev)
		case 9: // EVT_MODULE_LOAD async module load tracepoint/LSM audit events (ptr_addr is intentionally 0)
			loadEvents = append(loadEvents, ev)
		case 10: // EVT_SNAPSHOT_END carries scan_modules_plane completion monotonic timestamp in AuxAddr
			if ev.AuxAddr > modScanEndNs {
				modScanEndNs = ev.AuxAddr
			}
			continue
		case 11: // EVT_MODULE_AREA carries mod_tree entries for preloaded hidden LKM detection
			modAreaEvents = append(modAreaEvents, ev)
			continue
		default:
			textEvents = append(textEvents, ev)
		}
	}

	masks := layout.AltMasks
	if masks == nil {
		masks = map[string][]byte{}
	}
	hText, rText := HashStructTable("core_text", textEvents, layout, masks)
	dSys, rSys := HashStructTable("sys_call_table", syscallEvents, layout, masks)
	dMod, rMod := HashNamedModuleTable("modules_list", modEvents, layout)
	dMod, rDKOM := detectHiddenLoadedModules(dMod, modEvents, loadEvents, modScanEndNs)
	dMod, rArea := detectHiddenModTreeModules(dMod, modEvents, modAreaEvents, loadEvents, modScanEndNs)
	dIdt, rIdt := HashStructTable("idt_table", idtEvents, layout, masks)
	dTables := foldDigestPair(foldDigestPair(dSys, dMod), dIdt)
	pVfs, rVfs := HashStructTable("vfs_file_ops", vfsEvents, layout, masks)
	pLsmOnly, rLsm := HashStructTable("security_hook_heads", lsmEvents, layout, masks)
	pFtrace, rFtrace := HashCanonicalHookTable("ftrace_kprobe_hooks", ftraceEvents, layout)
	pLsm := foldDigestPair(pLsmOnly, pFtrace)

	reasons = append(reasons, rText...)
	reasons = append(reasons, rSys...)
	reasons = append(reasons, rMod...)
	reasons = append(reasons, rDKOM...)
	reasons = append(reasons, rArea...)
	reasons = append(reasons, rIdt...)
	reasons = append(reasons, rVfs...)
	reasons = append(reasons, rLsm...)
	reasons = append(reasons, rFtrace...)

	wlModules := make([]string, 0, len(layout.Modules))
	wlSrcVersions := make(map[string]string)
	for _, m := range layout.Modules {
		if IsModuleWhitelisted(m, layout) {
			wlModules = append(wlModules, m.ID)
			if m.SrcVersion != "" {
				wlSrcVersions[m.ID] = m.SrcVersion
			}
		}
	}
	sort.Strings(wlModules)
	if len(wlSrcVersions) == 0 {
		wlSrcVersions = nil
	}

	return Fingerprint{
		NodeName:                           layout.NodeName,
		CohortID:                           ComputeCohortID(layout),
		ELFBuildID:                         layout.ELFBuildID,
		KernelVer:                          layout.KernelVer,
		Arch:                               layout.Arch,
		NodePool:                           layout.NodePool,
		LoadedWhitelistedModules:           wlModules,
		LoadedWhitelistedModuleSrcVersions: wlSrcVersions,
		HText:                    [][]byte{hText},
		DTables:                  [][]byte{dTables},
		PVFS:                     [][]byte{pVfs, pLsm},
		EDyn:                     dynMetrics,
		TimestampMs:              tsMs,
		AnomalyReasons:           reasons,
	}
}

func foldDigestPair(a, b []byte) []byte {
	h := blake3.New()
	_, _ = h.Write(a)
	_, _ = h.Write(b)
	return h.Sum(nil)
}

// HashNamedModuleTable canonicalizes linked-list module entries by Name rather than boot load index
// so independent worker nodes loading kernel modules in different parallel orders share one digest.
// Note: raw MOD_TEXT prologues contain inter-segment KASLR-dependent rel32 calls into _stext and vary per VM,
// so module identity and normalized base/range are hashed while core .text inline patches are checked via HText.
func HashNamedModuleTable(tag string, entries []KernelTelemetryEvent, layout KernelLayout) ([]byte, []string) {
	sorted := make([]KernelTelemetryEvent, len(entries))
	copy(sorted, entries)
	sort.Slice(sorted, func(i, j int) bool {
		if sorted[i].Name != sorted[j].Name {
			return sorted[i].Name < sorted[j].Name
		}
		return sorted[i].Index < sorted[j].Index
	})

	byID := make(map[string]ModuleRange, len(layout.Modules))
	for _, mod := range layout.Modules {
		byID[mod.ID] = mod
	}

	h := blake3.New()
	_, _ = h.Write([]byte(tag))

	var reasons []string
	for _, ev := range sorted {
		var norm NormalizedPointer
		signedByte := byte(1)
		inSysfsByte := byte(1)
		srcMismatch := false
		mod, hasMod := byID[ev.Name]
		if hasMod {
			if !mod.InSysfs {
				inSysfsByte = 0
				reasons = append(reasons, fmt.Sprintf("%s[%s]: module absent from /sys/module (sysfs DKOM)", tag, ev.Name))
			}
			if !mod.Signed {
				signedByte = 0
				reasons = append(reasons, fmt.Sprintf("%s[%s]: unsigned out-of-tree kernel module (taint 'E')", tag, ev.Name))
			} else if expected, pinned := layout.WhitelistSrcVersion[ev.Name]; pinned && expected != "" && !strings.EqualFold(mod.SrcVersion, expected) {
				srcMismatch = true
				reasons = append(reasons, fmt.Sprintf("%s[%s]: whitelisted module srcversion mismatch (got %q, want %q)", tag, ev.Name, mod.SrcVersion, expected))
			}
			if ev.PtrAddr >= mod.Base && ev.PtrAddr < mod.Base+mod.Size {
				norm = NormalizedPointer{Scope: mod.ID, Offset: ev.PtrAddr - mod.Base}
			} else {
				norm = NormalizePointer(ev.PtrAddr, layout)
			}
		} else {
			norm = NormalizePointer(ev.PtrAddr, layout)
		}
		if norm.Anomaly {
			reasons = append(reasons, fmt.Sprintf("%s[%s]: pointer 0x%x outside _stext.._etext and known modules", tag, ev.Name, ev.PtrAddr))
		}
		if layout.AllowSignedAutoload && hasMod && mod.Signed && mod.InSysfs && !norm.Anomaly && !srcMismatch {
			continue
		}
		_, _ = h.Write([]byte(ev.Name))
		_, _ = h.Write([]byte{0, signedByte, inSysfsByte})
		_, _ = h.Write([]byte(norm.Scope))
		var offBuf [8]byte
		binary.LittleEndian.PutUint64(offBuf[:], norm.Offset)
		_, _ = h.Write(offBuf[:])
	}
	return h.Sum(nil), reasons
}

func detectHiddenLoadedModules(dMod []byte, modEvents, loadEvents []KernelTelemetryEvent, modScanEndNs uint64) ([]byte, []string) {
	if len(loadEvents) == 0 {
		return dMod, nil
	}
	active := make(map[string]struct{}, len(modEvents))
	for _, ev := range modEvents {
		if ev.Name != "" {
			active[ev.Name] = struct{}{}
		}
	}
	ordered := make([]KernelTelemetryEvent, len(loadEvents))
	copy(ordered, loadEvents)
	sort.SliceStable(ordered, func(i, j int) bool {
		return ordered[i].TimestampNs < ordered[j].TimestampNs
	})
	finalState := make(map[string]uint32)
	for _, ev := range ordered {
		if ev.Name == "" {
			continue
		}
		// Ignore async module transitions emitted after scan_modules_plane finished;
		// they remain in observedLoads for the triggered follow-up snapshot.
		if modScanEndNs > 0 && ev.TimestampNs > modScanEndNs {
			continue
		}
		if ev.Flags == 1 || ev.Flags == 4 {
			finalState[ev.Name] = ev.Flags
		}
	}
	var reasons []string
	var hidden []string
	for name, state := range finalState {
		if state != 1 {
			continue
		}
		if _, ok := active[name]; ok {
			continue
		}
		hidden = append(hidden, name)
	}
	if len(hidden) == 0 {
		return dMod, nil
	}
	sort.Strings(hidden)
	h := blake3.New()
	_, _ = h.Write(dMod)
	for _, name := range hidden {
		reasons = append(reasons, fmt.Sprintf("modules_list[%s]: DKOM hidden module load absent from active module list", name))
		_, _ = h.Write([]byte("dkom:"))
		_, _ = h.Write([]byte(name))
		_, _ = h.Write([]byte{0})
	}
	return h.Sum(nil), reasons
}

// detectHiddenModTreeModules cross-checks EVT_MODULE_AREA (mod_tree) entries against active
// EVT_MODULE_META (modules list) entries to catch preloaded DKOM-hidden LKMs.
// Legitimate modprobe loads occurring between scan_modules_plane and scan_mod_tree_plane
// (TimestampNs > modScanEndNs) are deferred to the next snapshot unless the module name
// already exists in activeByName (name-spoofing DKOM).
func detectHiddenModTreeModules(
	dMod []byte,
	modEvents []KernelTelemetryEvent,
	modAreaEvents []KernelTelemetryEvent,
	loadEvents []KernelTelemetryEvent,
	modScanEndNs uint64,
) ([]byte, []string) {
	if len(modAreaEvents) == 0 {
		return dMod, nil
	}
	activeByPtr := make(map[uint64]struct{}, len(modEvents))
	activeByName := make(map[string]struct{}, len(modEvents))
	for _, ev := range modEvents {
		if ev.AuxAddr != 0 {
			activeByPtr[ev.AuxAddr] = struct{}{}
		}
		if ev.Name != "" {
			activeByName[ev.Name] = struct{}{}
		}
	}

	var lateLoaded map[string]struct{}
	if modScanEndNs > 0 && len(loadEvents) > 0 {
		lateLoaded = make(map[string]struct{})
		for _, ev := range loadEvents {
			if ev.Name != "" && ev.Flags == 1 && ev.TimestampNs > modScanEndNs {
				lateLoaded[ev.Name] = struct{}{}
			}
		}
	}

	hasActivePtrs := len(activeByPtr) > 0
	seenPtr := make(map[uint64]struct{}, len(modAreaEvents))
	var hidden []string
	var hiddenAddrs []uint64
	for _, ev := range modAreaEvents {
		if ev.AuxAddr == 0 {
			continue
		}
		if _, dup := seenPtr[ev.AuxAddr]; dup {
			continue
		}
		seenPtr[ev.AuxAddr] = struct{}{}
		if hasActivePtrs {
			if _, ok := activeByPtr[ev.AuxAddr]; ok {
				continue
			}
		} else if ev.Name != "" {
			// Fallback for synthetic tests without AuxAddr populated on EVT_MODULE_META.
			if _, ok := activeByName[ev.Name]; ok {
				continue
			}
		}
		if ev.Name != "" {
			if _, isLate := lateLoaded[ev.Name]; isLate {
				if _, inActiveByName := activeByName[ev.Name]; !inActiveByName {
					continue
				}
			}
		}
		label := ev.Name
		if label == "" {
			label = fmt.Sprintf("0x%x", ev.AuxAddr)
		}
		hidden = append(hidden, label)
		hiddenAddrs = append(hiddenAddrs, ev.AuxAddr)
	}
	if len(hidden) == 0 {
		return dMod, nil
	}

	type hiddenEntry struct {
		label string
		addr  uint64
	}
	entries := make([]hiddenEntry, len(hidden))
	for i := range hidden {
		entries[i] = hiddenEntry{label: hidden[i], addr: hiddenAddrs[i]}
	}
	sort.Slice(entries, func(i, j int) bool {
		if entries[i].label != entries[j].label {
			return entries[i].label < entries[j].label
		}
		return entries[i].addr < entries[j].addr
	})

	var reasons []string
	h := blake3.New()
	_, _ = h.Write(dMod)
	for _, item := range entries {
		reasons = append(reasons, fmt.Sprintf("modules_list[%s]: hidden module in mod_tree (0x%x) absent from active module list (preloaded DKOM)", item.label, item.addr))
		_, _ = h.Write([]byte("mod_tree_dkom:"))
		_, _ = h.Write([]byte(item.label))
		_, _ = h.Write([]byte{0})
	}
	return h.Sum(nil), reasons
}
