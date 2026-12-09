// Package ebpfcollector implements live Linux kernel eBPF ring-buffer telemetry
// collection, /proc/kallsyms & /proc/modules resolution, and /sys/kernel/notes parsing.
package ebpfcollector

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"

	"github.com/melancholiakh/kintegrity/internal/fingerprint"
)

// Anchor map keys matching enum anchor_key in software/bpf/kintegrity.bpf.c.
const (
	AnchorStext       uint32 = 0
	AnchorSyscallTbl  uint32 = 1
	AnchorModulesHead uint32 = 2
	AnchorFtraceList  uint32 = 3
	AnchorVFSOps      uint32 = 4
	AnchorLSMHeads    uint32 = 5
	AnchorIDTTable    uint32 = 6
	AnchorKprobeTbl   uint32 = 7
	AnchorX64Syscall       uint32 = 8
	AnchorSyscallCnt       uint32 = 9
	AnchorCoreText0        uint32 = 10
	AnchorX64SyscallChunks uint32 = 18
	AnchorModTree          uint32 = 19
)

// CoreTextAnchorCount is the fixed count of immutable core .text anchors populated in kernel_anchors.
const CoreTextAnchorCount = 8

// TelemetryEventSize matches the base 136-byte struct kernel_telemetry_event prefix;
// TelemetryEventWithGenSize includes the trailing snapshot_gen and reserved padding fields (144 bytes).
const (
	TelemetryEventSize        = 136
	TelemetryEventWithGenSize = 144
)

// KernelAnchors holds resolved runtime virtual addresses from /proc/kallsyms.
type KernelAnchors struct {
	Stext         uint64
	Etext         uint64
	SyscallTable  uint64
	SyscallCount  uint64
	ModulesHead   uint64
	FtraceOpsList uint64
	ProcRootOps   uint64
	SecurityHooks uint64
	IDTTable      uint64
	KprobeTable      uint64
	X64Syscall       uint64
	X64SyscallChunks uint64
	ModTree          uint64
	CoreText         [CoreTextAnchorCount]uint64
}

// Config configures the live Linux eBPF collector.
type Config struct {
	BPFObjectPath       string
	NodeName            string
	NodePool            string
	Arch                string
	StaticBase          uint64
	Whitelist           map[string]struct{}
	WhitelistSrcVersion map[string]string
	AltMasks            map[string][]byte
	AllowSignedAutoload bool
	DisableAsyncTrigger bool // Для абляції (quorum-only без тригера EVT_MODULE_LOAD)
}

// DecodeTelemetryEvent decodes a raw 136-byte ringbuf sample emitted by kintegrity.bpf.c.
func DecodeTelemetryEvent(raw []byte) (fingerprint.KernelTelemetryEvent, error) {
	if len(raw) < TelemetryEventSize {
		return fingerprint.KernelTelemetryEvent{}, fmt.Errorf("short ringbuf sample: got %d bytes, want >= %d", len(raw), TelemetryEventSize)
	}
	var ev fingerprint.KernelTelemetryEvent
	ev.TimestampNs = binary.LittleEndian.Uint64(raw[0:8])
	ev.EventType = binary.LittleEndian.Uint32(raw[8:12])
	ev.Index = binary.LittleEndian.Uint32(raw[12:16])
	ev.PtrAddr = binary.LittleEndian.Uint64(raw[16:24])
	ev.AuxAddr = binary.LittleEndian.Uint64(raw[24:32])
	ev.Flags = binary.LittleEndian.Uint32(raw[32:36])
	ev.PID = binary.LittleEndian.Uint32(raw[36:40])

	nameBytes := raw[40:104]
	if idx := bytes.IndexByte(nameBytes, 0); idx >= 0 {
		ev.Name = string(nameBytes[:idx])
	} else {
		ev.Name = string(nameBytes)
	}
	copy(ev.Prologue[:], raw[104:136])
	if len(raw) >= 140 {
		ev.SnapshotGen = binary.LittleEndian.Uint32(raw[136:140])
	}
	return ev, nil
}

// ParseKallsyms extracts kernel anchor addresses needed to strip KASLR and drive eBPF scans.
func ParseKallsyms(r io.Reader) (KernelAnchors, error) {
	var anchors KernelAnchors
	var vmlinuxAddrs []uint64
	scanner := bufio.NewScanner(r)
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) < 3 {
			continue
		}
		addr, err := strconv.ParseUint(fields[0], 16, 64)
		if err != nil || addr == 0 {
			continue
		}
		if len(fields) == 3 {
			vmlinuxAddrs = append(vmlinuxAddrs, addr)
		}
		sym := fields[2]
		switch sym {
		case "_stext":
			if anchors.Stext == 0 {
				anchors.Stext = addr
			}
		case "_etext":
			if anchors.Etext == 0 {
				anchors.Etext = addr
			}
		case "sys_call_table", "x64_sys_call_table":
			if anchors.SyscallTable == 0 || sym == "sys_call_table" {
				anchors.SyscallTable = addr
			}
		case "modules":
			if anchors.ModulesHead == 0 {
				anchors.ModulesHead = addr
			}
		case "mod_tree":
			if anchors.ModTree == 0 {
				anchors.ModTree = addr
			}
		case "ftrace_ops_list":
			if anchors.FtraceOpsList == 0 {
				anchors.FtraceOpsList = addr
			}
		case "proc_root_operations":
			if anchors.ProcRootOps == 0 {
				anchors.ProcRootOps = addr
			}
		case "security_hook_heads":
			if anchors.SecurityHooks == 0 {
				anchors.SecurityHooks = addr
			}
		case "idt_table":
			if anchors.IDTTable == 0 {
				anchors.IDTTable = addr
			}
		case "kprobe_table":
			if anchors.KprobeTable == 0 {
				anchors.KprobeTable = addr
			}
		case "x64_sys_call":
			if anchors.X64Syscall == 0 {
				anchors.X64Syscall = addr
			}
		case "commit_creds":
			if anchors.CoreText[0] == 0 {
				anchors.CoreText[0] = addr
			}
		case "kallsyms_lookup_name":
			if anchors.CoreText[1] == 0 {
				anchors.CoreText[1] = addr
			}
		case "ftrace_modify_all_code":
			if anchors.CoreText[2] == 0 {
				anchors.CoreText[2] = addr
			}
		case "vfs_open":
			if anchors.CoreText[3] == 0 {
				anchors.CoreText[3] = addr
			}
		case "vfs_read":
			if anchors.CoreText[4] == 0 {
				anchors.CoreText[4] = addr
			}
		case "vfs_write":
			if anchors.CoreText[5] == 0 {
				anchors.CoreText[5] = addr
			}
		case "security_bprm_check":
			if anchors.CoreText[6] == 0 {
				anchors.CoreText[6] = addr
			}
		case "do_syscall_64":
			if anchors.CoreText[7] == 0 {
				anchors.CoreText[7] = addr
			}
		}
	}
	if err := scanner.Err(); err != nil {
		return KernelAnchors{}, err
	}
	if anchors.Stext == 0 || anchors.Etext == 0 {
		return KernelAnchors{}, errors.New("failed to resolve _stext/_etext from /proc/kallsyms (ensure CAP_SYSLOG or kptr_restrict < 2)")
	}
	anchors.SyscallCount = 384
	if anchors.SyscallTable != 0 {
		var nextSym uint64
		for _, a := range vmlinuxAddrs {
			if a > anchors.SyscallTable && (nextSym == 0 || a < nextSym) {
				nextSym = a
			}
		}
		if nextSym > anchors.SyscallTable {
			slots := (nextSym - anchors.SyscallTable) / 8
			if slots >= 320 && slots <= 512 {
				anchors.SyscallCount = slots
			}
		}
	}
	anchors.X64SyscallChunks = 384
	if anchors.X64Syscall != 0 {
		var nextSym uint64
		for _, a := range vmlinuxAddrs {
			if a > anchors.X64Syscall && (nextSym == 0 || a < nextSym) {
				nextSym = a
			}
		}
		if nextSym > anchors.X64Syscall {
			chunks := (nextSym - anchors.X64Syscall + 31) / 32
			if chunks >= 1 && chunks <= 384 {
				anchors.X64SyscallChunks = chunks
			}
		}
	}
	return anchors, nil
}

// ResolveStaticBase returns the canonical link-time kernel base address A_static.
// On amd64/x86_64, when cfgStaticBase is unset, it uses Linux's default 0xffffffff81000000
// rather than anchors.Stext so Delta_KASLR = A_base - A_static remains non-zero.
func ResolveStaticBase(arch string, cfgStaticBase, runtimeStext uint64) uint64 {
	if cfgStaticBase != 0 {
		return cfgStaticBase
	}
	if arch == "" || arch == "amd64" || arch == "x86_64" {
		return 0xffffffff81000000
	}
	return runtimeStext
}

// BuildKernelLayout constructs a KASLR-aware KernelLayout from live anchors and config.
func BuildKernelLayout(cfg Config, anchors KernelAnchors, buildID, kernelVer, arch string, modules []fingerprint.ModuleRange) fingerprint.KernelLayout {
	return fingerprint.KernelLayout{
		BaseAddr:            anchors.Stext,
		EndAddr:             anchors.Etext,
		StaticBase:          ResolveStaticBase(arch, cfg.StaticBase, anchors.Stext),
		ELFBuildID:          buildID,
		KernelVer:           kernelVer,
		NodePool:            cfg.NodePool,
		NodeName:            cfg.NodeName,
		Arch:                arch,
		Modules:             modules,
		Whitelist:           cfg.Whitelist,
		WhitelistSrcVersion: cfg.WhitelistSrcVersion,
		AltMasks:            cfg.AltMasks,
		AllowSignedAutoload: cfg.AllowSignedAutoload,
	}
}

// ApplyModuleTextBounds replaces aggregate /proc/modules sizes (which span disjoint core/data sections
// on Linux >= 6.4) with exact MOD_TEXT [base, size) bounds captured by scan_modules_plane.
func ApplyModuleTextBounds(modules []fingerprint.ModuleRange, events []fingerprint.KernelTelemetryEvent) []fingerprint.ModuleRange {
	type textSpan struct {
		base uint64
		size uint64
	}
	exact := make(map[string]textSpan, len(modules))
	for _, ev := range events {
		if ev.EventType == 2 && ev.Name != "" && ev.PtrAddr != 0 && ev.PID > 0 {
			exact[ev.Name] = textSpan{base: ev.PtrAddr, size: uint64(ev.PID)}
		}
	}
	out := make([]fingerprint.ModuleRange, len(modules))
	copy(out, modules)
	for i := range out {
		if sp, ok := exact[out[i].ID]; ok {
			out[i].Base = sp.base
			out[i].Size = sp.size
		}
	}
	return out
}

// ParseProcModules parses /proc/modules lines into ModuleRange descriptors.
func ParseProcModules(r io.Reader, taintMap map[string]string) ([]fingerprint.ModuleRange, error) {
	return ParseProcModulesWithSysfs(r, taintMap, nil)
}

// ParseProcModulesWithSysfs parses /proc/modules lines and checks presence in /sys/module.
func ParseProcModulesWithSysfs(r io.Reader, taintMap map[string]string, sysfsSet map[string]struct{}) ([]fingerprint.ModuleRange, error) {
	return ParseProcModulesWithSysfsAndSrcVersion(r, taintMap, nil, sysfsSet)
}

// ParseProcModulesWithSysfsAndSrcVersion parses /proc/modules lines, checks /sys/module presence,
// and attaches module srcversion hashes when available.
func ParseProcModulesWithSysfsAndSrcVersion(r io.Reader, taintMap, srcVersionMap map[string]string, sysfsSet map[string]struct{}) ([]fingerprint.ModuleRange, error) {
	var modules []fingerprint.ModuleRange
	scanner := bufio.NewScanner(r)
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) < 6 {
			continue
		}
		name := fields[0]
		size, err := strconv.ParseUint(fields[1], 10, 64)
		if err != nil {
			continue
		}
		addrStr := strings.TrimPrefix(fields[5], "0x")
		base, err := strconv.ParseUint(addrStr, 16, 64)
		if err != nil {
			base = 0
		}
		taint := ""
		if len(fields) >= 7 {
			taint = strings.Trim(fields[6], "()")
		}
		if taintMap != nil && taintMap[name] != "" {
			taint = taintMap[name]
		}
		// Module is treated as unsigned if taint flags include 'E' (unsigned).
		signed := !strings.ContainsRune(taint, 'E')
		inSysfs := true
		if sysfsSet != nil {
			_, inSysfs = sysfsSet[name]
		}
		srcVer := ""
		if srcVersionMap != nil {
			srcVer = srcVersionMap[name]
		}
		modules = append(modules, fingerprint.ModuleRange{
			ID:         name,
			Base:       base,
			Size:       size,
			Signed:     signed,
			InSysfs:    inSysfs,
			SrcVersion: srcVer,
		})
	}
	return modules, scanner.Err()
}

// ParseELFBuildIDNote extracts NT_GNU_BUILD_ID (type=3, name="GNU") from /sys/kernel/notes.
func ParseELFBuildIDNote(raw []byte) (string, error) {
	off := 0
	for off+12 <= len(raw) {
		nameSz := int(binary.LittleEndian.Uint32(raw[off : off+4]))
		descSz := int(binary.LittleEndian.Uint32(raw[off+4 : off+8]))
		noteType := binary.LittleEndian.Uint32(raw[off+8 : off+12])
		off += 12

		alignedName := (nameSz + 3) &^ 3
		alignedDesc := (descSz + 3) &^ 3
		if off+alignedName+alignedDesc > len(raw) {
			break
		}
		name := strings.TrimRight(string(raw[off:off+nameSz]), "\x00")
		descStart := off + alignedName
		if name == "GNU" && noteType == 3 && descSz > 0 {
			return hex.EncodeToString(raw[descStart : descStart+descSz]), nil
		}
		off = descStart + alignedDesc
	}
	return "", errors.New("NT_GNU_BUILD_ID not found in ELF notes")
}

// ProcStatSample holds cumulative CPU jiffies and context switch counts from /proc/stat.
type ProcStatSample struct {
	TotalJiffies uint64
	IdleJiffies  uint64
	ContextSw    uint64
}

// ParseProcStat parses /proc/stat CPU busy ratios and context switch counters.
func ParseProcStat(r io.Reader) (ProcStatSample, error) {
	var out ProcStatSample
	scanner := bufio.NewScanner(r)
	for scanner.Scan() {
		line := scanner.Text()
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		if fields[0] == "cpu" && len(fields) >= 5 {
			for i := 1; i < len(fields); i++ {
				val, err := strconv.ParseUint(fields[i], 10, 64)
				if err != nil {
					continue
				}
				out.TotalJiffies += val
				if i == 4 || i == 5 { // idle + iowait
					out.IdleJiffies += val
				}
			}
		} else if fields[0] == "ctxt" && len(fields) >= 2 {
			val, err := strconv.ParseUint(fields[1], 10, 64)
			if err == nil {
				out.ContextSw = val
			}
		}
	}
	if err := scanner.Err(); err != nil {
		return ProcStatSample{}, err
	}
	if out.TotalJiffies == 0 {
		return ProcStatSample{}, errors.New("missing aggregate cpu line in /proc/stat")
	}
	return out, nil
}
