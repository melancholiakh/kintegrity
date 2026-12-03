//go:build !linux

package ebpfcollector

import (
	"context"
	"fmt"
	"runtime"

	"github.com/melancholiakh/kintegrity/internal/fingerprint"
)

// LinuxCollector cannot attach eBPF programs outside a Linux kernel host.
type LinuxCollector struct{}

// NewLinuxCollector refuses to run without a real Linux kernel + eBPF/BTF subsystem.
func NewLinuxCollector(_ Config) (*LinuxCollector, error) {
	return nil, fmt.Errorf("kintegrity-agent requires Linux with eBPF/BTF (/sys/kernel/btf/vmlinux), current OS=%s", runtime.GOOS)
}

// Layout returns an empty layout on unsupported operating systems.
func (c *LinuxCollector) Layout() fingerprint.KernelLayout {
	return fingerprint.KernelLayout{}
}

// TriggerCh returns nil on non-Linux hosts where asynchronous eBPF events are unavailable.
func (c *LinuxCollector) TriggerCh() <-chan struct{} {
	return nil
}

// PollSnapshot returns an explicit platform error on non-Linux hosts.
func (c *LinuxCollector) PollSnapshot(_ context.Context) ([]fingerprint.KernelTelemetryEvent, []float64, error) {
	return nil, nil, fmt.Errorf("eBPF ringbuf telemetry unsupported on OS=%s", runtime.GOOS)
}

// Close satisfies io.Closer cleanly.
func (c *LinuxCollector) Close() error {
	return nil
}
