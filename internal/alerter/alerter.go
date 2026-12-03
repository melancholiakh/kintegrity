// Package alerter deduplicates verified anomalies, updates Prometheus metrics,
// and emits structured SIEM JSON events and Kubernetes Events.
package alerter

import (
	"encoding/json"
	"fmt"
	"math"
	"sync"
	"time"

	"github.com/melancholiakh/kintegrity/internal/verifier"
)

// SIEMAlert is the structured security event exported to SIEM / Webhook / stdout.
type SIEMAlert struct {
	Timestamp           string   `json:"timestamp"`
	Severity            string   `json:"severity"`
	Component           string   `json:"component"`
	Node                string   `json:"node"`
	Cohort              string   `json:"cohort"`
	Deviation           float64  `json:"delta_i"`
	QuorumRatio         float64  `json:"quorum_q"`
	Status              string   `json:"status"`
	Reason              string   `json:"reason"`
	AnomalousComponents []string `json:"anomalous_components,omitempty"`
}

// Alerter enforces suppression windows to avoid alert storms.
type Alerter struct {
	mu                sync.Mutex
	suppressionWindow time.Duration
	lastAlerted       map[string]time.Time
	sink              func(SIEMAlert)
}

// NewAlerter constructs an Alerter with the specified suppression interval.
func NewAlerter(window time.Duration, sink func(SIEMAlert)) *Alerter {
	return &Alerter{
		suppressionWindow: window,
		lastAlerted:       make(map[string]time.Time),
		sink:              sink,
	}
}

// Dispatch processes a ComparisonResult and emits an alert if not suppressed.
func (a *Alerter) Dispatch(res verifier.ComparisonResult, now time.Time) bool {
	if res.Status == verifier.StatusOK && res.IntegrityValid {
		return false
	}

	key := fmt.Sprintf("%s:%d:%v", res.NodeName, res.Status, res.IntegrityValid)
	a.mu.Lock()
	if prev, exists := a.lastAlerted[key]; exists && now.Sub(prev) < a.suppressionWindow {
		a.mu.Unlock()
		return false
	}
	a.lastAlerted[key] = now
	a.mu.Unlock()

	sev := "WARNING"
	statusLabel := "SUSPICIOUS"
	if res.Status == verifier.StatusCompromised || !res.IntegrityValid {
		sev = "CRITICAL"
		statusLabel = "COMPROMISED"
	}

	alert := SIEMAlert{
		Timestamp:           now.UTC().Format(time.RFC3339Nano),
		Severity:            sev,
		Component:           "kintegrity-verifier",
		Node:                res.NodeName,
		Cohort:              res.CohortID,
		Deviation:           sanitizeAlertFloat(res.MedianDeviation, 1.0),
		QuorumRatio:         sanitizeAlertFloat(res.QuorumRatio, 0.0),
		Status:              statusLabel,
		Reason:              res.Reason,
		AnomalousComponents: append([]string(nil), res.AnomalousComponents...),
	}
	if a.sink != nil {
		a.sink(alert)
	}
	return true
}

// ForgetNode evicts per-node suppression state when a Kubernetes worker node is deleted.
func (a *Alerter) ForgetNode(node string) {
	if a == nil || node == "" {
		return
	}
	prefix := node + ":"
	a.mu.Lock()
	for k := range a.lastAlerted {
		if len(k) > len(prefix) && k[:len(prefix)] == prefix {
			delete(a.lastAlerted, k)
		}
	}
	a.mu.Unlock()
}

// FormatJSON serializes a SIEMAlert into a single-line JSON log record.
func FormatJSON(alert SIEMAlert) string {
	alert.Deviation = sanitizeAlertFloat(alert.Deviation, 1.0)
	alert.QuorumRatio = sanitizeAlertFloat(alert.QuorumRatio, 0.0)
	b, err := json.Marshal(alert)
	if err != nil {
		return "{}"
	}
	return string(b)
}

func sanitizeAlertFloat(v, fallback float64) float64 {
	if math.IsNaN(v) || math.IsInf(v, 0) {
		return fallback
	}
	return v
}
