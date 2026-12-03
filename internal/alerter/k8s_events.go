package alerter

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"
)

const (
	saTokenPath            = "/var/run/secrets/kubernetes.io/serviceaccount/token"
	saCAPath               = "/var/run/secrets/kubernetes.io/serviceaccount/ca.crt"
	saTokenRefreshInterval = 60 * time.Second
)

// K8sEventEmitter publishes core/v1 Kubernetes Events for compromised nodes
// using the in-cluster ServiceAccount token when running inside Kubernetes.
type K8sEventEmitter struct {
	apiBase       string
	token         string
	tokenPath     string
	tokenLoadedAt time.Time
	client        *http.Client

	mu          sync.RWMutex
	nodeUIDs    map[string]string
	eventCounts map[string]int
	eventFirst  map[string]string
	nodeEvents  map[string]map[string]struct{}
}

// NewK8sEventEmitter constructs a Kubernetes Event emitter for explicit API endpoint/client configurations.
func NewK8sEventEmitter(apiBase, token string, client *http.Client) *K8sEventEmitter {
	if client == nil {
		client = &http.Client{Timeout: 3 * time.Second}
	}
	return &K8sEventEmitter{
		apiBase:     strings.TrimRight(apiBase, "/"),
		token:       token,
		client:      client,
		nodeUIDs:    make(map[string]string),
		eventCounts: make(map[string]int),
		eventFirst:  make(map[string]string),
		nodeEvents:  make(map[string]map[string]struct{}),
	}
}

// NewK8sEventEmitterFromEnv configures an in-cluster emitter if KUBERNETES_SERVICE_HOST is set.
// Outside a Kubernetes cluster it returns nil without error.
func NewK8sEventEmitterFromEnv() (*K8sEventEmitter, error) {
	host := os.Getenv("KUBERNETES_SERVICE_HOST")
	port := os.Getenv("KUBERNETES_SERVICE_PORT")
	if host == "" || port == "" {
		return nil, nil
	}

	tokenRaw, err := os.ReadFile(saTokenPath)
	if err != nil {
		return nil, fmt.Errorf("read k8s serviceaccount token: %w", err)
	}
	caRaw, err := os.ReadFile(saCAPath)
	if err != nil {
		return nil, fmt.Errorf("read k8s serviceaccount ca: %w", err)
	}

	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caRaw) {
		return nil, fmt.Errorf("parse k8s cluster CA certificate")
	}

	return &K8sEventEmitter{
		apiBase:       "https://" + net.JoinHostPort(host, port),
		token:         strings.TrimSpace(string(tokenRaw)),
		tokenPath:     saTokenPath,
		tokenLoadedAt: time.Now(),
		client: &http.Client{
			Timeout: 3 * time.Second,
			Transport: &http.Transport{
				TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS13},
			},
		},
		nodeUIDs:    make(map[string]string),
		eventCounts: make(map[string]int),
		eventFirst:  make(map[string]string),
		nodeEvents:  make(map[string]map[string]struct{}),
	}, nil
}

// bearerToken returns cached token, refreshing from tokenPath when TTL elapsed or forceRefresh==true.
// Falls back to static k.token when tokenPath == "" (unit tests) or if disk read fails.
func (k *K8sEventEmitter) bearerToken(forceRefresh bool) string {
	k.mu.RLock()
	path := k.tokenPath
	tok := k.token
	loadedAt := k.tokenLoadedAt
	k.mu.RUnlock()

	if path == "" {
		return tok
	}
	if !forceRefresh && tok != "" && !loadedAt.IsZero() && time.Since(loadedAt) < saTokenRefreshInterval {
		return tok
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return tok
	}
	fresh := strings.TrimSpace(string(raw))
	if fresh == "" {
		return tok
	}
	k.mu.Lock()
	k.token = fresh
	k.tokenLoadedAt = time.Now()
	k.mu.Unlock()
	return fresh
}

// doAuthedRequest executes an HTTP request with the cached ServiceAccount bearer token
// and retries once after refreshing the token from disk if Kubernetes returns 401 Unauthorized.
func (k *K8sEventEmitter) doAuthedRequest(ctx context.Context, client *http.Client, method, url, contentType string, body []byte) (*http.Response, error) {
	if client == nil {
		client = k.client
	}
	makeReq := func(forceRefresh bool) (*http.Request, error) {
		var bodyReader io.Reader
		if body != nil {
			bodyReader = bytes.NewReader(body)
		}
		req, err := http.NewRequestWithContext(ctx, method, url, bodyReader)
		if err != nil {
			return nil, err
		}
		req.Header.Set("Authorization", "Bearer "+k.bearerToken(forceRefresh))
		if contentType != "" {
			req.Header.Set("Content-Type", contentType)
		}
		return req, nil
	}

	req, err := makeReq(false)
	if err != nil {
		return nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode == http.StatusUnauthorized && k.tokenPath != "" {
		_ = resp.Body.Close()
		req, err = makeReq(true)
		if err != nil {
			return nil, err
		}
		resp, err = client.Do(req)
		if err != nil {
			return nil, err
		}
	}
	return resp, nil
}

// reasonCategory normalizes dynamic incident reasons (such as changing heartbeat elapsed durations)
// into a stable category key so repeated alerts PATCH the existing Kubernetes Event rather than
// leaking unbounded Event objects and in-memory map entries.
func reasonCategory(reason string) string {
	if strings.HasPrefix(reason, "agent heartbeat lost") {
		return "agent_heartbeat_lost"
	}
	return reason
}

// Emit publishes or updates a deterministic Kubernetes core/v1 Warning/KernelIntegrityViolation Event
// targeting the affected Node (using PATCH on repeat alerts rather than creating unbounded Event objects).
func (k *K8sEventEmitter) Emit(alert SIEMAlert) error {
	return k.EmitContext(context.Background(), alert)
}

// EmitContext publishes or updates a deterministic Kubernetes Event using ctx for outbound HTTP calls.
func (k *K8sEventEmitter) EmitContext(ctx context.Context, alert SIEMAlert) error {
	if k == nil {
		return nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	now := time.Now().UTC().Format(time.RFC3339)
	cat := reasonCategory(alert.Reason)
	sum := sha256.Sum256([]byte(alert.Node + "\x00" + alert.Status + "\x00" + cat))
	eventName := fmt.Sprintf("kintegrity-%s-%x", sanitizeName(alert.Node), sum[:4])
	eventNS := "default"

	k.mu.Lock()
	if k.eventCounts == nil {
		k.eventCounts = make(map[string]int)
	}
	if k.eventFirst == nil {
		k.eventFirst = make(map[string]string)
	}
	if k.nodeEvents == nil {
		k.nodeEvents = make(map[string]map[string]struct{})
	}
	if k.nodeEvents[alert.Node] == nil {
		k.nodeEvents[alert.Node] = make(map[string]struct{})
	}
	k.nodeEvents[alert.Node][eventName] = struct{}{}
	k.eventCounts[eventName]++
	count := k.eventCounts[eventName]
	firstTS, hasFirst := k.eventFirst[eventName]
	if !hasFirst {
		firstTS = now
		k.eventFirst[eventName] = firstTS
	}
	k.mu.Unlock()

	msg := fmt.Sprintf("[%s] cohort=%s delta=%.4f q=%.2f: %s", alert.Severity, alert.Cohort, alert.Deviation, alert.QuorumRatio, alert.Reason)

	if count > 1 {
		status, err := k.patchEventContext(ctx, eventNS, eventName, msg, now, count)
		if err != nil {
			return err
		}
		if status < 300 {
			return nil
		}
		if status != http.StatusNotFound {
			return fmt.Errorf("k8s event PATCH returned status %d", status)
		}
	}

	// Kubernetes requires Events targeting cluster-scoped Node objects to live in namespace "default",
	// and `kubectl describe node` matches events by involvedObject.uid.
	involved := map[string]any{
		"apiVersion": "v1",
		"kind":       "Node",
		"name":       alert.Node,
	}
	if uid := k.resolveNodeUIDContext(ctx, alert.Node); uid != "" {
		involved["uid"] = uid
	}
	payload := map[string]any{
		"apiVersion":     "v1",
		"kind":           "Event",
		"metadata":       map[string]any{"name": eventName, "namespace": eventNS},
		"involvedObject": involved,
		"reason":         "KernelIntegrityViolation",
		"message":        msg,
		"type":           "Warning",
		"source": map[string]any{
			"component": "kintegrity-verifier",
		},
		"firstTimestamp": firstTS,
		"lastTimestamp":  now,
		"count":          count,
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	url := fmt.Sprintf("%s/api/v1/namespaces/%s/events", k.apiBase, eventNS)
	resp, err := k.doAuthedRequest(ctx, k.client, http.MethodPost, url, "application/json", body)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusConflict {
		existingCount, existingFirst := k.fetchEventStateContext(ctx, eventNS, eventName)
		newCount := count + 1
		if existingCount >= count {
			newCount = existingCount + 1
		}
		k.mu.Lock()
		k.eventCounts[eventName] = newCount
		if existingFirst != "" {
			k.eventFirst[eventName] = existingFirst
		}
		k.mu.Unlock()
		status, perr := k.patchEventContext(ctx, eventNS, eventName, msg, now, newCount)
		if perr != nil {
			return perr
		}
		if status >= 300 {
			return fmt.Errorf("k8s event conflict PATCH returned status %d", status)
		}
		return nil
	}
	if resp.StatusCode >= 300 {
		return fmt.Errorf("k8s event API returned status %d", resp.StatusCode)
	}
	return nil
}

// ForgetNode clears cached UIDs and per-node Event tracking maps when a node is removed.
func (k *K8sEventEmitter) ForgetNode(node string) {
	if k == nil || node == "" {
		return
	}
	k.mu.Lock()
	for evName := range k.nodeEvents[node] {
		delete(k.eventCounts, evName)
		delete(k.eventFirst, evName)
	}
	delete(k.nodeEvents, node)
	delete(k.nodeUIDs, node)
	k.mu.Unlock()
}

func (k *K8sEventEmitter) fetchEventState(eventNS, eventName string) (int, string) {
	return k.fetchEventStateContext(context.Background(), eventNS, eventName)
}

func (k *K8sEventEmitter) fetchEventStateContext(ctx context.Context, eventNS, eventName string) (int, string) {
	url := fmt.Sprintf("%s/api/v1/namespaces/%s/events/%s", k.apiBase, eventNS, eventName)
	resp, err := k.doAuthedRequest(ctx, k.client, http.MethodGet, url, "", nil)
	if err != nil {
		return 0, ""
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return 0, ""
	}
	var existing struct {
		Count          int    `json:"count"`
		FirstTimestamp string `json:"firstTimestamp"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&existing); err != nil {
		return 0, ""
	}
	return existing.Count, existing.FirstTimestamp
}

func (k *K8sEventEmitter) patchEventContext(ctx context.Context, eventNS, eventName, msg, now string, count int) (int, error) {
	patchBody, err := json.Marshal(map[string]any{
		"message":       msg,
		"lastTimestamp": now,
		"count":         count,
	})
	if err != nil {
		return 0, err
	}
	url := fmt.Sprintf("%s/api/v1/namespaces/%s/events/%s", k.apiBase, eventNS, eventName)
	resp, err := k.doAuthedRequest(ctx, k.client, http.MethodPatch, url, "application/merge-patch+json", patchBody)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	return resp.StatusCode, nil
}

// WatchDeletedNodes performs a LIST+reconcile pass before each watch stream using
// metadata.resourceVersion so nodes deleted during reconnects are never orphaned.
func (k *K8sEventEmitter) WatchDeletedNodes(ctx context.Context, onDeleted func(nodeName string), onReconcile ...func(activeNodes map[string]struct{})) {
	if k == nil || onDeleted == nil {
		return
	}
	watchClient := &http.Client{
		Transport: k.client.Transport,
		Timeout:   330 * time.Second,
	}
	for {
		if ctx.Err() != nil {
			return
		}
		rv, active, listErr := k.listActiveNodes(ctx)
		if listErr == nil {
			for _, fn := range onReconcile {
				if fn != nil {
					fn(active)
				}
			}
		}
		watchURL := k.apiBase + "/api/v1/nodes?watch=true&timeoutSeconds=300"
		if rv != "" {
			watchURL += "&resourceVersion=" + rv
		}
		resp, err := k.doAuthedRequest(ctx, watchClient, http.MethodGet, watchURL, "", nil)
		if err == nil {
			scanner := bufio.NewScanner(resp.Body)
			scanner.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
			for scanner.Scan() {
				var evt struct {
					Type   string `json:"type"`
					Object struct {
						Metadata struct {
							Name string `json:"name"`
						} `json:"metadata"`
					} `json:"object"`
				}
				if jerr := json.Unmarshal(scanner.Bytes(), &evt); jerr == nil {
					if evt.Type == "DELETED" && evt.Object.Metadata.Name != "" {
						onDeleted(evt.Object.Metadata.Name)
					}
				}
			}
			_ = resp.Body.Close()
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(3 * time.Second):
		}
	}
}

func (k *K8sEventEmitter) listActiveNodes(ctx context.Context) (string, map[string]struct{}, error) {
	resp, err := k.doAuthedRequest(ctx, k.client, http.MethodGet, k.apiBase+"/api/v1/nodes", "", nil)
	if err != nil {
		return "", nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return "", nil, fmt.Errorf("k8s node list API returned status %d", resp.StatusCode)
	}
	var list struct {
		Metadata struct {
			ResourceVersion string `json:"resourceVersion"`
		} `json:"metadata"`
		Items []struct {
			Metadata struct {
				Name string `json:"name"`
				UID  string `json:"uid"`
			} `json:"metadata"`
		} `json:"items"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&list); err != nil {
		return "", nil, err
	}
	active := make(map[string]struct{}, len(list.Items))
	uids := make(map[string]string, len(list.Items))
	for _, it := range list.Items {
		if it.Metadata.Name != "" {
			active[it.Metadata.Name] = struct{}{}
			if it.Metadata.UID != "" {
				uids[it.Metadata.Name] = it.Metadata.UID
			}
		}
	}
	k.mu.Lock()
	k.nodeUIDs = uids
	k.mu.Unlock()
	return list.Metadata.ResourceVersion, active, nil
}

func (k *K8sEventEmitter) resolveNodeUID(nodeName string) string {
	return k.resolveNodeUIDContext(context.Background(), nodeName)
}

func (k *K8sEventEmitter) resolveNodeUIDContext(ctx context.Context, nodeName string) string {
	k.mu.RLock()
	uid := k.nodeUIDs[nodeName]
	k.mu.RUnlock()
	if uid != "" || k.apiBase == "" || k.client == nil {
		return uid
	}
	if ctx == nil {
		ctx = context.Background()
	}
	reqCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	resp, err := k.doAuthedRequest(reqCtx, k.client, http.MethodGet, fmt.Sprintf("%s/api/v1/nodes/%s", k.apiBase, nodeName), "", nil)
	if err != nil {
		return ""
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return ""
	}
	var nodeObj struct {
		Metadata struct {
			UID string `json:"uid"`
		} `json:"metadata"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&nodeObj); err == nil && nodeObj.Metadata.UID != "" {
		k.mu.Lock()
		if k.nodeUIDs == nil {
			k.nodeUIDs = make(map[string]string)
		}
		k.nodeUIDs[nodeName] = nodeObj.Metadata.UID
		k.mu.Unlock()
		return nodeObj.Metadata.UID
	}
	return ""
}

func sanitizeName(s string) string {
	s = strings.ToLower(s)
	var b strings.Builder
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' {
			b.WriteRune(r)
		}
	}
	if b.Len() == 0 {
		return "node"
	}
	return b.String()
}
