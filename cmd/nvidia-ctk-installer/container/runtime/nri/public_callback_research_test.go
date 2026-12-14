//go:build linux

package nri

import (
	"context"
	"encoding/json"
	"fmt"
	"runtime"
	"sync"
	"testing"
	"time"

	"github.com/containerd/nri/pkg/api"
	nristub "github.com/containerd/nri/pkg/stub"
	"google.golang.org/protobuf/proto"
)

type publicCallbackMetric struct {
	Case             string `json:"case"`
	InputBytes       int    `json:"input_bytes"`
	ExpectedTokens   int    `json:"expected_tokens"`
	WireBytes        int    `json:"wire_bytes"`
	CallbackNanos    int64  `json:"callback_ns"`
	MarshalNanos     int64  `json:"marshal_ns"`
	TotalAllocBytes  uint64 `json:"total_alloc_bytes"`
	MallocCount      uint64 `json:"malloc_count"`
	HeapAllocDelta   int64  `json:"heap_alloc_delta"`
	HeapInuseDelta   int64  `json:"heap_inuse_delta"`
}

type retainedCallbackResult struct {
	response *api.CreateContainerResponse
	wire     []byte
	duration time.Duration
	err      error
}

func newPublicCallbackResearchPlugin(t *testing.T) *Plugin {
	t.Helper()
	p := newTestPlugin(nil)
	p.ctx = context.Background()

	s, err := nristub.New(
		p,
		nristub.WithPluginIdx("99"),
		nristub.WithPluginName("nri-cardinality-research"),
	)
	if err != nil {
		t.Fatalf("create NRI stub: %v", err)
	}
	p.stub = s
	return p
}

func runPublicCreateContainer(p *Plugin, annotationValue string) (*api.CreateContainerResponse, []byte, time.Duration, time.Duration, error) {
	pod := podWithAnnotation("tenant", nriCDIAnnotationDomain+"/pod", annotationValue)
	ctr := &api.Container{Name: "ctr"}

	callbackStart := time.Now()
	adjust, updates, err := p.CreateContainer(context.Background(), pod, ctr)
	callbackDuration := time.Since(callbackStart)
	if err != nil {
		return nil, nil, callbackDuration, 0, err
	}

	response := &api.CreateContainerResponse{
		Adjust: adjust,
		Update: updates,
	}
	marshalStart := time.Now()
	wire, err := proto.Marshal(response)
	marshalDuration := time.Since(marshalStart)
	if err != nil {
		return response, nil, callbackDuration, marshalDuration, err
	}
	return response, wire, callbackDuration, marshalDuration, nil
}

func measurePublicCallback(t *testing.T, p *Plugin, caseName, annotationValue string, expectedTokens int) publicCallbackMetric {
	t.Helper()

	runtime.GC()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)

	response, wire, callbackDuration, marshalDuration, err := runPublicCreateContainer(p, annotationValue)
	if err != nil {
		t.Fatalf("public callback %s: %v", caseName, err)
	}

	runtime.ReadMemStats(&after)
	runtime.KeepAlive(response)
	runtime.KeepAlive(wire)

	return publicCallbackMetric{
		Case:            caseName,
		InputBytes:      len(annotationValue),
		ExpectedTokens:  expectedTokens,
		WireBytes:       len(wire),
		CallbackNanos:   callbackDuration.Nanoseconds(),
		MarshalNanos:    marshalDuration.Nanoseconds(),
		TotalAllocBytes: after.TotalAlloc - before.TotalAlloc,
		MallocCount:     after.Mallocs - before.Mallocs,
		HeapAllocDelta:  int64(after.HeapAlloc) - int64(before.HeapAlloc),
		HeapInuseDelta:  int64(after.HeapInuse) - int64(before.HeapInuse),
	}
}

func logPublicMetric(t *testing.T, metric publicCallbackMetric) {
	t.Helper()
	encoded, err := json.Marshal(metric)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("NRI_PUBLIC_CALLBACK_METRIC %s", encoded)
}

func measureRetainedPublicCallbacks(t *testing.T, p *Plugin, caseName, annotationValue string, expectedTokens, count int) map[string]any {
	t.Helper()

	runtime.GC()
	var before, retained, after runtime.MemStats
	runtime.ReadMemStats(&before)

	startGate := make(chan struct{})
	releaseGate := make(chan struct{})
	ready := make(chan retainedCallbackResult, count)
	var wg sync.WaitGroup
	wg.Add(count)

	for i := 0; i < count; i++ {
		go func() {
			defer wg.Done()
			<-startGate
			start := time.Now()
			response, wire, _, _, err := runPublicCreateContainer(p, annotationValue)
			ready <- retainedCallbackResult{
				response: response,
				wire:     wire,
				duration: time.Since(start),
				err:      err,
			}
			<-releaseGate
			runtime.KeepAlive(response)
			runtime.KeepAlive(wire)
		}()
	}

	wallStart := time.Now()
	close(startGate)
	results := make([]retainedCallbackResult, 0, count)
	var maxDuration time.Duration
	var totalWireBytes int
	for i := 0; i < count; i++ {
		result := <-ready
		if result.err != nil {
			close(releaseGate)
			wg.Wait()
			t.Fatalf("retained public callback %s: %v", caseName, result.err)
		}
		if result.duration > maxDuration {
			maxDuration = result.duration
		}
		totalWireBytes += len(result.wire)
		results = append(results, result)
	}
	readyWall := time.Since(wallStart)

	// All NVIDIA response object graphs and protobuf payloads remain strongly
	// reachable here, modeling concurrent unary handlers blocked behind response
	// delivery or socket backpressure.
	runtime.GC()
	runtime.ReadMemStats(&retained)

	metric := map[string]any{
		"case":                    caseName,
		"callbacks":               count,
		"input_bytes_each":        len(annotationValue),
		"expected_tokens_each":    expectedTokens,
		"total_wire_bytes":        totalWireBytes,
		"ready_wall_ns":           readyWall.Nanoseconds(),
		"max_callback_wall_ns":    maxDuration.Nanoseconds(),
		"retained_heap_alloc_delta": int64(retained.HeapAlloc) - int64(before.HeapAlloc),
		"retained_heap_inuse_delta": int64(retained.HeapInuse) - int64(before.HeapInuse),
		"retained_heap_objects_delta": int64(retained.HeapObjects) - int64(before.HeapObjects),
		"total_alloc_bytes":       retained.TotalAlloc - before.TotalAlloc,
		"malloc_count":            retained.Mallocs - before.Mallocs,
		"gc_cycles":               retained.NumGC - before.NumGC,
	}

	close(releaseGate)
	wg.Wait()
	runtime.KeepAlive(results)
	results = nil
	runtime.GC()
	runtime.ReadMemStats(&after)
	metric["post_release_heap_alloc_delta"] = int64(after.HeapAlloc) - int64(before.HeapAlloc)
	return metric
}

func TestResearchNRIAnnotationPublicCallback(t *testing.T) {
	p := newPublicCallbackResearchPlugin(t)
	annotationKey := nriCDIAnnotationDomain + "/pod"
	maxValueBytes := kubernetesAnnotationBudget - len(annotationKey) - 1
	maxDenseCount := (maxValueBytes + 1) / 2
	maxDense := denseTokens(maxDenseCount)
	maxSingle := ""
	if maxValueBytes > 0 {
		maxSingle = fmt.Sprintf("%0*s", maxValueBytes, "x")
	}
	if len(maxSingle) != len(maxDense) {
		t.Fatalf("control length mismatch: single=%d dense=%d", len(maxSingle), len(maxDense))
	}

	logPublicMetric(t, measurePublicCallback(t, p, "public-normal-valid-device", "nvidia.com/gpu=0", 1))
	logPublicMetric(t, measurePublicCallback(t, p, "public-max-bytes-single-token", maxSingle, 1))
	logPublicMetric(t, measurePublicCallback(t, p, "public-max-bytes-dense-tokens", maxDense, maxDenseCount))

	const concurrentCallbacks = 32
	for _, tc := range []struct {
		name           string
		value          string
		expectedTokens int
	}{
		{name: "retained-public-max-single-token", value: maxSingle, expectedTokens: 1},
		{name: "retained-public-max-dense-tokens", value: maxDense, expectedTokens: maxDenseCount},
	} {
		metric := measureRetainedPublicCallbacks(t, p, tc.name, tc.value, tc.expectedTokens, concurrentCallbacks)
		encoded, err := json.Marshal(metric)
		if err != nil {
			t.Fatal(err)
		}
		t.Logf("NRI_RETAINED_PUBLIC_CALLBACK_METRIC %s", encoded)
	}
}
