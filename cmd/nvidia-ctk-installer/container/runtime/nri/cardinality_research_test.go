//go:build linux

package nri

import (
	"encoding/json"
	"fmt"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/containerd/nri/pkg/api"
)

const kubernetesAnnotationBudget = 256 * 1024

type cardinalityMetric struct {
	Case             string `json:"case"`
	InputBytes       int    `json:"input_bytes"`
	TokenCount       int    `json:"token_count"`
	WireBytes        int    `json:"wire_bytes"`
	ParseNanoseconds int64  `json:"parse_ns"`
	BuildNanoseconds int64  `json:"build_ns"`
	MarshalNanos     int64  `json:"marshal_ns"`
	TotalAllocBytes  uint64 `json:"total_alloc_bytes"`
	MallocCount      uint64 `json:"malloc_count"`
}

func measureCardinalityCase(caseName, annotationValue string) (cardinalityMetric, error) {
	p := newTestPlugin(nil)
	pod := podWithAnnotation("tenant", nriCDIAnnotationDomain+"/pod", annotationValue)

	runtime.GC()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)

	parseStart := time.Now()
	devices := p.parseCDIDevices(pod, nriCDIAnnotationDomain, "ctr")
	parseDuration := time.Since(parseStart)

	adjust := &api.ContainerAdjustment{}
	buildStart := time.Now()
	for _, name := range devices {
		adjust.AddCDIDevice(&api.CDIDevice{Name: name})
	}
	buildDuration := time.Since(buildStart)

	marshalStart := time.Now()
	wire, err := adjust.MarshalVT()
	if err != nil {
		return cardinalityMetric{}, fmt.Errorf("MarshalVT(%s): %w", caseName, err)
	}
	marshalDuration := time.Since(marshalStart)

	runtime.ReadMemStats(&after)
	runtime.KeepAlive(devices)
	runtime.KeepAlive(adjust)
	runtime.KeepAlive(wire)

	return cardinalityMetric{
		Case:             caseName,
		InputBytes:       len(annotationValue),
		TokenCount:       len(devices),
		WireBytes:        len(wire),
		ParseNanoseconds: parseDuration.Nanoseconds(),
		BuildNanoseconds: buildDuration.Nanoseconds(),
		MarshalNanos:     marshalDuration.Nanoseconds(),
		TotalAllocBytes:  after.TotalAlloc - before.TotalAlloc,
		MallocCount:      after.Mallocs - before.Mallocs,
	}, nil
}

// exerciseCardinalityCase performs the exact released parser, adjustment builder,
// and serializer path without testing.T, runtime.GC, or global memory sampling.
// It is safe to call from bounded parallel workers.
func exerciseCardinalityCase(annotationValue string) (int, int, error) {
	p := newTestPlugin(nil)
	pod := podWithAnnotation("tenant", nriCDIAnnotationDomain+"/pod", annotationValue)
	devices := p.parseCDIDevices(pod, nriCDIAnnotationDomain, "ctr")
	adjust := &api.ContainerAdjustment{}
	for _, name := range devices {
		adjust.AddCDIDevice(&api.CDIDevice{Name: name})
	}
	wire, err := adjust.MarshalVT()
	if err != nil {
		return 0, 0, err
	}
	runtime.KeepAlive(devices)
	runtime.KeepAlive(adjust)
	runtime.KeepAlive(wire)
	return len(devices), len(wire), nil
}

func denseTokens(count int) string {
	if count <= 1 {
		return "x"
	}
	return strings.Repeat("x,", count-1) + "x"
}

func logMetric(t *testing.T, metric cardinalityMetric) {
	t.Helper()
	encoded, err := json.Marshal(metric)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("NRI_CARDINALITY_METRIC %s", encoded)
}

func TestResearchNRIAnnotationCardinality(t *testing.T) {
	annotationKey := nriCDIAnnotationDomain + "/pod"
	// Kubernetes enforces the 256 KiB aggregate annotation key+value budget.
	// Keep one byte of headroom so the test remains strictly below that limit.
	maxValueBytes := kubernetesAnnotationBudget - len(annotationKey) - 1
	maxDenseCount := (maxValueBytes + 1) / 2
	maxDense := denseTokens(maxDenseCount)
	if len(maxDense) > maxValueBytes {
		t.Fatalf("dense annotation exceeds modeled Kubernetes budget: %d > %d", len(maxDense), maxValueBytes)
	}

	cases := []struct {
		name  string
		value string
	}{
		{name: "normal-valid-device", value: "nvidia.com/gpu=0"},
		{name: "dense-1024", value: denseTokens(1024)},
		{name: "dense-16384", value: denseTokens(16384)},
		{name: "max-bytes-single-token", value: strings.Repeat("x", len(maxDense))},
		{name: "max-bytes-dense-tokens", value: maxDense},
	}

	for _, tc := range cases {
		metric, err := measureCardinalityCase(tc.name, tc.value)
		if err != nil {
			t.Fatal(err)
		}
		logMetric(t, metric)
	}

	// Bounded concurrent stress using realistic input size. The worker count is
	// deliberately capped to avoid turning the research runner into an unsafe
	// resource-exhaustion target.
	const workers = 8
	const requestsPerWorker = 4
	runtime.GC()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	start := time.Now()
	var wg sync.WaitGroup
	errors := make(chan error, workers)
	wg.Add(workers)
	for worker := 0; worker < workers; worker++ {
		go func() {
			defer wg.Done()
			for i := 0; i < requestsPerWorker; i++ {
				tokens, _, err := exerciseCardinalityCase(maxDense)
				if err != nil {
					errors <- err
					return
				}
				if tokens != maxDenseCount {
					errors <- fmt.Errorf("unexpected token count: got %d want %d", tokens, maxDenseCount)
					return
				}
			}
		}()
	}
	wg.Wait()
	close(errors)
	for err := range errors {
		if err != nil {
			t.Fatal(err)
		}
	}
	elapsed := time.Since(start)
	runtime.ReadMemStats(&after)
	stress := map[string]any{
		"case":                "bounded-concurrent-max-dense",
		"workers":             workers,
		"requests_per_worker": requestsPerWorker,
		"requests":            workers * requestsPerWorker,
		"input_bytes_each":    len(maxDense),
		"tokens_each":         maxDenseCount,
		"wall_ns":             elapsed.Nanoseconds(),
		"total_alloc_bytes":   after.TotalAlloc - before.TotalAlloc,
		"malloc_count":        after.Mallocs - before.Mallocs,
	}
	encoded, err := json.Marshal(stress)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("NRI_CARDINALITY_STRESS %s", encoded)
}
