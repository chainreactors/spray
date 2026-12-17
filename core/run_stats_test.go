package core

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/chainreactors/utils/parsers"
)

type finishRecord struct {
	calls int
	stats RunnerStats
	err   error
}

func runSprayWithFinish(t *testing.T, args []string, onResult func(*parsers.SprayResult)) (*finishRecord, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	record := &finishRecord{}
	err := RunWithArgs(ctx, args, RunOptions{
		Output:        &strings.Builder{},
		DefaultConfig: filepath.Join(t.TempDir(), "noconfig.yaml"),
		OnResult:      onResult,
		OnFinish: func(stats RunnerStats, err error) {
			record.calls++
			record.stats = stats
			record.err = err
		},
	})
	if record.calls != 1 {
		t.Fatalf("OnFinish calls = %d, want 1", record.calls)
	}
	if record.err != err {
		t.Fatalf("OnFinish err = %v, RunWithArgs err = %v", record.err, err)
	}
	return record, err
}

func closedLocalURL(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	if err := ln.Close(); err != nil {
		t.Fatal(err)
	}
	return "http://" + addr
}

func TestRunWithArgsOnFinishReportsZeroHits(t *testing.T) {
	var hits int64
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt64(&hits, 1)
		w.WriteHeader(http.StatusNotFound)
		fmt.Fprint(w, "not found")
	}))
	defer server.Close()

	wordlist := writeTempFile(t, "a\nb\nc\nd\n")
	record, err := runSprayWithFinish(t, []string{
		"-u", server.URL, "-d", wordlist, "--no-bar", "-q", "--no-stat", "-t", "2",
	}, nil)
	if err != nil {
		t.Fatalf("RunWithArgs: %v", err)
	}

	stats := record.stats
	if stats.Results != 0 {
		t.Fatalf("Results = %d, want 0", stats.Results)
	}
	if got := atomic.LoadInt64(&hits); stats.Requests != got || got == 0 {
		t.Fatalf("Requests = %d, server saw %d", stats.Requests, got)
	}
	if stats.Errors != 0 || stats.InitFailures != 0 || len(stats.ErrorSamples) != 0 {
		t.Fatalf("Errors = %d, InitFailures = %d, ErrorSamples = %q, want none", stats.Errors, stats.InitFailures, stats.ErrorSamples)
	}
}

func TestRunWithArgsOnFinishReportsConnectionErrors(t *testing.T) {
	cases := map[string]struct {
		extra        []string
		initFailures int64
	}{
		"brute": {extra: []string{"-d", writeTempFile(t, "a\nb\n")}, initFailures: 1},
		"check": {},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			args := append([]string{"-u", closedLocalURL(t), "--no-bar", "-q", "--no-stat", "-T", "2"}, tc.extra...)
			record, err := runSprayWithFinish(t, args, nil)
			if err != nil {
				t.Fatalf("RunWithArgs: %v", err)
			}

			stats := record.stats
			if stats.Requests == 0 || stats.Errors != stats.Requests {
				t.Fatalf("Requests = %d, Errors = %d, want equal and non-zero", stats.Requests, stats.Errors)
			}
			if stats.InitFailures != tc.initFailures {
				t.Fatalf("InitFailures = %d, want %d", stats.InitFailures, tc.initFailures)
			}
			if len(stats.ErrorSamples) == 0 || len(stats.ErrorSamples) > maxErrorSamples {
				t.Fatalf("ErrorSamples = %q, want 1..%d samples", stats.ErrorSamples, maxErrorSamples)
			}
			for _, sample := range stats.ErrorSamples {
				if !strings.Contains(sample, "127.0.0.1") {
					t.Fatalf("sample %q does not identify the target", sample)
				}
			}
		})
	}
}

func TestRunWithArgsOnFinishDoesNotChangeScan(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/admin" {
			fmt.Fprint(w, "<html><head><title>Admin Panel</title></head><body>admin content here with enough text to differ from 404</body></html>")
			return
		}
		w.WriteHeader(http.StatusNotFound)
		fmt.Fprint(w, "not found")
	}))
	defer server.Close()

	wordlist := writeTempFile(t, "admin\nfoo\nbar\n")
	args := []string{"-u", server.URL, "-d", wordlist, "--no-bar", "-q", "--no-stat", "-t", "2"}
	collect := func() (*[]string, func(*parsers.SprayResult)) {
		var mu sync.Mutex
		urls := &[]string{}
		return urls, func(r *parsers.SprayResult) {
			mu.Lock()
			defer mu.Unlock()
			*urls = append(*urls, r.UrlString)
		}
	}

	plainURLs, plainOnResult := collect()
	plainErr := RunWithArgs(context.Background(), args, RunOptions{
		Output:        &strings.Builder{},
		DefaultConfig: filepath.Join(t.TempDir(), "noconfig.yaml"),
		OnResult:      plainOnResult,
	})

	finishURLs, finishOnResult := collect()
	record, finishErr := runSprayWithFinish(t, args, finishOnResult)

	if plainErr != nil || finishErr != nil {
		t.Fatalf("errors: without OnFinish %v, with OnFinish %v", plainErr, finishErr)
	}
	sort.Strings(*plainURLs)
	sort.Strings(*finishURLs)
	if len(*plainURLs) == 0 || !reflect.DeepEqual(*plainURLs, *finishURLs) {
		t.Fatalf("results without OnFinish %q, with OnFinish %q", *plainURLs, *finishURLs)
	}
	if record.stats.Results != 1 {
		t.Fatalf("Results = %d, want 1", record.stats.Results)
	}
}

func TestRunWithArgsOnFinishReportsInitFailure(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "missing-dict.txt")
	record, err := runSprayWithFinish(t, []string{
		"-u", "http://127.0.0.1:1", "-d", missing, "--no-bar", "-q", "--no-stat",
	}, nil)
	if err == nil || !strings.Contains(err.Error(), "missing-dict.txt") {
		t.Fatalf("RunWithArgs err = %v, want missing dictionary error", err)
	}
	if !reflect.DeepEqual(record.stats, RunnerStats{}) {
		t.Fatalf("stats = %+v, want zero value", record.stats)
	}
}

func TestRecordErrorDeduplicatesAndTruncates(t *testing.T) {
	r := &Runner{}
	long := strings.Repeat("界", maxErrorSampleLength)
	r.recordError("http://a/1", "connection refused")
	r.recordError("http://a/2", "connection refused")
	r.recordError("", long)
	r.recordError("http://a/3", "timeout")
	r.recordError("http://a/4", "reset")

	samples := r.Stats().ErrorSamples
	if len(samples) != maxErrorSamples {
		t.Fatalf("samples = %q, want %d", samples, maxErrorSamples)
	}
	if samples[0] != "http://a/1: connection refused" || samples[2] != "http://a/3: timeout" {
		t.Fatalf("samples = %q", samples)
	}
	if !strings.HasSuffix(samples[1], "...") || len(samples[1]) > maxErrorSampleLength+3 || !strings.HasPrefix(long, strings.TrimSuffix(samples[1], "...")) {
		t.Fatalf("truncated sample = %q", samples[1])
	}
}
