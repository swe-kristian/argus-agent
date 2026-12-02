// Copyright (c) 2026 Kristian Raymund A. Espedido
// SPDX-License-Identifier: GPL-2.0-or-later

package flame

import (
	"bytes"
	"context"
	"encoding/xml"
	"strings"
	"testing"
	"time"
)

const sampleCollapsed = `main;run;handle 10
main;run;write 5
main;idle 2
`

func TestParseCollapsed(t *testing.T) {
	root, err := ParseCollapsed(strings.NewReader(sampleCollapsed))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if root.Total() != 17 {
		t.Fatalf("total = %d, want 17", root.Total())
	}
	main := root.Children["main"]
	if main == nil || main.Total() != 17 {
		t.Fatalf("main node = %+v", main)
	}
	run := main.Children["run"]
	if run == nil || run.Total() != 15 {
		t.Fatalf("run node = %+v", run)
	}
	if got := run.Children["handle"].Value; got != 10 {
		t.Fatalf("handle value = %d", got)
	}
	if root.MaxDepth() != 4 {
		t.Fatalf("depth = %d, want 4", root.MaxDepth())
	}
}

func TestParseCollapsedInvalid(t *testing.T) {
	for _, line := range []string{"main;run", "main;run zero", "main;run -1", ""} {
		t.Run(line, func(t *testing.T) {
			if line == "" {
				if _, err := ParseCollapsed(strings.NewReader(line)); err != nil {
					t.Fatalf("empty input: %v", err)
				}
				return
			}
			if _, err := ParseCollapsed(strings.NewReader(line)); err == nil {
				t.Fatalf("expected error for %q", line)
			}
		})
	}
}

func TestSVGIsValidXML(t *testing.T) {
	root, err := ParseCollapsed(strings.NewReader(sampleCollapsed))
	if err != nil {
		t.Fatal(err)
	}
	svg, err := RenderSVG(root, DefaultOptions("test flame"))
	if err != nil {
		t.Fatalf("render: %v", err)
	}
	dec := xml.NewDecoder(bytes.NewReader(svg))
	depth := 0
	for {
		_, err := dec.Token()
		if err != nil {
			if err.Error() == "EOF" {
				break
			}
			t.Fatalf("invalid xml: %v", err)
		}
		depth++
	}
	if depth == 0 {
		t.Fatal("no xml tokens")
	}
	for _, want := range []string{"<svg", "test flame", "17 samples", "<rect", "main", "handle"} {
		if !bytes.Contains(svg, []byte(want)) {
			t.Fatalf("svg missing %q", want)
		}
	}
	if !bytes.Contains(svg, []byte("xmlns=\"http://www.w3.org/2000/svg\"")) {
		t.Fatal("missing svg namespace")
	}
}

func TestSVGRejectsEmpty(t *testing.T) {
	if _, err := RenderSVG(NewNode("all"), DefaultOptions("x")); err != ErrEmpty {
		t.Fatalf("err = %v, want ErrEmpty", err)
	}
	if _, err := RenderSVG(nil, DefaultOptions("x")); err != ErrEmpty {
		t.Fatalf("err = %v, want ErrEmpty", err)
	}
}

func TestSVGEscapesNames(t *testing.T) {
	root, err := ParseCollapsed(strings.NewReader("a<b;c&d 3\n"))
	if err != nil {
		t.Fatal(err)
	}
	svg, err := RenderSVG(root, DefaultOptions("t"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(svg, []byte("a&lt;b")) || !bytes.Contains(svg, []byte("c&amp;d")) {
		t.Fatalf("unescaped output: %s", svg)
	}
}

func TestCollapsedFromRuntime(t *testing.T) {
	stack := `goroutine 1 [running]:
main.foo(0x1, 0x2)
	/tmp/main.go:10 +0x1a
main.main()
	/tmp/main.go:5 +0x65

goroutine 2 [sleep]:
main.bar()
	/tmp/main.go:20 +0x10
`
	lines := CollapsedFromRuntime([]byte(stack))
	if len(lines) != 2 {
		t.Fatalf("lines = %v", lines)
	}
	if lines[0] != "all;main.main;main.foo 1" {
		t.Fatalf("line 0 = %q", lines[0])
	}
	if lines[1] != "all;main.bar 1" {
		t.Fatalf("line 1 = %q", lines[1])
	}
}

func TestProfilerSamplesRealStacks(t *testing.T) {
	done := make(chan struct{})
	go func() {
		for {
			select {
			case <-done:
				return
			default:
				time.Sleep(time.Millisecond)
			}
		}
	}()
	p := NewProfiler(time.Millisecond)
	lines := make(chan string, 256)
	ctx, cancel := context.WithCancel(context.Background())
	errCh := make(chan error, 1)
	go func() { errCh <- p.Run(ctx, lines) }()
	deadline := time.After(2 * time.Second)
	got := 0
collect:
	for got < 5 {
		select {
		case <-lines:
			got++
		case <-deadline:
			break collect
		}
	}
	cancel()
	if err := <-errCh; err != nil {
		t.Fatalf("profiler: %v", err)
	}
	close(done)
	if got < 5 {
		t.Fatalf("collected %d stacks, want >= 5", got)
	}
	if p.Samples() == 0 {
		t.Fatal("no sampling rounds recorded")
	}
}

func TestAddStackMergesFrames(t *testing.T) {
	root := NewNode("all")
	if err := root.AddStack("a;b 1"); err != nil {
		t.Fatal(err)
	}
	if err := root.AddStack("a;c 2"); err != nil {
		t.Fatal(err)
	}
	if err := root.AddStack("a;b 3"); err != nil {
		t.Fatal(err)
	}
	if root.Total() != 6 {
		t.Fatalf("total = %d", root.Total())
	}
	if got := root.Children["a"].Children["b"].Value; got != 4 {
		t.Fatalf("b = %d", got)
	}
}
