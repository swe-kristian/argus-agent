// Copyright (c) 2026 Kristian Raymund A. Espedido
// SPDX-License-Identifier: GPL-2.0-or-later

// Package flame parses collapsed stacks and renders flame graphs as SVG
// without external tools.
package flame

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"sort"
	"strconv"
	"strings"
)

// Node is one frame in the flame graph tree.
type Node struct {
	Name     string
	Value    int64
	Children map[string]*Node
}

// NewNode creates an empty node.
func NewNode(name string) *Node {
	return &Node{Name: name, Children: make(map[string]*Node)}
}

// Total returns the value of the subtree rooted at n.
func (n *Node) Total() int64 {
	if len(n.Children) == 0 {
		return n.Value
	}
	var sum int64
	for _, c := range n.Children {
		sum += c.Total()
	}
	return sum
}

// MaxDepth returns the deepest frame count including the root.
func (n *Node) MaxDepth() int {
	depth := 0
	for _, c := range n.Children {
		if d := c.MaxDepth(); d > depth {
			depth = d
		}
	}
	return depth + 1
}

// AddStack records one collapsed stack. Frames are separated by ';' and the
// final token is the sample count.
func (n *Node) AddStack(line string) error {
	line = strings.TrimSpace(line)
	if line == "" || strings.HasPrefix(line, "#") {
		return nil
	}
	idx := strings.LastIndexAny(line, " \t")
	if idx < 0 {
		return fmt.Errorf("flame: missing sample count in %q", line)
	}
	count, err := strconv.ParseInt(strings.TrimSpace(line[idx+1:]), 10, 64)
	if err != nil || count <= 0 {
		return fmt.Errorf("flame: invalid sample count in %q", line)
	}
	frames := strings.Split(strings.TrimSpace(line[:idx]), ";")
	cur := n
	for _, f := range frames {
		f = strings.TrimSpace(f)
		if f == "" {
			continue
		}
		child, ok := cur.Children[f]
		if !ok {
			child = NewNode(f)
			cur.Children[f] = child
		}
		cur = child
	}
	cur.Value += count
	return nil
}

// ParseCollapsed reads collapsed stack lines from r into a new root.
func ParseCollapsed(r io.Reader) (*Node, error) {
	root := NewNode("all")
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64*1024), 8*1024*1024)
	for sc.Scan() {
		if err := root.AddStack(sc.Text()); err != nil {
			return nil, err
		}
	}
	return root, sc.Err()
}

// ErrEmpty is returned when rendering a tree with no samples.
var ErrEmpty = errors.New("flame: no samples")

// Options controls SVG output.
type Options struct {
	Title     string
	Width     int
	RowHeight int
	FontSize  int
	PadTop    int
}

// DefaultOptions returns a 1200x auto flame graph.
func DefaultOptions(title string) Options {
	return Options{Title: title, Width: 1200, RowHeight: 18, FontSize: 12, PadTop: 50}
}

type frame struct {
	name  string
	value int64
	x, w  float64
	depth int
}

// RenderSVG lays out the tree and writes an SVG document.
func RenderSVG(root *Node, opts Options) ([]byte, error) {
	if root == nil || len(root.Children) == 0 {
		return nil, ErrEmpty
	}
	total := root.Total()
	if total <= 0 {
		return nil, ErrEmpty
	}
	if opts.Width <= 0 {
		opts.Width = 1200
	}
	if opts.RowHeight <= 0 {
		opts.RowHeight = 18
	}
	if opts.FontSize <= 0 {
		opts.FontSize = 12
	}
	if opts.PadTop <= 0 {
		opts.PadTop = 50
	}
	plotWidth := float64(opts.Width) - 20
	frames := layout(root, 0, 10, plotWidth, float64(total), 0)
	height := opts.PadTop + len(depths(frames))*opts.RowHeight + 30

	var b strings.Builder
	b.Grow(64 * 1024)
	fmt.Fprintf(&b, `<?xml version="1.0" encoding="UTF-8"?>
<svg xmlns="http://www.w3.org/2000/svg" width="%d" height="%d" viewBox="0 0 %d %d" font-family="Verdana,sans-serif" font-size="%d">
<title>%s</title>
<rect x="0" y="0" width="%d" height="%d" fill="#f8f8f8"/>
<text x="10" y="20" font-size="%d" fill="#333">%s</text>
<text x="10" y="36" fill="#666">%d samples, %d frames, depth %d</text>
`,
		opts.Width, height, opts.Width, height, opts.FontSize, escape(opts.Title),
		opts.Width, height, opts.FontSize+4, escape(opts.Title),
		total, len(frames), root.MaxDepth())
	for _, f := range frames {
		y := opts.PadTop + f.depth*opts.RowHeight
		pct := 100 * float64(f.value) / float64(total)
		color := frameColor(f.depth, pct)
		fmt.Fprintf(&b, `<g><title>%s (%d samples, %.2f%%)</title><rect x="%.2f" y="%d" width="%.2f" height="%d" fill="%s" stroke="#ffffff" stroke-width="0.5"/>`,
			escape(f.name), f.value, pct, f.x, y, f.w, opts.RowHeight-1, color)
		if f.w >= 40 {
			label := f.name
			maxChars := int(f.w/6.5) - 1
			if maxChars < 1 {
				maxChars = 1
			}
			if len(label) > maxChars {
				if maxChars > 2 {
					label = label[:maxChars-1] + "~"
				} else {
					label = ""
				}
			}
			if label != "" {
				fmt.Fprintf(&b, `<text x="%.2f" y="%d" fill="#111" font-size="%d">%s</text>`, f.x+3, y+opts.RowHeight-5, opts.FontSize, escape(label))
			}
		}
		b.WriteString("</g>\n")
	}
	fmt.Fprintf(&b, "</svg>\n")
	return []byte(b.String()), nil
}

func layout(n *Node, depth int, x, width, total float64, scale int) []frame {
	if total <= 0 || width <= 0 {
		return nil
	}
	cur := x
	out := []frame{{name: n.Name, value: n.Total(), x: x, w: width, depth: depth}}
	children := make([]*Node, 0, len(n.Children))
	for _, c := range n.Children {
		children = append(children, c)
	}
	sort.Slice(children, func(i, j int) bool {
		if children[i].Name != children[j].Name {
			return children[i].Name < children[j].Name
		}
		return false
	})
	for _, c := range children {
		w := width * float64(c.Total()) / total
		out = append(out, layout(c, depth+1, cur, w, float64(c.Total()), scale+1)...)
		cur += w
	}
	return out
}

func depths(frames []frame) []struct{} {
	max := 0
	for _, f := range frames {
		if f.depth > max {
			max = f.depth
		}
	}
	return make([]struct{}, max+1)
}

func frameColor(depth int, pct float64) string {
	hues := []int{18, 28, 210, 268, 330, 90, 160}
	h := hues[depth%len(hues)]
	s := 65 + int(pct*0.4)
	if s > 90 {
		s = 90
	}
	l := 55 - depth*2
	if l < 35 {
		l = 35
	}
	return fmt.Sprintf("hsl(%d, %d%%, %d%%)", h, s, l)
}

func escape(s string) string {
	r := strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&quot;", "'", "&apos;")
	return r.Replace(s)
}
