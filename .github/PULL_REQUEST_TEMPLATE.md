# Pull request

## What changed

One or two sentences naming the behavior that changed.

## Why

The constraint, defect, or requirement that makes the change necessary.

## Evidence

Commands run and their output. For performance changes, include the benchmark
command and the machine facts (CPU, core count, RAM, kernel, Go version).

## Checklist

- [ ] `make lint` passes.
- [ ] `make test` passes with `-race`.
- [ ] New behavior has a test.
- [ ] docs/ is updated when behavior changes.
- [ ] No kernel-level claim without a command that was actually run.
