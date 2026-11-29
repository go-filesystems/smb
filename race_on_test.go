//go:build race

package smb_test

// The race detector adds allocations of its own; the allocation budgets hold
// for ordinary builds.
const raceOn = true
