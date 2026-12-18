//go:build !linux

package main

// isTerminal is false outside Linux (npme runs in a Linux container): npme restore then needs --yes.
func isTerminal(int) bool { return false }
