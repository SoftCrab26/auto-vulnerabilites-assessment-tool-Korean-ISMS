package main

// ScanContext contains only evidence intentionally shared by all checks.
type ScanContext struct {
	Services   map[string]WindowsService
	ServiceErr error
}
