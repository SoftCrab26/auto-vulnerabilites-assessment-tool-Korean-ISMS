package main

import "strings"

func versionAtLeast(os string, major int) bool {
	parts := strings.Split(os, "|")
	if len(parts) < 2 {
		return false
	}
	return intValue(strings.Split(parts[1], ".")[0], -1) >= major
}
