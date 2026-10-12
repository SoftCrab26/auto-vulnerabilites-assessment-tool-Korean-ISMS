package main

import (
	"context"
	"fmt"
	"os/exec"
	"strings"
	"time"
)

func runPowerShell(script string) (string, error) {
	var failures []string
	for _, executable := range []string{"powershell.exe", "powershell", "pwsh.exe", "pwsh"} {
		commandContext, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
		command := exec.CommandContext(commandContext, executable, "-NoLogo", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", script)
		output, err := command.CombinedOutput()
		cancel()
		if err == nil {
			return strings.TrimSpace(string(output)), nil
		}
		failures = append(failures, fmt.Sprintf("%s: %s", executable, strings.TrimSpace(string(output))))
	}
	return "", fmt.Errorf("PowerShell is unavailable or the inventory command failed (%s)", strings.Join(failures, "; "))
}

func isDisabled(service string) bool {
	service = strings.ToLower(strings.TrimSpace(service))
	return service == "not_installed" || strings.Contains(service, "stopped") || strings.Contains(service, "disabled")
}

func evidenceUnavailable(value string) bool {
	value = strings.TrimSpace(value)
	return value == "" || evidenceFailed(value)
}

func evidenceFailed(value string) bool {
	value = strings.TrimSpace(value)
	return value == "__UNAVAILABLE__" || strings.HasPrefix(value, "ERROR:")
}

func registryMissing(value string) bool {
	return strings.TrimSpace(value) == "__MISSING__"
}

func registryNotSet(value string) bool {
	value = strings.TrimSpace(value)
	return value == "" || value == "__MISSING__" || value == "__EMPTY__"
}

func policyUnavailable(policy string) bool {
	return evidenceUnavailable(policy)
}

func intValue(value string, fallback int) int {
	var parsed int
	if _, err := fmt.Sscanf(strings.TrimSpace(value), "%d", &parsed); err != nil {
		return fallback
	}
	return parsed
}

func allLinesContain(value string, expected string) bool {
	lines := nonEmptyLines(value)
	if len(lines) == 0 {
		return false
	}
	for _, line := range lines {
		if !strings.Contains(strings.ToLower(line), strings.ToLower(expected)) {
			return false
		}
	}
	return true
}

func hasLineEqual(value string, expected string) bool {
	for _, line := range nonEmptyLines(value) {
		if strings.EqualFold(strings.TrimSpace(line), strings.TrimSpace(expected)) {
			return true
		}
	}
	return false
}

func nonEmptyLines(value string) []string {
	var lines []string
	for _, line := range strings.Split(value, "\n") {
		if line = strings.TrimSpace(line); line != "" {
			lines = append(lines, line)
		}
	}
	return lines
}

func policyValue(policy, name string) string {
	needle := strings.ToLower(name) + " ="
	for _, line := range nonEmptyLines(policy) {
		if strings.HasPrefix(strings.ToLower(line), needle) {
			return strings.TrimSpace(strings.SplitN(line, "=", 2)[1])
		}
	}
	return ""
}

func policySIDs(policy, name string) []string {
	value := strings.TrimSpace(policyValue(policy, name))
	if value == "" {
		return nil
	}
	parts := strings.Split(value, ",")
	for index := range parts {
		parts[index] = strings.TrimSpace(strings.TrimPrefix(parts[index], "*"))
	}
	return parts
}

func onlyAllowedSIDs(actual []string, allowed ...string) bool {
	if len(actual) == 0 {
		return false
	}
	allowedSet := make(map[string]bool, len(allowed))
	for _, sid := range allowed {
		allowedSet[strings.ToLower(sid)] = true
	}
	for _, sid := range actual {
		if !allowedSet[strings.ToLower(sid)] {
			return false
		}
	}
	return true
}
