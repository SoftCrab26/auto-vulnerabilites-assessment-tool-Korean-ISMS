package main

import "strings"

type Status int

const (
	StatusGood Status = iota
	StatusVulnerable
	StatusInterview
	StatusManual
	StatusNotApplicable
	StatusError
)

type CheckResult struct {
	RawConfig        string `json:"RawConfig"`
	VulnerableConfig string `json:"VulnerableConfig"`
	ErrMsg           string `json:"ErrMsg"`
	Description      string `json:"Description"`
	Status           Status `json:"Status"`
	ProcessedConfig  string `json:"ProcessedConfig"`
	Code             string `json:"Code"`
}

func goodResult(processed, raw string) CheckResult {
	return CheckResult{Status: StatusGood, RawConfig: raw, ProcessedConfig: processed}
}

func vulnerableResult(processed, vulnerableConfig, raw string) CheckResult {
	return CheckResult{Status: StatusVulnerable, RawConfig: raw, ProcessedConfig: processed, VulnerableConfig: vulnerableConfig}
}

func interviewResult(processed, raw string) CheckResult {
	return CheckResult{Status: StatusInterview, RawConfig: raw, ProcessedConfig: processed}
}

func notApplicableResult(processed, raw string) CheckResult {
	return CheckResult{Status: StatusNotApplicable, RawConfig: raw, ProcessedConfig: processed}
}

func configLine(raw, name string) string {
	prefix := strings.ToLower(name) + " ="
	for _, line := range strings.Split(raw, "\n") {
		if strings.HasPrefix(strings.ToLower(strings.TrimSpace(line)), prefix) {
			return line
		}
	}
	return ""
}

func buildRawConfig(keyValues ...string) string {
	lines := make([]string, 0, len(keyValues)/2)
	for index := 0; index+1 < len(keyValues); index += 2 {
		lines = append(lines, keyValues[index]+"="+keyValues[index+1])
	}
	return strings.Join(lines, "\n")
}

func resultWithErrors(result CheckResult, errs []string) CheckResult {
	unique := make([]string, 0, len(errs))
	seen := make(map[string]struct{}, len(errs))
	for _, message := range errs {
		message = strings.TrimSpace(message)
		if message == "" {
			continue
		}
		if _, exists := seen[message]; exists {
			continue
		}
		seen[message] = struct{}{}
		unique = append(unique, message)
	}
	if len(unique) == 0 {
		return result
	}
	err := strings.Join(unique, "\n")
	if result.ErrMsg == "" {
		result.ErrMsg = err
	} else {
		result.ErrMsg += "\n" + err
	}
	result.Status = StatusError
	return result
}
