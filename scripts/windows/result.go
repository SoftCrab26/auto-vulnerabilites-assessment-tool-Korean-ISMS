package main

import (
	"errors"
	"strings"
)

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

type checkResultBuilder struct {
	result CheckResult
}

func newCheckResultBuilder(result CheckResult) *checkResultBuilder {
	return &checkResultBuilder{result: result}
}

func (builder *checkResultBuilder) withError(err error, hasData bool) *checkResultBuilder {
	if err == nil {
		return builder
	}
	if !hasData {
		builder.result = errorResult(builder.result.ProcessedConfig, builder.result.RawConfig, err.Error())
		return builder
	}
	builder.result.ErrMsg = err.Error()
	return builder
}

func (builder *checkResultBuilder) withCheck(code, description string) *checkResultBuilder {
	builder.result.Code = code
	builder.result.Description = description
	return builder
}

func (builder *checkResultBuilder) build() CheckResult {
	return builder.result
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

func errorResult(processed, raw, errMsg string) CheckResult {
	return CheckResult{Status: StatusError, RawConfig: raw, ProcessedConfig: processed, ErrMsg: errMsg}
}

func appendError(current, next error) error {
	if next == nil {
		return current
	}
	if current == nil {
		return next
	}
	for _, message := range strings.Split(current.Error(), "\n") {
		if strings.TrimSpace(message) == strings.TrimSpace(next.Error()) {
			return current
		}
	}
	return errors.Join(current, next)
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
