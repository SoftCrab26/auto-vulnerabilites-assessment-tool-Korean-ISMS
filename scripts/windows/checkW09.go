package main

import (
	"strings"
)

type W09Input struct {
	SecurityPolicy string
}

func checkW09(ctx ScanContext) CheckResult {
	const code = "W-09"
	const description = "비밀번호 관리정책 설정"
	input, hasData, err := loadW09Input()
	return newCheckResultBuilder(evalW09(input)).
		withError(err, hasData).
		withCheck(code, description).
		build()
}

func loadW09Input() (W09Input, bool, error) {
	const script = `
$ErrorActionPreference = 'Stop'
$path = Join-Path $env:TEMP ('secuwow-w09-' + [guid]::NewGuid().ToString() + '.inf')
try {
  secedit.exe /export /cfg $path /areas SECURITYPOLICY /quiet | Out-Null
  Get-Content -LiteralPath $path -Raw -ErrorAction Stop
} finally {
  if (Test-Path -LiteralPath $path) { Remove-Item -LiteralPath $path -Force -ErrorAction SilentlyContinue }
}
`
	policy, err := runPowerShell(script)
	if err != nil {
		return W09Input{}, false, err
	}
	return W09Input{SecurityPolicy: policy}, true, nil
}

func evalW09(input W09Input) CheckResult {
	policy := input.SecurityPolicy
	processed := buildRawConfig(
		"MinimumPasswordLength", policyValue(policy, "MinimumPasswordLength"),
		"MinimumPasswordAge", policyValue(policy, "MinimumPasswordAge"),
		"MaximumPasswordAge", policyValue(policy, "MaximumPasswordAge"),
		"PasswordHistorySize", policyValue(policy, "PasswordHistorySize"),
		"PasswordComplexity", policyValue(policy, "PasswordComplexity"),
	)
	if policyUnavailable(policy) || policyValue(policy, "MinimumPasswordLength") == "" || policyValue(policy, "MinimumPasswordAge") == "" || policyValue(policy, "MaximumPasswordAge") == "" || policyValue(policy, "PasswordHistorySize") == "" || policyValue(policy, "PasswordComplexity") == "" {
		return interviewResult(processed, policy)
	}
	processed = strings.Join([]string{
		configLine(policy, "MinimumPasswordLength"),
		configLine(policy, "MinimumPasswordAge"),
		configLine(policy, "MaximumPasswordAge"),
		configLine(policy, "PasswordHistorySize"),
		configLine(policy, "PasswordComplexity"),
	}, "\n")
	minLength, minAge, maxAge := intValue(policyValue(policy, "MinimumPasswordLength"), -1), intValue(policyValue(policy, "MinimumPasswordAge"), -1), intValue(policyValue(policy, "MaximumPasswordAge"), -1)
	history, complexity := intValue(policyValue(policy, "PasswordHistorySize"), -1), policyValue(policy, "PasswordComplexity")
	if minLength >= 8 && minAge >= 1 && maxAge > 0 && maxAge <= 90 && history >= 4 && complexity == "1" {
		return goodResult(processed, policy)
	}
	var vulnerableLines []string
	if minLength < 8 {
		vulnerableLines = append(vulnerableLines, configLine(policy, "MinimumPasswordLength"))
	}
	if minAge < 1 {
		vulnerableLines = append(vulnerableLines, configLine(policy, "MinimumPasswordAge"))
	}
	if maxAge <= 0 || maxAge > 90 {
		vulnerableLines = append(vulnerableLines, configLine(policy, "MaximumPasswordAge"))
	}
	if history < 4 {
		vulnerableLines = append(vulnerableLines, configLine(policy, "PasswordHistorySize"))
	}
	if complexity != "1" {
		vulnerableLines = append(vulnerableLines, configLine(policy, "PasswordComplexity"))
	}
	return vulnerableResult(processed, strings.Join(vulnerableLines, "\n"), policy)
}
