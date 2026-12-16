package main

import (
	"strings"
)

type W08Input struct {
	SecurityPolicy string
}

func checkW08(ctx ScanContext) CheckResult {
	const code = "W-08"
	const description = "계정 잠금 기간 설정"
	input, hasData, err := loadW08Input()
	return newCheckResultBuilder(evalW08(input)).
		withError(err, hasData).
		withCheck(code, description).
		build()
}

func loadW08Input() (W08Input, bool, error) {
	const script = `
$ErrorActionPreference = 'Stop'
$path = Join-Path $env:TEMP ('secuwow-w08-' + [guid]::NewGuid().ToString() + '.inf')
try {
  secedit.exe /export /cfg $path /areas SECURITYPOLICY /quiet | Out-Null
  Get-Content -LiteralPath $path -Raw -ErrorAction Stop
} finally {
  if (Test-Path -LiteralPath $path) { Remove-Item -LiteralPath $path -Force -ErrorAction SilentlyContinue }
}
`
	policy, err := runPowerShell(script)
	if err != nil {
		return W08Input{}, false, err
	}
	return W08Input{SecurityPolicy: policy}, true, nil
}

func evalW08(input W08Input) CheckResult {
	policy := input.SecurityPolicy
	if policyValue(policy, "LockoutBadCount") == "0" {
		processed := configLine(policy, "LockoutBadCount")
		return vulnerableResult(processed, processed, policy)
	}
	if policyUnavailable(policy) || policyValue(policy, "LockoutDuration") == "" || policyValue(policy, "ResetLockoutCount") == "" {
		return interviewResult("LockoutDuration="+policyValue(policy, "LockoutDuration")+"\nResetLockoutCount="+policyValue(policy, "ResetLockoutCount"), policy)
	}
	duration, reset := intValue(policyValue(policy, "LockoutDuration"), -1), intValue(policyValue(policy, "ResetLockoutCount"), -1)
	processed := configLine(policy, "LockoutDuration") + "\n" + configLine(policy, "ResetLockoutCount")
	if duration >= 60 && reset >= 60 {
		return goodResult(processed, policy)
	}
	var vulnerableLines []string
	if duration < 60 {
		vulnerableLines = append(vulnerableLines, configLine(policy, "LockoutDuration"))
	}
	if reset < 60 {
		vulnerableLines = append(vulnerableLines, configLine(policy, "ResetLockoutCount"))
	}
	return vulnerableResult(processed, strings.Join(vulnerableLines, "\n"), policy)
}
