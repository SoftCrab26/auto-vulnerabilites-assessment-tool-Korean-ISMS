package main

import (
	"strconv"
	"strings"
)

type W08Input struct {
	SecurityPolicy string
}

func checkW08(ctx ScanContext) CheckResult {
	const code = "W-08"
	const description = "계정 잠금 기간 설정"
	input, errs := loadW08Input()
	result := evalW08(input)
	result.Code = code
	result.Description = description
	return resultWithErrors(result, errs)
}

func loadW08Input() (W08Input, []string) {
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
		return W08Input{}, []string{err.Error()}
	}
	return W08Input{SecurityPolicy: policy}, nil
}

func evalW08(input W08Input) CheckResult {
	policy := input.SecurityPolicy
	if policyValue(policy, "LockoutBadCount") == "0" {
		return vulnerableResult("계정 잠금 임계값=0, 계정 잠금이 비활성화되어 있습니다.", configLine(policy, "LockoutBadCount"), policy)
	}
	if policyUnavailable(policy) || policyValue(policy, "LockoutDuration") == "" || policyValue(policy, "ResetLockoutCount") == "" {
		return interviewResult("계정 잠금 기간 정책을 수집할 수 없습니다.", policy)
	}
	duration, reset := intValue(policyValue(policy, "LockoutDuration"), -1), intValue(policyValue(policy, "ResetLockoutCount"), -1)
	if duration >= 60 && reset >= 60 {
		return goodResult("계정 잠금 기간="+strconv.Itoa(duration)+", 재설정 기간="+strconv.Itoa(reset), policy)
	}
	var vulnerableLines []string
	if duration < 60 {
		vulnerableLines = append(vulnerableLines, configLine(policy, "LockoutDuration"))
	}
	if reset < 60 {
		vulnerableLines = append(vulnerableLines, configLine(policy, "ResetLockoutCount"))
	}
	return vulnerableResult("계정 잠금 기간="+strconv.Itoa(duration)+", 재설정 기간="+strconv.Itoa(reset), strings.Join(vulnerableLines, "\n"), policy)
}
