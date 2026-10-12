package main

import (
	"strconv"
	"strings"
)

type W09Input struct {
	SecurityPolicy string
}

func checkW09(ctx ScanContext) CheckResult {
	const code = "W-09"
	const description = "비밀번호 관리정책 설정"
	input, errs := loadW09Input()
	result := evalW09(input)
	result.Code = code
	result.Description = description
	return resultWithErrors(result, errs)
}

func loadW09Input() (W09Input, []string) {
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
		return W09Input{}, []string{err.Error()}
	}
	return W09Input{SecurityPolicy: policy}, nil
}

func evalW09(input W09Input) CheckResult {
	policy := input.SecurityPolicy
	if policyUnavailable(policy) || policyValue(policy, "MinimumPasswordLength") == "" || policyValue(policy, "MinimumPasswordAge") == "" || policyValue(policy, "MaximumPasswordAge") == "" || policyValue(policy, "PasswordHistorySize") == "" || policyValue(policy, "PasswordComplexity") == "" {
		return interviewResult("비밀번호 관리 정책의 전체 값을 수집할 수 없습니다.", policy)
	}
	minLength, minAge, maxAge := intValue(policyValue(policy, "MinimumPasswordLength"), -1), intValue(policyValue(policy, "MinimumPasswordAge"), -1), intValue(policyValue(policy, "MaximumPasswordAge"), -1)
	history, complexity := intValue(policyValue(policy, "PasswordHistorySize"), -1), policyValue(policy, "PasswordComplexity")
	if minLength >= 8 && minAge >= 1 && maxAge > 0 && maxAge <= 90 && history >= 4 && complexity == "1" {
		return goodResult("최소길이="+strconv.Itoa(minLength)+", 최소기간="+strconv.Itoa(minAge)+", 최대기간="+strconv.Itoa(maxAge)+", 기억="+strconv.Itoa(history)+", 복잡성="+complexity, policy)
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
	processed := "최소길이=" + strconv.Itoa(minLength) + ", 최소기간=" + strconv.Itoa(minAge) + ", 최대기간=" + strconv.Itoa(maxAge) + ", 기억=" + strconv.Itoa(history) + ", 복잡성=" + complexity
	return vulnerableResult(processed, strings.Join(vulnerableLines, "\n"), policy)
}
