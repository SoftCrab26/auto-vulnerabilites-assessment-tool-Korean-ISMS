package main

import "strings"

type W40Input struct {
	Secpol      string
	AuditPolicy string
}

func checkW40(ctx ScanContext) CheckResult {
	const code = "W-40"
	const description = "정책에 따른 시스템 로깅 설정"
	input, hasData, err := loadW40Input(ctx)
	return newCheckResultBuilder(evalW40(input)).
		withError(err, hasData).
		withCheck(code, description).
		build()
}

func loadW40Input(ctx ScanContext) (W40Input, bool, error) {
	var input W40Input
	var err error
	hasData := false
	if output, commandErr := runPowerShell(`
$ErrorActionPreference='Stop'; $path=Join-Path $env:TEMP ('secuwow-w40-'+[guid]::NewGuid().ToString()+'.inf')
try { secedit.exe /export /cfg $path /areas SECURITYPOLICY USER_RIGHTS /quiet | Out-Null; Get-Content -LiteralPath $path -Raw -ErrorAction Stop }
finally { if(Test-Path -LiteralPath $path){Remove-Item -LiteralPath $path -Force -ErrorAction SilentlyContinue} }
`); commandErr != nil {
		err = appendError(err, commandErr)
	} else {
		input.Secpol = output
		hasData = true
	}
	if output, commandErr := runPowerShell(`
$ErrorActionPreference='Stop'
auditpol.exe /get /category:*
`); commandErr != nil {
		err = appendError(err, commandErr)
	} else {
		input.AuditPolicy = output
		hasData = true
	}
	return input, hasData, err
}

func evalW40(input W40Input) CheckResult {
	rawConfig := buildRawConfig("secpol", input.Secpol, "auditPolicy", input.AuditPolicy)
	policy := input.Secpol
	if policyUnavailable(policy) {
		return interviewResult("auditPolicy=<unavailable>", rawConfig)
	}
	requiredAudits := []struct {
		name     string
		required int
	}{
		{"AuditAccountManage", 2},
		{"AuditAccountLogon", 3},
		{"AuditPrivilegeUse", 3},
		{"AuditDSAccess", 2},
		{"AuditLogonEvents", 3},
		{"AuditPolicyChange", 3},
	}
	var missing, processedLines []string
	for _, audit := range requiredAudits {
		textValue := policyValue(policy, audit.name)
		processedLines = append(processedLines, audit.name+"="+textValue)
		value := intValue(textValue, -1)
		if value < 0 || value&audit.required != audit.required {
			missing = append(missing, audit.name+"="+policyValue(policy, audit.name))
		}
	}
	if len(missing) == 0 {
		return goodResult(strings.Join(processedLines, "\n"), rawConfig)
	}
	return vulnerableResult(strings.Join(processedLines, "\n"), strings.Join(missing, "\n"), rawConfig)
}
