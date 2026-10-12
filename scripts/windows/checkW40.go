package main

import "strings"

type W40Input struct {
	Secpol      string
	AuditPolicy string
}

func checkW40(ctx ScanContext) CheckResult {
	const code = "W-40"
	const description = "정책에 따른 시스템 로깅 설정"
	input, errs := loadW40Input(ctx)
	result := evalW40(input)
	result.Code = code
	result.Description = description
	return resultWithErrors(result, errs)
}

func loadW40Input(ctx ScanContext) (W40Input, []string) {
	var input W40Input
	var errs []string
	if output, err := runPowerShell(`
$ErrorActionPreference='Stop'; $path=Join-Path $env:TEMP ('secuwow-w40-'+[guid]::NewGuid().ToString()+'.inf')
try { secedit.exe /export /cfg $path /areas SECURITYPOLICY USER_RIGHTS /quiet | Out-Null; Get-Content -LiteralPath $path -Raw -ErrorAction Stop }
finally { if(Test-Path -LiteralPath $path){Remove-Item -LiteralPath $path -Force -ErrorAction SilentlyContinue} }
`); err != nil {
		errs = append(errs, err.Error())
	} else {
		input.Secpol = output
	}
	if output, err := runPowerShell(`
$ErrorActionPreference='Stop'
auditpol.exe /get /category:*
`); err != nil {
		errs = append(errs, err.Error())
	} else {
		input.AuditPolicy = output
	}
	return input, errs
}

func evalW40(input W40Input) CheckResult {
	rawConfig := buildRawConfig("secpol", input.Secpol, "auditPolicy", input.AuditPolicy)
	policy := input.Secpol
	if policyUnavailable(policy) {
		return interviewResult("감사 정책을 수집할 수 없습니다.", rawConfig)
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
	var missing []string
	for _, audit := range requiredAudits {
		value := intValue(policyValue(policy, audit.name), -1)
		if value < 0 || value&audit.required != audit.required {
			missing = append(missing, audit.name+"="+policyValue(policy, audit.name))
		}
	}
	if len(missing) == 0 {
		return goodResult("가이드 권고 감사 정책 6개 항목이 모두 설정되어 있습니다.", rawConfig)
	}
	return vulnerableResult("미흡 감사 정책: "+strings.Join(missing, ", "), strings.Join(missing, "\n"), rawConfig)
}
