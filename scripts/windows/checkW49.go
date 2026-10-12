package main

type W49Input struct {
	Secpol string
}

func checkW49(ctx ScanContext) CheckResult {
	const code = "W-49"
	const description = "원격 시스템에서 강제로 시스템 종료"
	input, errs := loadW49Input(ctx)
	result := evalW49(input)
	result.Code = code
	result.Description = description
	return resultWithErrors(result, errs)
}

func loadW49Input(ctx ScanContext) (W49Input, []string) {
	var input W49Input
	var errs []string
	if output, err := runPowerShell(`
$ErrorActionPreference='Stop'; $path=Join-Path $env:TEMP ('secuwow-w49-'+[guid]::NewGuid().ToString()+'.inf')
try { secedit.exe /export /cfg $path /areas SECURITYPOLICY USER_RIGHTS /quiet | Out-Null; Get-Content -LiteralPath $path -Raw -ErrorAction Stop }
finally { if(Test-Path -LiteralPath $path){Remove-Item -LiteralPath $path -Force -ErrorAction SilentlyContinue} }
`); err != nil {
		errs = append(errs, err.Error())
	} else {
		input.Secpol = output
	}
	return input, errs
}

func evalW49(input W49Input) CheckResult {
	rawConfig := buildRawConfig("secpol", input.Secpol)
	policy := input.Secpol
	if policyUnavailable(policy) || policyValue(policy, "SeRemoteShutdownPrivilege") == "" {
		return interviewResult("원격 시스템 강제 종료 권한을 수집할 수 없습니다.", rawConfig)
	}
	if onlyAllowedSIDs(policySIDs(policy, "SeRemoteShutdownPrivilege"), "S-1-5-32-544") {
		return goodResult("원격 시스템 강제 종료 권한이 Administrators로 제한됩니다.", rawConfig)
	}
	return vulnerableResult("SeRemoteShutdownPrivilege="+policyValue(policy, "SeRemoteShutdownPrivilege"), configLine(policy, "SeRemoteShutdownPrivilege"), rawConfig)
}
