package main

type W11Input struct{ SecurityPolicy string }

func checkW11(ctx ScanContext) CheckResult {
	const code = "W-11"
	const description = "로컬 로그온 허용"
	input, errs := loadW11Input()
	result := evalW11(input)
	result.Code, result.Description = code, description
	return resultWithErrors(result, errs)
}

func loadW11Input() (W11Input, []string) {
	const script = `
$ErrorActionPreference='Stop'; $path=Join-Path $env:TEMP ('secuwow-w11-'+[guid]::NewGuid().ToString()+'.inf')
try { secedit.exe /export /cfg $path /areas USER_RIGHTS /quiet | Out-Null; Get-Content -LiteralPath $path -Raw -ErrorAction Stop }
finally { if(Test-Path -LiteralPath $path){Remove-Item -LiteralPath $path -Force -ErrorAction SilentlyContinue} }
`
	output, err := runPowerShell(script)
	if err != nil {
		return W11Input{}, []string{err.Error()}
	}
	return W11Input{SecurityPolicy: output}, nil
}

func evalW11(input W11Input) CheckResult {
	policy := input.SecurityPolicy
	if policyUnavailable(policy) || policyValue(policy, "SeInteractiveLogonRight") == "" {
		return interviewResult("로컬 로그온 허용 정책을 수집할 수 없습니다.", policy)
	}
	if onlyAllowedSIDs(policySIDs(policy, "SeInteractiveLogonRight"), "S-1-5-32-544", "S-1-5-17") {
		return goodResult("로컬 로그온 허용 대상이 Administrators/IUSR로 제한됩니다.", policy)
	}
	return vulnerableResult("SeInteractiveLogonRight="+policyValue(policy, "SeInteractiveLogonRight"), configLine(policy, "SeInteractiveLogonRight"), policy)
}
