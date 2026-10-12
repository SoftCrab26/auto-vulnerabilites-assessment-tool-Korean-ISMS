package main

type W53Input struct {
	Secpol string
}

func checkW53(ctx ScanContext) CheckResult {
	const code = "W-53"
	const description = "이동식 미디어 포맷 및 꺼내기 허용"
	input, errs := loadW53Input(ctx)
	result := evalW53(input)
	result.Code = code
	result.Description = description
	return resultWithErrors(result, errs)
}

func loadW53Input(ctx ScanContext) (W53Input, []string) {
	var input W53Input
	var errs []string
	if output, err := runPowerShell(`
$ErrorActionPreference='Stop'; $path=Join-Path $env:TEMP ('secuwow-w53-'+[guid]::NewGuid().ToString()+'.inf')
try { secedit.exe /export /cfg $path /areas SECURITYPOLICY USER_RIGHTS /quiet | Out-Null; Get-Content -LiteralPath $path -Raw -ErrorAction Stop }
finally { if(Test-Path -LiteralPath $path){Remove-Item -LiteralPath $path -Force -ErrorAction SilentlyContinue} }
`); err != nil {
		errs = append(errs, err.Error())
	} else {
		input.Secpol = output
	}
	return input, errs
}

func evalW53(input W53Input) CheckResult {
	rawConfig := buildRawConfig("secpol", input.Secpol)
	policy := input.Secpol
	if policyUnavailable(policy) {
		return interviewResult("이동식 미디어 포맷 및 꺼내기 권한을 수집할 수 없습니다.", rawConfig)
	}
	if policyValue(policy, "AllocateDASD") == "" {
		return goodResult("AllocateDASD가 별도 지정되지 않아 Windows 기본값인 Administrators 제한이 적용됩니다.", rawConfig)
	}
	if onlyAllowedSIDs(policySIDs(policy, "AllocateDASD"), "S-1-5-32-544") {
		return goodResult("이동식 미디어 포맷 및 꺼내기 권한이 Administrators로 제한됩니다.", rawConfig)
	}
	return vulnerableResult("AllocateDASD="+policyValue(policy, "AllocateDASD"), configLine(policy, "AllocateDASD"), rawConfig)
}
