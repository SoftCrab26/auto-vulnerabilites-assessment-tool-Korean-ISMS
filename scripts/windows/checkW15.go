package main

import "strings"

type W15Input struct {
	Os     string
	Secpol string
}

func checkW15(ctx ScanContext) CheckResult {
	const code = "W-15"
	const description = "사용자 개인키 사용 시 암호 입력"
	input, errs := loadW15Input(ctx)
	result := evalW15(input)
	result.Code = code
	result.Description = description
	return resultWithErrors(result, errs)
}

func loadW15Input(ctx ScanContext) (W15Input, []string) {
	var input W15Input
	var errs []string
	if output, err := runPowerShell(`
$ErrorActionPreference='Stop'
Get-CimInstance Win32_OperatingSystem | ForEach-Object { $_.Caption + '|' + $_.Version + '|' + $_.BuildNumber }
`); err != nil {
		errs = append(errs, err.Error())
	} else {
		input.Os = output
	}
	if output, err := runPowerShell(`
$ErrorActionPreference='Stop'; $path=Join-Path $env:TEMP ('secuwow-w15-'+[guid]::NewGuid().ToString()+'.inf')
try { secedit.exe /export /cfg $path /areas SECURITYPOLICY USER_RIGHTS /quiet | Out-Null; Get-Content -LiteralPath $path -Raw -ErrorAction Stop }
finally { if(Test-Path -LiteralPath $path){Remove-Item -LiteralPath $path -Force -ErrorAction SilentlyContinue} }
`); err != nil {
		errs = append(errs, err.Error())
	} else {
		input.Secpol = output
	}
	return input, errs
}

func evalW15(input W15Input) CheckResult {
	rawConfig := buildRawConfig("os", input.Os, "secpol", input.Secpol)
	policy := input.Secpol
	if !evidenceUnavailable(input.Os) && !strings.Contains(strings.ToLower(input.Os), "windows server") {
		return notApplicableResult("W-15는 Windows Server 2016 이상에 적용합니다.", rawConfig)
	}
	if !evidenceUnavailable(input.Os) && !versionAtLeast(input.Os, 10) {
		return notApplicableResult("W-15는 Windows Server 2016 이상에 적용합니다.", rawConfig)
	}
	if policyValue(policy, "ForceKeyProtection") == "2" {
		return goodResult("개인 키 사용 시 매번 암호 입력이 설정되어 있습니다.", rawConfig)
	}
	return interviewResult("ForceKeyProtection="+policyValue(policy, "ForceKeyProtection")+"입니다. 사용자 개인 키 보호 방식을 확인해야 합니다.", rawConfig)
}
