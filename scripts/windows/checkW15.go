package main

import "strings"

type W15Input struct {
	Os     string
	Secpol string
}

func checkW15(ctx ScanContext) CheckResult {
	const code = "W-15"
	const description = "사용자 개인키 사용 시 암호 입력"
	input, hasData, err := loadW15Input(ctx)
	return newCheckResultBuilder(evalW15(input)).
		withError(err, hasData).
		withCheck(code, description).
		build()
}

func loadW15Input(ctx ScanContext) (W15Input, bool, error) {
	var input W15Input
	var err error
	hasData := false
	if output, commandErr := runPowerShell(`
$ErrorActionPreference='Stop'
Get-CimInstance Win32_OperatingSystem | ForEach-Object { $_.Caption + '|' + $_.Version + '|' + $_.BuildNumber }
`); commandErr != nil {
		err = appendError(err, commandErr)
	} else {
		input.Os = output
		hasData = true
	}
	if output, commandErr := runPowerShell(`
$ErrorActionPreference='Stop'; $path=Join-Path $env:TEMP ('secuwow-w15-'+[guid]::NewGuid().ToString()+'.inf')
try { secedit.exe /export /cfg $path /areas SECURITYPOLICY USER_RIGHTS /quiet | Out-Null; Get-Content -LiteralPath $path -Raw -ErrorAction Stop }
finally { if(Test-Path -LiteralPath $path){Remove-Item -LiteralPath $path -Force -ErrorAction SilentlyContinue} }
`); commandErr != nil {
		err = appendError(err, commandErr)
	} else {
		input.Secpol = output
		hasData = true
	}
	return input, hasData, err
}

func evalW15(input W15Input) CheckResult {
	rawConfig := buildRawConfig("os", input.Os, "secpol", input.Secpol)
	policy := input.Secpol
	processed := buildRawConfig("os", input.Os, "ForceKeyProtection", policyValue(policy, "ForceKeyProtection"))
	if !evidenceUnavailable(input.Os) && !strings.Contains(strings.ToLower(input.Os), "windows server") {
		return notApplicableResult(processed, rawConfig)
	}
	if !evidenceUnavailable(input.Os) && !versionAtLeast(input.Os, 10) {
		return notApplicableResult(processed, rawConfig)
	}
	if policyValue(policy, "ForceKeyProtection") == "2" {
		return goodResult(processed, rawConfig)
	}
	return interviewResult(processed, rawConfig)
}
