package main

type W49Input struct {
	Secpol string
}

func checkW49(ctx ScanContext) CheckResult {
	const code = "W-49"
	const description = "원격 시스템에서 강제로 시스템 종료"
	input, hasData, err := loadW49Input(ctx)
	return newCheckResultBuilder(evalW49(input)).
		withError(err, hasData).
		withCheck(code, description).
		build()
}

func loadW49Input(ctx ScanContext) (W49Input, bool, error) {
	var input W49Input
	var err error
	hasData := false
	if output, commandErr := runPowerShell(`
$ErrorActionPreference='Stop'; $path=Join-Path $env:TEMP ('secuwow-w49-'+[guid]::NewGuid().ToString()+'.inf')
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

func evalW49(input W49Input) CheckResult {
	rawConfig := buildRawConfig("secpol", input.Secpol)
	policy := input.Secpol
	processed := configLine(policy, "SeRemoteShutdownPrivilege")
	if policyUnavailable(policy) || policyValue(policy, "SeRemoteShutdownPrivilege") == "" {
		return interviewResult("SeRemoteShutdownPrivilege=<unavailable>", rawConfig)
	}
	if onlyAllowedSIDs(policySIDs(policy, "SeRemoteShutdownPrivilege"), "S-1-5-32-544") {
		return goodResult(processed, rawConfig)
	}
	return vulnerableResult(processed, processed, rawConfig)
}
