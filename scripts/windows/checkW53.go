package main

type W53Input struct {
	Secpol string
}

func checkW53(ctx ScanContext) CheckResult {
	const code = "W-53"
	const description = "이동식 미디어 포맷 및 꺼내기 허용"
	input, hasData, err := loadW53Input(ctx)
	return newCheckResultBuilder(evalW53(input)).
		withError(err, hasData).
		withCheck(code, description).
		build()
}

func loadW53Input(ctx ScanContext) (W53Input, bool, error) {
	var input W53Input
	var err error
	hasData := false
	if output, commandErr := runPowerShell(`
$ErrorActionPreference='Stop'; $path=Join-Path $env:TEMP ('secuwow-w53-'+[guid]::NewGuid().ToString()+'.inf')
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

func evalW53(input W53Input) CheckResult {
	rawConfig := buildRawConfig("secpol", input.Secpol)
	policy := input.Secpol
	processed := configLine(policy, "AllocateDASD")
	if policyUnavailable(policy) {
		return interviewResult("AllocateDASD=<unavailable>", rawConfig)
	}
	if policyValue(policy, "AllocateDASD") == "" {
		return goodResult("AllocateDASD=<not-configured>", rawConfig)
	}
	if onlyAllowedSIDs(policySIDs(policy, "AllocateDASD"), "S-1-5-32-544") {
		return goodResult(processed, rawConfig)
	}
	return vulnerableResult(processed, processed, rawConfig)
}
