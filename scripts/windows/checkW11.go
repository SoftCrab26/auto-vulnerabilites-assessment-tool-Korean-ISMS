package main

type W11Input struct{ SecurityPolicy string }

func checkW11(ctx ScanContext) CheckResult {
	const code = "W-11"
	const description = "로컬 로그온 허용"
	input, hasData, err := loadW11Input()
	return newCheckResultBuilder(evalW11(input)).
		withError(err, hasData).
		withCheck(code, description).
		build()
}

func loadW11Input() (W11Input, bool, error) {
	const script = `
$ErrorActionPreference='Stop'; $path=Join-Path $env:TEMP ('secuwow-w11-'+[guid]::NewGuid().ToString()+'.inf')
try { secedit.exe /export /cfg $path /areas USER_RIGHTS /quiet | Out-Null; Get-Content -LiteralPath $path -Raw -ErrorAction Stop }
finally { if(Test-Path -LiteralPath $path){Remove-Item -LiteralPath $path -Force -ErrorAction SilentlyContinue} }
`
	output, err := runPowerShell(script)
	if err != nil {
		return W11Input{}, false, err
	}
	return W11Input{SecurityPolicy: output}, true, nil
}

func evalW11(input W11Input) CheckResult {
	policy := input.SecurityPolicy
	processed := configLine(policy, "SeInteractiveLogonRight")
	if policyUnavailable(policy) || policyValue(policy, "SeInteractiveLogonRight") == "" {
		return interviewResult("SeInteractiveLogonRight=<unavailable>", policy)
	}
	if onlyAllowedSIDs(policySIDs(policy, "SeInteractiveLogonRight"), "S-1-5-32-544", "S-1-5-17") {
		return goodResult(processed, policy)
	}
	return vulnerableResult(processed, processed, policy)
}
