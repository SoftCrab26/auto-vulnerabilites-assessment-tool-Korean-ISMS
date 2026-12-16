package main

type W05Input struct {
	SecurityPolicy string
}

func checkW05(ctx ScanContext) CheckResult {
	const code = "W-05"
	const description = "해독 가능한 암호화를 사용하여 암호 저장 해제"
	input, hasData, err := loadW05Input()
	return newCheckResultBuilder(evalW05(input)).
		withError(err, hasData).
		withCheck(code, description).
		build()
}

func loadW05Input() (W05Input, bool, error) {
	const script = `
$ErrorActionPreference = 'Stop'
$path = Join-Path $env:TEMP ('secuwow-w05-' + [guid]::NewGuid().ToString() + '.inf')
try {
  secedit.exe /export /cfg $path /areas SECURITYPOLICY /quiet | Out-Null
  Get-Content -LiteralPath $path -Raw -ErrorAction Stop
} finally {
  if (Test-Path -LiteralPath $path) { Remove-Item -LiteralPath $path -Force -ErrorAction SilentlyContinue }
}
`
	policy, err := runPowerShell(script)
	if err != nil {
		return W05Input{}, false, err
	}
	return W05Input{SecurityPolicy: policy}, true, nil
}

func evalW05(input W05Input) CheckResult {
	policy := input.SecurityPolicy
	if policyUnavailable(policy) || policyValue(policy, "ClearTextPassword") == "" {
		return interviewResult("ClearTextPassword=<unavailable>", policy)
	}
	processed := configLine(policy, "ClearTextPassword")
	if policyValue(policy, "ClearTextPassword") == "0" {
		return goodResult(processed, policy)
	}
	return vulnerableResult(processed, processed, policy)
}
