package main

import "strings"

type W04Input struct {
	SecurityPolicy string
}

func checkW04(ctx ScanContext) CheckResult {
	const code = "W-04"
	const description = "계정 잠금 임계값 설정"
	input, hasData, err := loadW04Input()
	return newCheckResultBuilder(evalW04(input)).
		withError(err, hasData).
		withCheck(code, description).
		build()
}

func loadW04Input() (W04Input, bool, error) {
	const script = `
$ErrorActionPreference = 'Stop'
$path = Join-Path $env:TEMP ('secuwow-w04-' + [guid]::NewGuid().ToString() + '.inf')
try {
  secedit.exe /export /cfg $path /areas SECURITYPOLICY /quiet | Out-Null
  Get-Content -LiteralPath $path -Raw -ErrorAction Stop
} finally {
  if (Test-Path -LiteralPath $path) { Remove-Item -LiteralPath $path -Force -ErrorAction SilentlyContinue }
}
`

	policy, err := runPowerShell(script)
	if err != nil {
		return W04Input{}, false, err
	}
	return W04Input{SecurityPolicy: policy}, true, nil
}

func evalW04(input W04Input) CheckResult {
	policy := input.SecurityPolicy
	if policyUnavailable(policy) || policyValue(policy, "LockoutBadCount") == "" {
		return interviewResult("LockoutBadCount=<unavailable>", policy)
	}
	processed := configLine(policy, "LockoutBadCount")
	value := intValue(policyValue(policy, "LockoutBadCount"), -1)
	if value > 0 && value <= 5 {
		return goodResult(processed, policy)
	}
	vulnerableConfig := ""
	for _, line := range strings.Split(policy, "\n") {
		if strings.HasPrefix(strings.ToLower(strings.TrimSpace(line)), "lockoutbadcount =") {
			vulnerableConfig = line
			break
		}
	}
	return vulnerableResult(processed, vulnerableConfig, policy)
}
