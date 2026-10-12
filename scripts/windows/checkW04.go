package main

import "strings"

type W04Input struct {
	SecurityPolicy string
}

func checkW04(ctx ScanContext) CheckResult {
	const code = "W-04"
	const description = "계정 잠금 임계값 설정"
	input, errs := loadW04Input()
	result := evalW04(input)
	result.Code = code
	result.Description = description
	return resultWithErrors(result, errs)
}

func loadW04Input() (W04Input, []string) {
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
		return W04Input{}, []string{err.Error()}
	}
	return W04Input{SecurityPolicy: policy}, nil
}

func evalW04(input W04Input) CheckResult {
	policy := input.SecurityPolicy
	if policyUnavailable(policy) || policyValue(policy, "LockoutBadCount") == "" {
		return interviewResult("계정 잠금 임계값을 수집할 수 없습니다. 로컬 보안 정책을 확인해야 합니다.", policy)
	}
	value := intValue(policyValue(policy, "LockoutBadCount"), -1)
	if value > 0 && value <= 5 {
		return goodResult("계정 잠금 임계값="+policyValue(policy, "LockoutBadCount"), policy)
	}
	vulnerableConfig := ""
	for _, line := range strings.Split(policy, "\n") {
		if strings.HasPrefix(strings.ToLower(strings.TrimSpace(line)), "lockoutbadcount =") {
			vulnerableConfig = line
			break
		}
	}
	return vulnerableResult("계정 잠금 임계값="+policyValue(policy, "LockoutBadCount"), vulnerableConfig, policy)
}
