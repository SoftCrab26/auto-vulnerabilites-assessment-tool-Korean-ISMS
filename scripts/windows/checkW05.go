package main

type W05Input struct {
	SecurityPolicy string
}

func checkW05(ctx ScanContext) CheckResult {
	const code = "W-05"
	const description = "해독 가능한 암호화를 사용하여 암호 저장 해제"
	input, errs := loadW05Input()
	result := evalW05(input)
	result.Code = code
	result.Description = description
	return resultWithErrors(result, errs)
}

func loadW05Input() (W05Input, []string) {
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
		return W05Input{}, []string{err.Error()}
	}
	return W05Input{SecurityPolicy: policy}, nil
}

func evalW05(input W05Input) CheckResult {
	policy := input.SecurityPolicy
	if policyUnavailable(policy) || policyValue(policy, "ClearTextPassword") == "" {
		return interviewResult("해독 가능한 암호 저장 정책을 수집할 수 없습니다.", policy)
	}
	if policyValue(policy, "ClearTextPassword") == "0" {
		return goodResult("ClearTextPassword=0, 해독 가능한 암호 저장이 사용 안 함입니다.", policy)
	}
	return vulnerableResult("ClearTextPassword="+policyValue(policy, "ClearTextPassword"), configLine(policy, "ClearTextPassword"), policy)
}
