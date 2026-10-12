package main

import "strings"

type W07Input struct {
	SecurityPolicy   string
	RegistryEvidence string
}

func checkW07(ctx ScanContext) CheckResult {
	const code = "W-07"
	const description = "Everyone 사용 권한을 익명 사용자에게 적용"
	input, errs := loadW07Input()
	result := evalW07(input)
	result.Code = code
	result.Description = description
	return resultWithErrors(result, errs)
}

func loadW07Input() (W07Input, []string) {
	const policyScript = `
$ErrorActionPreference = 'Stop'
$path = Join-Path $env:TEMP ('secuwow-w07-' + [guid]::NewGuid().ToString() + '.inf')
try {
  secedit.exe /export /cfg $path /areas SECURITYPOLICY /quiet | Out-Null
  Get-Content -LiteralPath $path -Raw -ErrorAction Stop
} finally {
  if (Test-Path -LiteralPath $path) { Remove-Item -LiteralPath $path -Force -ErrorAction SilentlyContinue }
}
`
	const registryScript = `
$ErrorActionPreference = 'Stop'
$path = 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'
$name = 'EveryoneIncludesAnonymous'
if (-not (Test-Path -LiteralPath $path -ErrorAction Stop)) {
  $name + '=__MISSING__'
} else {
  $item = Get-ItemProperty -LiteralPath $path -ErrorAction Stop
  $property = $item.PSObject.Properties[$name]
  if ($null -eq $property) { $name + '=__MISSING__' }
  elseif ($null -eq $property.Value) { $name + '=__EMPTY__' }
  else { $name + '=' + [string]$property.Value }
}
`

	var input W07Input
	var errs []string
	if output, err := runPowerShell(policyScript); err != nil {
		errs = append(errs, err.Error())
	} else {
		input.SecurityPolicy = output
	}
	if output, err := runPowerShell(registryScript); err != nil {
		errs = append(errs, err.Error())
	} else {
		input.RegistryEvidence = output
	}
	return input, errs
}

func evalW07(input W07Input) CheckResult {
	raw := "securityPolicy:\n" + input.SecurityPolicy + "\nregistry:\n" + input.RegistryEvidence
	value := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(input.RegistryEvidence), "EveryoneIncludesAnonymous="))
	vulnerableConfig := input.RegistryEvidence
	if registryMissing(value) {
		value = policyValue(input.SecurityPolicy, "EveryoneIncludesAnonymous")
		vulnerableConfig = configLine(input.SecurityPolicy, "EveryoneIncludesAnonymous")
	}
	if value == "" || value == "0" {
		return goodResult("EveryoneIncludesAnonymous="+value+", 익명 적용이 사용 안 함(기본값 포함)입니다.", raw)
	}
	return vulnerableResult("EveryoneIncludesAnonymous="+value, vulnerableConfig, raw)
}
