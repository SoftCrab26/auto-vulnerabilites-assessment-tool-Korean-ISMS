package main

import "strings"

type W07Input struct {
	SecurityPolicy   string
	RegistryEvidence string
}

func checkW07(ctx ScanContext) CheckResult {
	const code = "W-07"
	const description = "Everyone 사용 권한을 익명 사용자에게 적용"
	input, hasData, err := loadW07Input()
	return newCheckResultBuilder(evalW07(input)).
		withError(err, hasData).
		withCheck(code, description).
		build()
}

func loadW07Input() (W07Input, bool, error) {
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
	var err error
	hasData := false
	if output, commandErr := runPowerShell(policyScript); commandErr != nil {
		err = appendError(err, commandErr)
	} else {
		input.SecurityPolicy = output
		hasData = true
	}
	if output, commandErr := runPowerShell(registryScript); commandErr != nil {
		err = appendError(err, commandErr)
	} else {
		input.RegistryEvidence = output
		hasData = true
	}
	return input, hasData, err
}

func evalW07(input W07Input) CheckResult {
	raw := "securityPolicy:\n" + input.SecurityPolicy + "\nregistry:\n" + input.RegistryEvidence
	value := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(input.RegistryEvidence), "EveryoneIncludesAnonymous="))
	if registryMissing(value) {
		value = policyValue(input.SecurityPolicy, "EveryoneIncludesAnonymous")
	}
	processed := "EveryoneIncludesAnonymous=" + value
	if value == "" || value == "0" {
		return goodResult(processed, raw)
	}
	return vulnerableResult(processed, processed, raw)
}
