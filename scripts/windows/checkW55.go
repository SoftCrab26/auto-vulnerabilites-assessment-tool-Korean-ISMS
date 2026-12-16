package main

import "strings"

type W55Input struct {
	RegAddPrinterDrivers string
	Secpol               string
}

func checkW55(ctx ScanContext) CheckResult {
	const code = "W-55"
	const description = "사용자가 프린터 드라이버를 설치할 수 없게 함"
	input, hasData, err := loadW55Input(ctx)
	return newCheckResultBuilder(evalW55(input)).
		withError(err, hasData).
		withCheck(code, description).
		build()
}

func loadW55Input(ctx ScanContext) (W55Input, bool, error) {
	var input W55Input
	var err error
	hasData := false
	if output, commandErr := runPowerShell(`
$ErrorActionPreference='Stop'; $path='HKLM:\SYSTEM\CurrentControlSet\Control\Print\Providers\LanMan Print Services\Servers'; $name='AddPrinterDrivers'
if(-not(Test-Path -LiteralPath $path -ErrorAction Stop)){'__MISSING__'}else{$item=Get-ItemProperty -LiteralPath $path -ErrorAction Stop;$p=$item.PSObject.Properties[$name];if($null -eq $p){'__MISSING__'}elseif($null -eq $p.Value){'__EMPTY__'}else{[string]$p.Value}}
`); commandErr != nil {
		err = appendError(err, commandErr)
	} else {
		input.RegAddPrinterDrivers = output
		hasData = true
	}
	if output, commandErr := runPowerShell(`
$ErrorActionPreference='Stop'; $path=Join-Path $env:TEMP ('secuwow-w55-'+[guid]::NewGuid().ToString()+'.inf')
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

func evalW55(input W55Input) CheckResult {
	rawConfig := buildRawConfig("reg.addPrinterDrivers", input.RegAddPrinterDrivers, "secpol", input.Secpol)
	policy := input.Secpol
	policySetting := policyValue(policy, "AddPrinterDrivers")
	processed := buildRawConfig("Registry.AddPrinterDrivers", input.RegAddPrinterDrivers, "Policy.AddPrinterDrivers", policySetting)
	if input.RegAddPrinterDrivers == "1" || policySetting == "1" {
		return goodResult(processed, rawConfig)
	}
	if registryMissing(input.RegAddPrinterDrivers) && policySetting == "" {
		return interviewResult(processed, rawConfig)
	}
	var vulnerableLines []string
	if input.RegAddPrinterDrivers != "1" {
		vulnerableLines = append(vulnerableLines, "Registry.AddPrinterDrivers="+input.RegAddPrinterDrivers)
	}
	if policySetting != "" && policySetting != "1" {
		vulnerableLines = append(vulnerableLines, "Policy.AddPrinterDrivers="+policySetting)
	}
	return vulnerableResult(processed, strings.Join(vulnerableLines, "\n"), rawConfig)
}
