package main

import "strings"

type W52Input struct {
	RegAutoAdminLogon  string
	RegDefaultPassword string
}

func checkW52(ctx ScanContext) CheckResult {
	const code = "W-52"
	const description = "Autologon 기능 제어"
	input, hasData, err := loadW52Input(ctx)
	return newCheckResultBuilder(evalW52(input)).
		withError(err, hasData).
		withCheck(code, description).
		build()
}

func loadW52Input(ctx ScanContext) (W52Input, bool, error) {
	var input W52Input
	var err error
	hasData := false
	if output, commandErr := runPowerShell(`
$ErrorActionPreference='Stop'; $path='HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'; $name='AutoAdminLogon'
if(-not(Test-Path -LiteralPath $path -ErrorAction Stop)){'__MISSING__'}else{$item=Get-ItemProperty -LiteralPath $path -ErrorAction Stop;$p=$item.PSObject.Properties[$name];if($null -eq $p){'__MISSING__'}elseif($null -eq $p.Value){'__EMPTY__'}else{[string]$p.Value}}
`); commandErr != nil {
		err = appendError(err, commandErr)
	} else {
		input.RegAutoAdminLogon = output
		hasData = true
	}
	if output, commandErr := runPowerShell(`
$ErrorActionPreference='Stop'; $path='HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'; $name='DefaultPassword'
if(-not(Test-Path -LiteralPath $path -ErrorAction Stop)){'__MISSING__'}else{$item=Get-ItemProperty -LiteralPath $path -ErrorAction Stop;$p=$item.PSObject.Properties[$name];if($null -eq $p){'__MISSING__'}elseif($null -eq $p.Value){'__EMPTY__'}else{[string]$p.Value}}
`); commandErr != nil {
		err = appendError(err, commandErr)
	} else {
		input.RegDefaultPassword = output
		hasData = true
	}
	return input, hasData, err
}

func evalW52(input W52Input) CheckResult {
	rawConfig := buildRawConfig("reg.autoAdminLogon", input.RegAutoAdminLogon, "reg.defaultPassword", input.RegDefaultPassword)
	autoLogon, defaultPassword := input.RegAutoAdminLogon, input.RegDefaultPassword
	processed := buildRawConfig("AutoAdminLogon", autoLogon, "DefaultPassword", defaultPassword)
	if (registryNotSet(autoLogon) || autoLogon == "0") && registryNotSet(defaultPassword) {
		return goodResult(processed, rawConfig)
	}
	var vulnerableLines []string
	if autoLogon == "1" {
		vulnerableLines = append(vulnerableLines, "AutoAdminLogon="+autoLogon)
	}
	if !registryNotSet(defaultPassword) {
		vulnerableLines = append(vulnerableLines, "DefaultPassword="+defaultPassword)
	}
	return vulnerableResult(processed, strings.Join(vulnerableLines, "\n"), rawConfig)
}
