package main

import "strings"

type W52Input struct {
	RegAutoAdminLogon  string
	RegDefaultPassword string
}

func checkW52(ctx ScanContext) CheckResult {
	const code = "W-52"
	const description = "Autologon 기능 제어"
	input, errs := loadW52Input(ctx)
	result := evalW52(input)
	result.Code = code
	result.Description = description
	return resultWithErrors(result, errs)
}

func loadW52Input(ctx ScanContext) (W52Input, []string) {
	var input W52Input
	var errs []string
	if output, err := runPowerShell(`
$ErrorActionPreference='Stop'; $path='HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'; $name='AutoAdminLogon'
if(-not(Test-Path -LiteralPath $path -ErrorAction Stop)){'__MISSING__'}else{$item=Get-ItemProperty -LiteralPath $path -ErrorAction Stop;$p=$item.PSObject.Properties[$name];if($null -eq $p){'__MISSING__'}elseif($null -eq $p.Value){'__EMPTY__'}else{[string]$p.Value}}
`); err != nil {
		errs = append(errs, err.Error())
	} else {
		input.RegAutoAdminLogon = output
	}
	if output, err := runPowerShell(`
$ErrorActionPreference='Stop'; $path='HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'; $name='DefaultPassword'
if(-not(Test-Path -LiteralPath $path -ErrorAction Stop)){'__MISSING__'}else{$item=Get-ItemProperty -LiteralPath $path -ErrorAction Stop;$p=$item.PSObject.Properties[$name];if($null -eq $p){'__MISSING__'}elseif($null -eq $p.Value){'__EMPTY__'}else{[string]$p.Value}}
`); err != nil {
		errs = append(errs, err.Error())
	} else {
		input.RegDefaultPassword = output
	}
	return input, errs
}

func evalW52(input W52Input) CheckResult {
	rawConfig := buildRawConfig("reg.autoAdminLogon", input.RegAutoAdminLogon, "reg.defaultPassword", input.RegDefaultPassword)
	autoLogon, defaultPassword := input.RegAutoAdminLogon, input.RegDefaultPassword
	if (registryNotSet(autoLogon) || autoLogon == "0") && registryNotSet(defaultPassword) {
		return goodResult("Autologon이 비활성화되어 있고 저장된 기본 암호가 없습니다.", rawConfig)
	}
	var vulnerableLines []string
	if autoLogon == "1" {
		vulnerableLines = append(vulnerableLines, "AutoAdminLogon="+autoLogon)
	}
	processed := "AutoAdminLogon=" + autoLogon
	if !registryNotSet(defaultPassword) {
		vulnerableLines = append(vulnerableLines, "DefaultPassword="+defaultPassword)
		processed += ", DefaultPassword가 설정되어 있습니다."
	}
	return vulnerableResult(processed, strings.Join(vulnerableLines, "\n"), rawConfig)
}
