package main

import "strings"

type W60Input struct {
	DomainRole           string
	RegRequireSignOrSeal string
	RegSealSecureChannel string
	RegSignSecureChannel string
}

func checkW60(ctx ScanContext) CheckResult {
	const code = "W-60"
	const description = "보안 채널 데이터 디지털 암호화 또는 서명"
	input, hasData, err := loadW60Input(ctx)
	return newCheckResultBuilder(evalW60(input)).
		withError(err, hasData).
		withCheck(code, description).
		build()
}

func loadW60Input(ctx ScanContext) (W60Input, bool, error) {
	var input W60Input
	var err error
	hasData := false
	if output, commandErr := runPowerShell(`
$ErrorActionPreference='Stop'
Get-CimInstance Win32_ComputerSystem | ForEach-Object { $_.PartOfDomain.ToString() + '|' + $_.DomainRole }
`); commandErr != nil {
		err = appendError(err, commandErr)
	} else {
		input.DomainRole = output
		hasData = true
	}
	if output, commandErr := runPowerShell(`
$ErrorActionPreference='Stop'; $path='HKLM:\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters'; $name='RequireSignOrSeal'
if(-not(Test-Path -LiteralPath $path -ErrorAction Stop)){'__MISSING__'}else{$item=Get-ItemProperty -LiteralPath $path -ErrorAction Stop;$p=$item.PSObject.Properties[$name];if($null -eq $p){'__MISSING__'}elseif($null -eq $p.Value){'__EMPTY__'}else{[string]$p.Value}}
`); commandErr != nil {
		err = appendError(err, commandErr)
	} else {
		input.RegRequireSignOrSeal = output
		hasData = true
	}
	if output, commandErr := runPowerShell(`
$ErrorActionPreference='Stop'; $path='HKLM:\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters'; $name='SealSecureChannel'
if(-not(Test-Path -LiteralPath $path -ErrorAction Stop)){'__MISSING__'}else{$item=Get-ItemProperty -LiteralPath $path -ErrorAction Stop;$p=$item.PSObject.Properties[$name];if($null -eq $p){'__MISSING__'}elseif($null -eq $p.Value){'__EMPTY__'}else{[string]$p.Value}}
`); commandErr != nil {
		err = appendError(err, commandErr)
	} else {
		input.RegSealSecureChannel = output
		hasData = true
	}
	if output, commandErr := runPowerShell(`
$ErrorActionPreference='Stop'; $path='HKLM:\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters'; $name='SignSecureChannel'
if(-not(Test-Path -LiteralPath $path -ErrorAction Stop)){'__MISSING__'}else{$item=Get-ItemProperty -LiteralPath $path -ErrorAction Stop;$p=$item.PSObject.Properties[$name];if($null -eq $p){'__MISSING__'}elseif($null -eq $p.Value){'__EMPTY__'}else{[string]$p.Value}}
`); commandErr != nil {
		err = appendError(err, commandErr)
	} else {
		input.RegSignSecureChannel = output
		hasData = true
	}
	return input, hasData, err
}

func evalW60(input W60Input) CheckResult {
	rawConfig := buildRawConfig("domainRole", input.DomainRole, "reg.requireSignOrSeal", input.RegRequireSignOrSeal, "reg.sealSecureChannel", input.RegSealSecureChannel, "reg.signSecureChannel", input.RegSignSecureChannel)
	processed := buildRawConfig("domainRole", input.DomainRole, "RequireSignOrSeal", input.RegRequireSignOrSeal, "SealSecureChannel", input.RegSealSecureChannel, "SignSecureChannel", input.RegSignSecureChannel)
	if !evidenceUnavailable(input.DomainRole) && !strings.HasPrefix(strings.ToLower(strings.TrimSpace(input.DomainRole)), "true|") {
		return notApplicableResult(processed, rawConfig)
	}
	if registryMissing(input.RegRequireSignOrSeal) || registryMissing(input.RegSealSecureChannel) || registryMissing(input.RegSignSecureChannel) {
		return interviewResult(processed, rawConfig)
	}
	if input.RegRequireSignOrSeal == "1" && input.RegSealSecureChannel == "1" && input.RegSignSecureChannel == "1" {
		return goodResult(processed, rawConfig)
	}
	var vulnerableLines []string
	if input.RegRequireSignOrSeal != "1" {
		vulnerableLines = append(vulnerableLines, "RequireSignOrSeal="+input.RegRequireSignOrSeal)
	}
	if input.RegSealSecureChannel != "1" {
		vulnerableLines = append(vulnerableLines, "SealSecureChannel="+input.RegSealSecureChannel)
	}
	if input.RegSignSecureChannel != "1" {
		vulnerableLines = append(vulnerableLines, "SignSecureChannel="+input.RegSignSecureChannel)
	}
	return vulnerableResult(processed, strings.Join(vulnerableLines, "\n"), rawConfig)
}
