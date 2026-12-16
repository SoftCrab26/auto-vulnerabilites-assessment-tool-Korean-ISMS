package main

import (
	"strings"
)

type W63Input struct {
	Os              string
	DomainRole      string
	RegMaxClockSkew string
}

func checkW63(ctx ScanContext) CheckResult {
	const code = "W-63"
	const description = "도메인 컨트롤러-사용자의 시간 동기화"
	input, hasData, err := loadW63Input(ctx)
	return newCheckResultBuilder(evalW63(input)).
		withError(err, hasData).
		withCheck(code, description).
		build()
}

func loadW63Input(ctx ScanContext) (W63Input, bool, error) {
	var input W63Input
	var err error
	hasData := false
	if output, commandErr := runPowerShell(`
$ErrorActionPreference='Stop'
Get-CimInstance Win32_OperatingSystem | ForEach-Object { $_.Caption + '|' + $_.Version + '|' + $_.BuildNumber }
`); commandErr != nil {
		err = appendError(err, commandErr)
	} else {
		input.Os = output
		hasData = true
	}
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
$ErrorActionPreference='Stop'; $path='HKLM:\SYSTEM\CurrentControlSet\Control\Lsa\Kerberos\Parameters'; $name='MaxClockSkew'
if(-not(Test-Path -LiteralPath $path -ErrorAction Stop)){'__MISSING__'}else{$item=Get-ItemProperty -LiteralPath $path -ErrorAction Stop;$p=$item.PSObject.Properties[$name];if($null -eq $p){'__MISSING__'}elseif($null -eq $p.Value){'__EMPTY__'}else{[string]$p.Value}}
`); commandErr != nil {
		err = appendError(err, commandErr)
	} else {
		input.RegMaxClockSkew = output
		hasData = true
	}
	return input, hasData, err
}

func evalW63(input W63Input) CheckResult {
	rawConfig := buildRawConfig("os", input.Os, "domainRole", input.DomainRole, "reg.maxClockSkew", input.RegMaxClockSkew)
	processed := buildRawConfig("os", input.Os, "domainRole", input.DomainRole, "MaxClockSkew", input.RegMaxClockSkew)
	domainRole := strings.TrimSpace(input.DomainRole)
	if !evidenceUnavailable(domainRole) && !strings.HasSuffix(domainRole, "|4") && !strings.HasSuffix(domainRole, "|5") {
		return notApplicableResult(processed, rawConfig)
	}
	if registryMissing(input.RegMaxClockSkew) {
		return interviewResult(processed, rawConfig)
	}
	value := intValue(input.RegMaxClockSkew, -1)
	if value >= 0 && value <= 5 {
		return goodResult(processed, rawConfig)
	}
	return vulnerableResult(processed, "MaxClockSkew="+input.RegMaxClockSkew, rawConfig)
}
