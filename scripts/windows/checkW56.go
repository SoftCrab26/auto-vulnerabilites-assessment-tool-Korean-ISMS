package main

import (
	"strings"
)

type W56Input struct {
	RegEnableForcedLogOff string
	RegAutoDisconnect     string
}

func checkW56(ctx ScanContext) CheckResult {
	const code = "W-56"
	const description = "SMB 세션 중단 관리 설정"
	input, hasData, err := loadW56Input(ctx)
	return newCheckResultBuilder(evalW56(input)).
		withError(err, hasData).
		withCheck(code, description).
		build()
}

func loadW56Input(ctx ScanContext) (W56Input, bool, error) {
	var input W56Input
	var err error
	hasData := false
	if output, commandErr := runPowerShell(`
$ErrorActionPreference='Stop'; $path='HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters'; $name='EnableForcedLogOff'
if(-not(Test-Path -LiteralPath $path -ErrorAction Stop)){'__MISSING__'}else{$item=Get-ItemProperty -LiteralPath $path -ErrorAction Stop;$p=$item.PSObject.Properties[$name];if($null -eq $p){'__MISSING__'}elseif($null -eq $p.Value){'__EMPTY__'}else{[string]$p.Value}}
`); commandErr != nil {
		err = appendError(err, commandErr)
	} else {
		input.RegEnableForcedLogOff = output
		hasData = true
	}
	if output, commandErr := runPowerShell(`
$ErrorActionPreference='Stop'; $path='HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters'; $name='AutoDisconnect'
if(-not(Test-Path -LiteralPath $path -ErrorAction Stop)){'__MISSING__'}else{$item=Get-ItemProperty -LiteralPath $path -ErrorAction Stop;$p=$item.PSObject.Properties[$name];if($null -eq $p){'__MISSING__'}elseif($null -eq $p.Value){'__EMPTY__'}else{[string]$p.Value}}
`); commandErr != nil {
		err = appendError(err, commandErr)
	} else {
		input.RegAutoDisconnect = output
		hasData = true
	}
	return input, hasData, err
}

func evalW56(input W56Input) CheckResult {
	rawConfig := buildRawConfig("reg.enableForcedLogOff", input.RegEnableForcedLogOff, "reg.autoDisconnect", input.RegAutoDisconnect)
	processed := buildRawConfig("EnableForcedLogOff", input.RegEnableForcedLogOff, "AutoDisconnect", input.RegAutoDisconnect)
	if registryMissing(input.RegEnableForcedLogOff) {
		return interviewResult(processed, rawConfig)
	}
	forced, disconnect := input.RegEnableForcedLogOff, intValue(input.RegAutoDisconnect, -1)
	if forced == "1" && registryMissing(input.RegAutoDisconnect) {
		return goodResult(processed, rawConfig)
	}
	if forced == "1" && disconnect >= 0 && disconnect <= 15 {
		return goodResult(processed, rawConfig)
	}
	var vulnerableLines []string
	if forced != "1" {
		vulnerableLines = append(vulnerableLines, "EnableForcedLogOff="+forced)
	}
	if !registryMissing(input.RegAutoDisconnect) && (disconnect < 0 || disconnect > 15) {
		vulnerableLines = append(vulnerableLines, "AutoDisconnect="+input.RegAutoDisconnect)
	}
	return vulnerableResult(processed, strings.Join(vulnerableLines, "\n"), rawConfig)
}
