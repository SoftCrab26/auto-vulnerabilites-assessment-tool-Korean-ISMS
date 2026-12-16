package main

import (
	"strings"
)

type W47Input struct {
	RegScreenSaveActive    string
	RegScreenSaveTimeOut   string
	RegScreenSaverIsSecure string
}

func checkW47(ctx ScanContext) CheckResult {
	const code = "W-47"
	const description = "화면보호기 설정"
	input, hasData, err := loadW47Input(ctx)
	return newCheckResultBuilder(evalW47(input)).
		withError(err, hasData).
		withCheck(code, description).
		build()
}

func loadW47Input(ctx ScanContext) (W47Input, bool, error) {
	var input W47Input
	var err error
	hasData := false
	if output, commandErr := runPowerShell(`
$ErrorActionPreference='Stop'; $path='HKCU:\Control Panel\Desktop'; $name='ScreenSaveActive'
if(-not(Test-Path -LiteralPath $path -ErrorAction Stop)){'__MISSING__'}else{$item=Get-ItemProperty -LiteralPath $path -ErrorAction Stop;$p=$item.PSObject.Properties[$name];if($null -eq $p){'__MISSING__'}elseif($null -eq $p.Value){'__EMPTY__'}else{[string]$p.Value}}
`); commandErr != nil {
		err = appendError(err, commandErr)
	} else {
		input.RegScreenSaveActive = output
		hasData = true
	}
	if output, commandErr := runPowerShell(`
$ErrorActionPreference='Stop'; $path='HKCU:\Control Panel\Desktop'; $name='ScreenSaveTimeOut'
if(-not(Test-Path -LiteralPath $path -ErrorAction Stop)){'__MISSING__'}else{$item=Get-ItemProperty -LiteralPath $path -ErrorAction Stop;$p=$item.PSObject.Properties[$name];if($null -eq $p){'__MISSING__'}elseif($null -eq $p.Value){'__EMPTY__'}else{[string]$p.Value}}
`); commandErr != nil {
		err = appendError(err, commandErr)
	} else {
		input.RegScreenSaveTimeOut = output
		hasData = true
	}
	if output, commandErr := runPowerShell(`
$ErrorActionPreference='Stop'; $path='HKCU:\Control Panel\Desktop'; $name='ScreenSaverIsSecure'
if(-not(Test-Path -LiteralPath $path -ErrorAction Stop)){'__MISSING__'}else{$item=Get-ItemProperty -LiteralPath $path -ErrorAction Stop;$p=$item.PSObject.Properties[$name];if($null -eq $p){'__MISSING__'}elseif($null -eq $p.Value){'__EMPTY__'}else{[string]$p.Value}}
`); commandErr != nil {
		err = appendError(err, commandErr)
	} else {
		input.RegScreenSaverIsSecure = output
		hasData = true
	}
	return input, hasData, err
}

func evalW47(input W47Input) CheckResult {
	rawConfig := buildRawConfig("reg.screenSaveActive", input.RegScreenSaveActive, "reg.screenSaveTimeOut", input.RegScreenSaveTimeOut, "reg.screenSaverIsSecure", input.RegScreenSaverIsSecure)
	active, timeout, secure := input.RegScreenSaveActive, intValue(input.RegScreenSaveTimeOut, -1), input.RegScreenSaverIsSecure
	processed := buildRawConfig("ScreenSaveActive", active, "ScreenSaveTimeOut", input.RegScreenSaveTimeOut, "ScreenSaverIsSecure", secure)
	if registryNotSet(active) && registryNotSet(input.RegScreenSaveTimeOut) && registryNotSet(secure) {
		return interviewResult(processed, rawConfig)
	}
	if active == "1" && timeout > 0 && timeout <= 600 && secure == "1" {
		return goodResult(processed, rawConfig)
	}
	var vulnerableLines []string
	if active != "1" {
		vulnerableLines = append(vulnerableLines, "ScreenSaveActive="+active)
	}
	if timeout <= 0 || timeout > 600 {
		vulnerableLines = append(vulnerableLines, "ScreenSaveTimeOut="+input.RegScreenSaveTimeOut)
	}
	if secure != "1" {
		vulnerableLines = append(vulnerableLines, "ScreenSaverIsSecure="+secure)
	}
	return vulnerableResult(processed, strings.Join(vulnerableLines, "\n"), rawConfig)
}
