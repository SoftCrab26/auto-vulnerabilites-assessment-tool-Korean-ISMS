package main

import (
	"strconv"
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
	input, errs := loadW47Input(ctx)
	result := evalW47(input)
	result.Code = code
	result.Description = description
	return resultWithErrors(result, errs)
}

func loadW47Input(ctx ScanContext) (W47Input, []string) {
	var input W47Input
	var errs []string
	if output, err := runPowerShell(`
$ErrorActionPreference='Stop'; $path='HKCU:\Control Panel\Desktop'; $name='ScreenSaveActive'
if(-not(Test-Path -LiteralPath $path -ErrorAction Stop)){'__MISSING__'}else{$item=Get-ItemProperty -LiteralPath $path -ErrorAction Stop;$p=$item.PSObject.Properties[$name];if($null -eq $p){'__MISSING__'}elseif($null -eq $p.Value){'__EMPTY__'}else{[string]$p.Value}}
`); err != nil {
		errs = append(errs, err.Error())
	} else {
		input.RegScreenSaveActive = output
	}
	if output, err := runPowerShell(`
$ErrorActionPreference='Stop'; $path='HKCU:\Control Panel\Desktop'; $name='ScreenSaveTimeOut'
if(-not(Test-Path -LiteralPath $path -ErrorAction Stop)){'__MISSING__'}else{$item=Get-ItemProperty -LiteralPath $path -ErrorAction Stop;$p=$item.PSObject.Properties[$name];if($null -eq $p){'__MISSING__'}elseif($null -eq $p.Value){'__EMPTY__'}else{[string]$p.Value}}
`); err != nil {
		errs = append(errs, err.Error())
	} else {
		input.RegScreenSaveTimeOut = output
	}
	if output, err := runPowerShell(`
$ErrorActionPreference='Stop'; $path='HKCU:\Control Panel\Desktop'; $name='ScreenSaverIsSecure'
if(-not(Test-Path -LiteralPath $path -ErrorAction Stop)){'__MISSING__'}else{$item=Get-ItemProperty -LiteralPath $path -ErrorAction Stop;$p=$item.PSObject.Properties[$name];if($null -eq $p){'__MISSING__'}elseif($null -eq $p.Value){'__EMPTY__'}else{[string]$p.Value}}
`); err != nil {
		errs = append(errs, err.Error())
	} else {
		input.RegScreenSaverIsSecure = output
	}
	return input, errs
}

func evalW47(input W47Input) CheckResult {
	rawConfig := buildRawConfig("reg.screenSaveActive", input.RegScreenSaveActive, "reg.screenSaveTimeOut", input.RegScreenSaveTimeOut, "reg.screenSaverIsSecure", input.RegScreenSaverIsSecure)
	active, timeout, secure := input.RegScreenSaveActive, intValue(input.RegScreenSaveTimeOut, -1), input.RegScreenSaverIsSecure
	if registryNotSet(active) && registryNotSet(input.RegScreenSaveTimeOut) && registryNotSet(secure) {
		return interviewResult("대화형 사용자 또는 GPO의 화면보호기 설정을 수집할 수 없습니다.", rawConfig)
	}
	if active == "1" && timeout > 0 && timeout <= 600 && secure == "1" {
		return goodResult("화면보호기, 10분 이하 대기 시간, 암호 보호가 설정되어 있습니다.", rawConfig)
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
	return vulnerableResult("ScreenSaveActive="+active+", ScreenSaveTimeOut="+strconv.Itoa(timeout)+", ScreenSaverIsSecure="+secure, strings.Join(vulnerableLines, "\n"), rawConfig)
}
