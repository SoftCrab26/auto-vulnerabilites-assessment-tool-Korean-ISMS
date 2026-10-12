package main

import (
	"strconv"
	"strings"
)

type W56Input struct {
	RegEnableForcedLogOff string
	RegAutoDisconnect     string
}

func checkW56(ctx ScanContext) CheckResult {
	const code = "W-56"
	const description = "SMB 세션 중단 관리 설정"
	input, errs := loadW56Input(ctx)
	result := evalW56(input)
	result.Code = code
	result.Description = description
	return resultWithErrors(result, errs)
}

func loadW56Input(ctx ScanContext) (W56Input, []string) {
	var input W56Input
	var errs []string
	if output, err := runPowerShell(`
$ErrorActionPreference='Stop'; $path='HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters'; $name='EnableForcedLogOff'
if(-not(Test-Path -LiteralPath $path -ErrorAction Stop)){'__MISSING__'}else{$item=Get-ItemProperty -LiteralPath $path -ErrorAction Stop;$p=$item.PSObject.Properties[$name];if($null -eq $p){'__MISSING__'}elseif($null -eq $p.Value){'__EMPTY__'}else{[string]$p.Value}}
`); err != nil {
		errs = append(errs, err.Error())
	} else {
		input.RegEnableForcedLogOff = output
	}
	if output, err := runPowerShell(`
$ErrorActionPreference='Stop'; $path='HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters'; $name='AutoDisconnect'
if(-not(Test-Path -LiteralPath $path -ErrorAction Stop)){'__MISSING__'}else{$item=Get-ItemProperty -LiteralPath $path -ErrorAction Stop;$p=$item.PSObject.Properties[$name];if($null -eq $p){'__MISSING__'}elseif($null -eq $p.Value){'__EMPTY__'}else{[string]$p.Value}}
`); err != nil {
		errs = append(errs, err.Error())
	} else {
		input.RegAutoDisconnect = output
	}
	return input, errs
}

func evalW56(input W56Input) CheckResult {
	rawConfig := buildRawConfig("reg.enableForcedLogOff", input.RegEnableForcedLogOff, "reg.autoDisconnect", input.RegAutoDisconnect)
	if registryMissing(input.RegEnableForcedLogOff) {
		return interviewResult("SMB 로그온 만료 시 연결 끊기 정책의 유효 값을 수집할 수 없습니다.", rawConfig)
	}
	forced, disconnect := input.RegEnableForcedLogOff, intValue(input.RegAutoDisconnect, -1)
	if forced == "1" && registryMissing(input.RegAutoDisconnect) {
		return goodResult("로그온 만료 시 연결 끊기가 사용이고, AutoDisconnect 기본값 15분이 적용됩니다.", rawConfig)
	}
	if forced == "1" && disconnect >= 0 && disconnect <= 15 {
		return goodResult("SMB 로그온 만료 연결 끊기와 15분 이하 유휴 종료가 설정되어 있습니다.", rawConfig)
	}
	var vulnerableLines []string
	if forced != "1" {
		vulnerableLines = append(vulnerableLines, "EnableForcedLogOff="+forced)
	}
	if !registryMissing(input.RegAutoDisconnect) && (disconnect < 0 || disconnect > 15) {
		vulnerableLines = append(vulnerableLines, "AutoDisconnect="+input.RegAutoDisconnect)
	}
	return vulnerableResult("EnableForcedLogOff="+forced+", AutoDisconnect="+strconv.Itoa(disconnect), strings.Join(vulnerableLines, "\n"), rawConfig)
}
