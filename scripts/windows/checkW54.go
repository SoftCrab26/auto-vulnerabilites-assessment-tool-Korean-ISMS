package main

import (
	"strconv"
	"strings"
)

type W54Input struct {
	RegSynAttackProtect      string
	RegEnableDeadGWDetect    string
	RegKeepAliveTime         string
	RegNoNameReleaseOnDemand string
}

func checkW54(ctx ScanContext) CheckResult {
	const code = "W-54"
	const description = "DoS 공격 방어 레지스트리 설정"
	input, errs := loadW54Input(ctx)
	result := evalW54(input)
	result.Code = code
	result.Description = description
	return resultWithErrors(result, errs)
}

func loadW54Input(ctx ScanContext) (W54Input, []string) {
	var input W54Input
	var errs []string
	if output, err := runPowerShell(`
$ErrorActionPreference='Stop'; $path='HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters'; $name='SynAttackProtect'
if(-not(Test-Path -LiteralPath $path -ErrorAction Stop)){'__MISSING__'}else{$item=Get-ItemProperty -LiteralPath $path -ErrorAction Stop;$p=$item.PSObject.Properties[$name];if($null -eq $p){'__MISSING__'}elseif($null -eq $p.Value){'__EMPTY__'}else{[string]$p.Value}}
`); err != nil {
		errs = append(errs, err.Error())
	} else {
		input.RegSynAttackProtect = output
	}
	if output, err := runPowerShell(`
$ErrorActionPreference='Stop'; $path='HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters'; $name='EnableDeadGWDetect'
if(-not(Test-Path -LiteralPath $path -ErrorAction Stop)){'__MISSING__'}else{$item=Get-ItemProperty -LiteralPath $path -ErrorAction Stop;$p=$item.PSObject.Properties[$name];if($null -eq $p){'__MISSING__'}elseif($null -eq $p.Value){'__EMPTY__'}else{[string]$p.Value}}
`); err != nil {
		errs = append(errs, err.Error())
	} else {
		input.RegEnableDeadGWDetect = output
	}
	if output, err := runPowerShell(`
$ErrorActionPreference='Stop'; $path='HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters'; $name='KeepAliveTime'
if(-not(Test-Path -LiteralPath $path -ErrorAction Stop)){'__MISSING__'}else{$item=Get-ItemProperty -LiteralPath $path -ErrorAction Stop;$p=$item.PSObject.Properties[$name];if($null -eq $p){'__MISSING__'}elseif($null -eq $p.Value){'__EMPTY__'}else{[string]$p.Value}}
`); err != nil {
		errs = append(errs, err.Error())
	} else {
		input.RegKeepAliveTime = output
	}
	if output, err := runPowerShell(`
$ErrorActionPreference='Stop'; $path='HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters'; $name='NoNameReleaseOnDemand'
if(-not(Test-Path -LiteralPath $path -ErrorAction Stop)){'__MISSING__'}else{$item=Get-ItemProperty -LiteralPath $path -ErrorAction Stop;$p=$item.PSObject.Properties[$name];if($null -eq $p){'__MISSING__'}elseif($null -eq $p.Value){'__EMPTY__'}else{[string]$p.Value}}
`); err != nil {
		errs = append(errs, err.Error())
	} else {
		input.RegNoNameReleaseOnDemand = output
	}
	return input, errs
}

func evalW54(input W54Input) CheckResult {
	rawConfig := buildRawConfig("reg.synAttackProtect", input.RegSynAttackProtect, "reg.enableDeadGWDetect", input.RegEnableDeadGWDetect, "reg.keepAliveTime", input.RegKeepAliveTime, "reg.noNameReleaseOnDemand", input.RegNoNameReleaseOnDemand)
	syn, deadGW, keepAlive, noName := intValue(input.RegSynAttackProtect, -1), input.RegEnableDeadGWDetect, input.RegKeepAliveTime, input.RegNoNameReleaseOnDemand
	if syn >= 1 && deadGW == "0" && keepAlive == "300000" && noName == "1" {
		return goodResult("4개 DoS 방어 레지스트리 값이 기준을 충족합니다.", rawConfig)
	}
	var vulnerableLines []string
	if syn < 1 {
		vulnerableLines = append(vulnerableLines, "SynAttackProtect="+input.RegSynAttackProtect)
	}
	if deadGW != "0" {
		vulnerableLines = append(vulnerableLines, "EnableDeadGWDetect="+deadGW)
	}
	if keepAlive != "300000" {
		vulnerableLines = append(vulnerableLines, "KeepAliveTime="+keepAlive)
	}
	if noName != "1" {
		vulnerableLines = append(vulnerableLines, "NoNameReleaseOnDemand="+noName)
	}
	return vulnerableResult("SynAttackProtect="+strconv.Itoa(syn)+", EnableDeadGWDetect="+deadGW+", KeepAliveTime="+keepAlive+", NoNameReleaseOnDemand="+noName, strings.Join(vulnerableLines, "\n"), rawConfig)
}
