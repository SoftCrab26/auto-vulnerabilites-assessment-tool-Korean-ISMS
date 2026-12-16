package main

import (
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
	input, hasData, err := loadW54Input(ctx)
	return newCheckResultBuilder(evalW54(input)).
		withError(err, hasData).
		withCheck(code, description).
		build()
}

func loadW54Input(ctx ScanContext) (W54Input, bool, error) {
	var input W54Input
	var err error
	hasData := false
	if output, commandErr := runPowerShell(`
$ErrorActionPreference='Stop'; $path='HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters'; $name='SynAttackProtect'
if(-not(Test-Path -LiteralPath $path -ErrorAction Stop)){'__MISSING__'}else{$item=Get-ItemProperty -LiteralPath $path -ErrorAction Stop;$p=$item.PSObject.Properties[$name];if($null -eq $p){'__MISSING__'}elseif($null -eq $p.Value){'__EMPTY__'}else{[string]$p.Value}}
`); commandErr != nil {
		err = appendError(err, commandErr)
	} else {
		input.RegSynAttackProtect = output
		hasData = true
	}
	if output, commandErr := runPowerShell(`
$ErrorActionPreference='Stop'; $path='HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters'; $name='EnableDeadGWDetect'
if(-not(Test-Path -LiteralPath $path -ErrorAction Stop)){'__MISSING__'}else{$item=Get-ItemProperty -LiteralPath $path -ErrorAction Stop;$p=$item.PSObject.Properties[$name];if($null -eq $p){'__MISSING__'}elseif($null -eq $p.Value){'__EMPTY__'}else{[string]$p.Value}}
`); commandErr != nil {
		err = appendError(err, commandErr)
	} else {
		input.RegEnableDeadGWDetect = output
		hasData = true
	}
	if output, commandErr := runPowerShell(`
$ErrorActionPreference='Stop'; $path='HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters'; $name='KeepAliveTime'
if(-not(Test-Path -LiteralPath $path -ErrorAction Stop)){'__MISSING__'}else{$item=Get-ItemProperty -LiteralPath $path -ErrorAction Stop;$p=$item.PSObject.Properties[$name];if($null -eq $p){'__MISSING__'}elseif($null -eq $p.Value){'__EMPTY__'}else{[string]$p.Value}}
`); commandErr != nil {
		err = appendError(err, commandErr)
	} else {
		input.RegKeepAliveTime = output
		hasData = true
	}
	if output, commandErr := runPowerShell(`
$ErrorActionPreference='Stop'; $path='HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters'; $name='NoNameReleaseOnDemand'
if(-not(Test-Path -LiteralPath $path -ErrorAction Stop)){'__MISSING__'}else{$item=Get-ItemProperty -LiteralPath $path -ErrorAction Stop;$p=$item.PSObject.Properties[$name];if($null -eq $p){'__MISSING__'}elseif($null -eq $p.Value){'__EMPTY__'}else{[string]$p.Value}}
`); commandErr != nil {
		err = appendError(err, commandErr)
	} else {
		input.RegNoNameReleaseOnDemand = output
		hasData = true
	}
	return input, hasData, err
}

func evalW54(input W54Input) CheckResult {
	rawConfig := buildRawConfig("reg.synAttackProtect", input.RegSynAttackProtect, "reg.enableDeadGWDetect", input.RegEnableDeadGWDetect, "reg.keepAliveTime", input.RegKeepAliveTime, "reg.noNameReleaseOnDemand", input.RegNoNameReleaseOnDemand)
	syn, deadGW, keepAlive, noName := intValue(input.RegSynAttackProtect, -1), input.RegEnableDeadGWDetect, input.RegKeepAliveTime, input.RegNoNameReleaseOnDemand
	processed := buildRawConfig("SynAttackProtect", input.RegSynAttackProtect, "EnableDeadGWDetect", deadGW, "KeepAliveTime", keepAlive, "NoNameReleaseOnDemand", noName)
	if syn >= 1 && deadGW == "0" && keepAlive == "300000" && noName == "1" {
		return goodResult(processed, rawConfig)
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
	return vulnerableResult(processed, strings.Join(vulnerableLines, "\n"), rawConfig)
}
