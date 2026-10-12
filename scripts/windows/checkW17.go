package main

import "strings"

type W17Input struct {
	RegAutoShareServer string
	RegAutoShareWks    string
	Shares             string
}

func checkW17(ctx ScanContext) CheckResult {
	const code = "W-17"
	const description = "하드디스크 기본 공유 제거"
	input, errs := loadW17Input(ctx)
	result := evalW17(input)
	result.Code = code
	result.Description = description
	return resultWithErrors(result, errs)
}

func loadW17Input(ctx ScanContext) (W17Input, []string) {
	var input W17Input
	var errs []string
	if output, err := runPowerShell(`
$ErrorActionPreference='Stop'; $path='HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters'; $name='AutoShareServer'
if(-not(Test-Path -LiteralPath $path -ErrorAction Stop)){'__MISSING__'}else{$item=Get-ItemProperty -LiteralPath $path -ErrorAction Stop;$p=$item.PSObject.Properties[$name];if($null -eq $p){'__MISSING__'}elseif($null -eq $p.Value){'__EMPTY__'}else{[string]$p.Value}}
`); err != nil {
		errs = append(errs, err.Error())
	} else {
		input.RegAutoShareServer = output
	}
	if output, err := runPowerShell(`
$ErrorActionPreference='Stop'; $path='HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters'; $name='AutoShareWks'
if(-not(Test-Path -LiteralPath $path -ErrorAction Stop)){'__MISSING__'}else{$item=Get-ItemProperty -LiteralPath $path -ErrorAction Stop;$p=$item.PSObject.Properties[$name];if($null -eq $p){'__MISSING__'}elseif($null -eq $p.Value){'__EMPTY__'}else{[string]$p.Value}}
`); err != nil {
		errs = append(errs, err.Error())
	} else {
		input.RegAutoShareWks = output
	}
	if output, err := runPowerShell(`
$ErrorActionPreference='Stop'
Get-CimInstance Win32_Share | ForEach-Object { $_.Name + '|' + $_.Path + '|' + $_.Type }
`); err != nil {
		errs = append(errs, err.Error())
	} else {
		input.Shares = output
	}
	return input, errs
}

func evalW17(input W17Input) CheckResult {
	rawConfig := buildRawConfig("reg.autoShareServer", input.RegAutoShareServer, "reg.autoShareWks", input.RegAutoShareWks, "shares", input.Shares)
	if evidenceUnavailable(input.Shares) {
		return interviewResult("기본 공유 레지스트리 또는 공유 목록을 수집할 수 없습니다.", rawConfig)
	}
	shares := strings.ToLower(input.Shares)
	if registryMissing(input.RegAutoShareServer) && registryMissing(input.RegAutoShareWks) {
		if strings.Contains(shares, "c$|") || strings.Contains(shares, "admin$|") {
			var defaultShares []string
			for _, line := range nonEmptyLines(input.Shares) {
				lower := strings.ToLower(line)
				if strings.HasPrefix(lower, "c$|") || strings.HasPrefix(lower, "admin$|") {
					defaultShares = append(defaultShares, line)
				}
			}
			vulnerableConfig := buildRawConfig("reg.autoShareServer", input.RegAutoShareServer, "reg.autoShareWks", input.RegAutoShareWks, "defaultShares", strings.Join(defaultShares, "\n"))
			return vulnerableResult("AutoShare 레지스트리 값이 없고 기본 공유가 존재합니다.", vulnerableConfig, rawConfig)
		}
		return goodResult("AutoShare 레지스트리 값은 없지만 기본 공유가 존재하지 않습니다.", rawConfig)
	}
	if input.RegAutoShareServer == "0" || input.RegAutoShareWks == "0" {
		if !strings.Contains(shares, "c$|") && !strings.Contains(shares, "admin$|") {
			return goodResult("기본 공유 자동 생성이 해제되고 기본 공유가 없습니다.", rawConfig)
		}
	}
	vulnerableConfig := buildRawConfig("reg.autoShareServer", input.RegAutoShareServer, "reg.autoShareWks", input.RegAutoShareWks)
	return vulnerableResult("AutoShareServer="+input.RegAutoShareServer+", AutoShareWks="+input.RegAutoShareWks, vulnerableConfig, rawConfig)
}
