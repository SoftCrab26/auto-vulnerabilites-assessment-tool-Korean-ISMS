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
	input, errs := loadW60Input(ctx)
	result := evalW60(input)
	result.Code = code
	result.Description = description
	return resultWithErrors(result, errs)
}

func loadW60Input(ctx ScanContext) (W60Input, []string) {
	var input W60Input
	var errs []string
	if output, err := runPowerShell(`
$ErrorActionPreference='Stop'
Get-CimInstance Win32_ComputerSystem | ForEach-Object { $_.PartOfDomain.ToString() + '|' + $_.DomainRole }
`); err != nil {
		errs = append(errs, err.Error())
	} else {
		input.DomainRole = output
	}
	if output, err := runPowerShell(`
$ErrorActionPreference='Stop'; $path='HKLM:\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters'; $name='RequireSignOrSeal'
if(-not(Test-Path -LiteralPath $path -ErrorAction Stop)){'__MISSING__'}else{$item=Get-ItemProperty -LiteralPath $path -ErrorAction Stop;$p=$item.PSObject.Properties[$name];if($null -eq $p){'__MISSING__'}elseif($null -eq $p.Value){'__EMPTY__'}else{[string]$p.Value}}
`); err != nil {
		errs = append(errs, err.Error())
	} else {
		input.RegRequireSignOrSeal = output
	}
	if output, err := runPowerShell(`
$ErrorActionPreference='Stop'; $path='HKLM:\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters'; $name='SealSecureChannel'
if(-not(Test-Path -LiteralPath $path -ErrorAction Stop)){'__MISSING__'}else{$item=Get-ItemProperty -LiteralPath $path -ErrorAction Stop;$p=$item.PSObject.Properties[$name];if($null -eq $p){'__MISSING__'}elseif($null -eq $p.Value){'__EMPTY__'}else{[string]$p.Value}}
`); err != nil {
		errs = append(errs, err.Error())
	} else {
		input.RegSealSecureChannel = output
	}
	if output, err := runPowerShell(`
$ErrorActionPreference='Stop'; $path='HKLM:\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters'; $name='SignSecureChannel'
if(-not(Test-Path -LiteralPath $path -ErrorAction Stop)){'__MISSING__'}else{$item=Get-ItemProperty -LiteralPath $path -ErrorAction Stop;$p=$item.PSObject.Properties[$name];if($null -eq $p){'__MISSING__'}elseif($null -eq $p.Value){'__EMPTY__'}else{[string]$p.Value}}
`); err != nil {
		errs = append(errs, err.Error())
	} else {
		input.RegSignSecureChannel = output
	}
	return input, errs
}

func evalW60(input W60Input) CheckResult {
	rawConfig := buildRawConfig("domainRole", input.DomainRole, "reg.requireSignOrSeal", input.RegRequireSignOrSeal, "reg.sealSecureChannel", input.RegSealSecureChannel, "reg.signSecureChannel", input.RegSignSecureChannel)
	if !evidenceUnavailable(input.DomainRole) && !strings.HasPrefix(strings.ToLower(strings.TrimSpace(input.DomainRole)), "true|") {
		return notApplicableResult("도메인 구성원 보안 채널 정책은 비도메인 시스템에 적용하지 않습니다.", rawConfig)
	}
	if registryMissing(input.RegRequireSignOrSeal) || registryMissing(input.RegSealSecureChannel) || registryMissing(input.RegSignSecureChannel) {
		return interviewResult("보안 채널 정책의 유효 값을 수집할 수 없습니다.", rawConfig)
	}
	if input.RegRequireSignOrSeal == "1" && input.RegSealSecureChannel == "1" && input.RegSignSecureChannel == "1" {
		return goodResult("보안 채널 암호화·서명 관련 3개 정책이 모두 사용입니다.", rawConfig)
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
	return vulnerableResult("RequireSignOrSeal="+input.RegRequireSignOrSeal+", SealSecureChannel="+input.RegSealSecureChannel+", SignSecureChannel="+input.RegSignSecureChannel, strings.Join(vulnerableLines, "\n"), rawConfig)
}
