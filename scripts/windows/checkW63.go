package main

import (
	"strconv"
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
	input, errs := loadW63Input(ctx)
	result := evalW63(input)
	result.Code = code
	result.Description = description
	return resultWithErrors(result, errs)
}

func loadW63Input(ctx ScanContext) (W63Input, []string) {
	var input W63Input
	var errs []string
	if output, err := runPowerShell(`
$ErrorActionPreference='Stop'
Get-CimInstance Win32_OperatingSystem | ForEach-Object { $_.Caption + '|' + $_.Version + '|' + $_.BuildNumber }
`); err != nil {
		errs = append(errs, err.Error())
	} else {
		input.Os = output
	}
	if output, err := runPowerShell(`
$ErrorActionPreference='Stop'
Get-CimInstance Win32_ComputerSystem | ForEach-Object { $_.PartOfDomain.ToString() + '|' + $_.DomainRole }
`); err != nil {
		errs = append(errs, err.Error())
	} else {
		input.DomainRole = output
	}
	if output, err := runPowerShell(`
$ErrorActionPreference='Stop'; $path='HKLM:\SYSTEM\CurrentControlSet\Control\Lsa\Kerberos\Parameters'; $name='MaxClockSkew'
if(-not(Test-Path -LiteralPath $path -ErrorAction Stop)){'__MISSING__'}else{$item=Get-ItemProperty -LiteralPath $path -ErrorAction Stop;$p=$item.PSObject.Properties[$name];if($null -eq $p){'__MISSING__'}elseif($null -eq $p.Value){'__EMPTY__'}else{[string]$p.Value}}
`); err != nil {
		errs = append(errs, err.Error())
	} else {
		input.RegMaxClockSkew = output
	}
	return input, errs
}

func evalW63(input W63Input) CheckResult {
	rawConfig := buildRawConfig("os", input.Os, "domainRole", input.DomainRole, "reg.maxClockSkew", input.RegMaxClockSkew)
	domainRole := strings.TrimSpace(input.DomainRole)
	if !evidenceUnavailable(domainRole) && !strings.HasSuffix(domainRole, "|4") && !strings.HasSuffix(domainRole, "|5") {
		return notApplicableResult("W-63은 도메인 컨트롤러 역할의 시스템에 적용합니다.", rawConfig)
	}
	if registryMissing(input.RegMaxClockSkew) {
		return interviewResult("Kerberos 시계 동기화 최대 허용 오차의 유효 값을 수집할 수 없습니다.", rawConfig)
	}
	value := intValue(input.RegMaxClockSkew, -1)
	if value >= 0 && value <= 5 {
		return goodResult("도메인 컨트롤러-사용자 시계 허용 오차="+strconv.Itoa(value)+"분", rawConfig)
	}
	return vulnerableResult("MaxClockSkew="+input.RegMaxClockSkew, "MaxClockSkew="+input.RegMaxClockSkew, rawConfig)
}
