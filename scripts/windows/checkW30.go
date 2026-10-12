package main

import "strings"

type W30Input struct {
	ServiceSNMP     string
	SnmpCommunities string
}

func checkW30(ctx ScanContext) CheckResult {
	const code = "W-30"
	const description = "SNMP Community String 복잡성 설정"
	input, errs := loadW30Input(ctx)
	result := evalW30(input)
	result.Code = code
	result.Description = description
	return resultWithErrors(result, errs)
}

func loadW30Input(ctx ScanContext) (W30Input, []string) {
	var input W30Input
	var errs []string
	if ctx.ServiceErr != nil {
		errs = append(errs, ctx.ServiceErr.Error())
	} else if service, ok := windowsService(ctx.Services, "SNMP"); ok {
		input.ServiceSNMP = serviceEvidence(service)
	} else {
		input.ServiceSNMP = "NOT_INSTALLED"
	}
	if output, err := runPowerShell(`
$ErrorActionPreference='Stop'
if (Test-Path 'HKLM:\SYSTEM\CurrentControlSet\Services\SNMP\Parameters\ValidCommunities') { (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\SNMP\Parameters\ValidCommunities').PSObject.Properties | Where-Object { $_.Name -notmatch '^PS' } | ForEach-Object { $_.Name } }
`); err != nil {
		errs = append(errs, err.Error())
	} else {
		input.SnmpCommunities = output
	}
	return input, errs
}

func evalW30(input W30Input) CheckResult {
	rawConfig := buildRawConfig("service.SNMP", input.ServiceSNMP, "snmpCommunities", input.SnmpCommunities)
	if isDisabled(input.ServiceSNMP) {
		return goodResult("SNMP 서비스를 사용하지 않습니다.", rawConfig)
	}
	communities := input.SnmpCommunities
	if communities != "" && !hasLineEqual(communities, "public") && !hasLineEqual(communities, "private") {
		return goodResult("기본 SNMP Community String을 사용하지 않습니다.", rawConfig)
	}
	var vulnerableLines []string
	for _, line := range nonEmptyLines(input.SnmpCommunities) {
		if strings.EqualFold(line, "public") || strings.EqualFold(line, "private") {
			vulnerableLines = append(vulnerableLines, line)
		}
	}
	vulnerableConfig := "snmpCommunities=" + strings.Join(vulnerableLines, "\n")
	return vulnerableResult("SNMP Community String="+input.SnmpCommunities, vulnerableConfig, rawConfig)
}
