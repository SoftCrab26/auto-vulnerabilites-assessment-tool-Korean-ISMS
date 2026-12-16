package main

import "strings"

type W30Input struct {
	ServiceSNMP     string
	SnmpCommunities string
}

func checkW30(ctx ScanContext) CheckResult {
	const code = "W-30"
	const description = "SNMP Community String 복잡성 설정"
	input, hasData, err := loadW30Input(ctx)
	return newCheckResultBuilder(evalW30(input)).
		withError(err, hasData).
		withCheck(code, description).
		build()
}

func loadW30Input(ctx ScanContext) (W30Input, bool, error) {
	var input W30Input
	var err error
	hasData := false
	if ctx.ServiceErr != nil {
		err = appendError(err, ctx.ServiceErr)
	} else if service, ok := windowsService(ctx.Services, "SNMP"); ok {
		input.ServiceSNMP = serviceEvidence(service)
		hasData = true
	} else {
		input.ServiceSNMP = "NOT_INSTALLED"
		hasData = true
	}
	if output, commandErr := runPowerShell(`
$ErrorActionPreference='Stop'
if (Test-Path 'HKLM:\SYSTEM\CurrentControlSet\Services\SNMP\Parameters\ValidCommunities') { (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\SNMP\Parameters\ValidCommunities').PSObject.Properties | Where-Object { $_.Name -notmatch '^PS' } | ForEach-Object { $_.Name } }
`); commandErr != nil {
		err = appendError(err, commandErr)
	} else {
		input.SnmpCommunities = output
		hasData = true
	}
	return input, hasData, err
}

func evalW30(input W30Input) CheckResult {
	rawConfig := buildRawConfig("service.SNMP", input.ServiceSNMP, "snmpCommunities", input.SnmpCommunities)
	processed := buildRawConfig("service.SNMP", input.ServiceSNMP, "snmpCommunities", input.SnmpCommunities)
	if isDisabled(input.ServiceSNMP) {
		return goodResult(processed, rawConfig)
	}
	communities := input.SnmpCommunities
	if communities != "" && !hasLineEqual(communities, "public") && !hasLineEqual(communities, "private") {
		return goodResult(processed, rawConfig)
	}
	var vulnerableLines []string
	for _, line := range nonEmptyLines(input.SnmpCommunities) {
		if strings.EqualFold(line, "public") || strings.EqualFold(line, "private") {
			vulnerableLines = append(vulnerableLines, line)
		}
	}
	vulnerableConfig := "snmpCommunities=" + strings.Join(vulnerableLines, "\n")
	return vulnerableResult(processed, vulnerableConfig, rawConfig)
}
