package main

import "strings"

type W31Input struct {
	ServiceSNMP  string
	SnmpManagers string
}

func checkW31(ctx ScanContext) CheckResult {
	const code = "W-31"
	const description = "SNMP Access control 설정"
	input, hasData, err := loadW31Input(ctx)
	return newCheckResultBuilder(evalW31(input)).
		withError(err, hasData).
		withCheck(code, description).
		build()
}

func loadW31Input(ctx ScanContext) (W31Input, bool, error) {
	var input W31Input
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
if (Test-Path 'HKLM:\SYSTEM\CurrentControlSet\Services\SNMP\Parameters\PermittedManagers') { (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\SNMP\Parameters\PermittedManagers').PSObject.Properties | Where-Object { $_.Name -match '^\d+$' } | ForEach-Object { [string]$_.Value } }
`); commandErr != nil {
		err = appendError(err, commandErr)
	} else {
		input.SnmpManagers = output
		hasData = true
	}
	return input, hasData, err
}

func evalW31(input W31Input) CheckResult {
	rawConfig := buildRawConfig("service.SNMP", input.ServiceSNMP, "snmpManagers", input.SnmpManagers)
	processed := buildRawConfig("service.SNMP", input.ServiceSNMP, "snmpManagers", input.SnmpManagers)
	if isDisabled(input.ServiceSNMP) {
		return goodResult(processed, rawConfig)
	}
	managers := input.SnmpManagers
	if hasLineEqual(managers, "0.0.0.0") || hasLineEqual(managers, "*") {
		var vulnerableLines []string
		for _, line := range nonEmptyLines(managers) {
			if strings.TrimSpace(line) == "0.0.0.0" || strings.TrimSpace(line) == "*" {
				vulnerableLines = append(vulnerableLines, line)
			}
		}
		return vulnerableResult(processed, "snmpManagers="+strings.Join(vulnerableLines, "\n"), rawConfig)
	}
	if len(nonEmptyLines(managers)) > 0 {
		return goodResult(processed, rawConfig)
	}
	return vulnerableResult(processed, "snmpManagers="+input.SnmpManagers, rawConfig)
}
