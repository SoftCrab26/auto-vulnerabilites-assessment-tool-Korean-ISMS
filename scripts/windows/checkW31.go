package main

import "strings"

type W31Input struct {
	ServiceSNMP  string
	SnmpManagers string
}

func checkW31(ctx ScanContext) CheckResult {
	const code = "W-31"
	const description = "SNMP Access control 설정"
	input, errs := loadW31Input(ctx)
	result := evalW31(input)
	result.Code = code
	result.Description = description
	return resultWithErrors(result, errs)
}

func loadW31Input(ctx ScanContext) (W31Input, []string) {
	var input W31Input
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
if (Test-Path 'HKLM:\SYSTEM\CurrentControlSet\Services\SNMP\Parameters\PermittedManagers') { (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\SNMP\Parameters\PermittedManagers').PSObject.Properties | Where-Object { $_.Name -match '^\d+$' } | ForEach-Object { [string]$_.Value } }
`); err != nil {
		errs = append(errs, err.Error())
	} else {
		input.SnmpManagers = output
	}
	return input, errs
}

func evalW31(input W31Input) CheckResult {
	rawConfig := buildRawConfig("service.SNMP", input.ServiceSNMP, "snmpManagers", input.SnmpManagers)
	if isDisabled(input.ServiceSNMP) {
		return goodResult("SNMP 서비스를 사용하지 않습니다.", rawConfig)
	}
	managers := input.SnmpManagers
	if hasLineEqual(managers, "0.0.0.0") || hasLineEqual(managers, "*") {
		var vulnerableLines []string
		for _, line := range nonEmptyLines(managers) {
			if strings.TrimSpace(line) == "0.0.0.0" || strings.TrimSpace(line) == "*" {
				vulnerableLines = append(vulnerableLines, line)
			}
		}
		return vulnerableResult("SNMP 패킷 허용 호스트가 전체 호스트로 설정되어 있습니다.", "snmpManagers="+strings.Join(vulnerableLines, "\n"), rawConfig)
	}
	if len(nonEmptyLines(managers)) > 0 {
		return goodResult("SNMP 패킷 허용 관리 호스트가 지정되어 있습니다.", rawConfig)
	}
	return vulnerableResult("SNMP 허용 호스트가 지정되어 있지 않습니다.", "snmpManagers=<empty>", rawConfig)
}
