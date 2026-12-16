package main

type W29Input struct {
	ServiceSNMP     string
	SnmpCommunities string
}

func checkW29(ctx ScanContext) CheckResult {
	const code = "W-29"
	const description = "불필요한 SNMP 서비스 구동 점검"
	input, hasData, err := loadW29Input(ctx)
	return newCheckResultBuilder(evalW29(input)).
		withError(err, hasData).
		withCheck(code, description).
		build()
}

func loadW29Input(ctx ScanContext) (W29Input, bool, error) {
	var input W29Input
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

func evalW29(input W29Input) CheckResult {
	rawConfig := buildRawConfig("service.SNMP", input.ServiceSNMP, "snmpCommunities", input.SnmpCommunities)
	processed := buildRawConfig("service.SNMP", input.ServiceSNMP, "snmpCommunities", input.SnmpCommunities)
	if isDisabled(input.ServiceSNMP) {
		return goodResult(processed, rawConfig)
	}
	if len(nonEmptyLines(input.SnmpCommunities)) > 0 {
		return goodResult(processed, rawConfig)
	}
	vulnerableConfig := buildRawConfig("service.SNMP", input.ServiceSNMP, "snmpCommunities", input.SnmpCommunities)
	return vulnerableResult(processed, vulnerableConfig, rawConfig)
}
