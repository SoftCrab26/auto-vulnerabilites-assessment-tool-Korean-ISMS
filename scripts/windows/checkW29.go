package main

type W29Input struct {
	ServiceSNMP     string
	SnmpCommunities string
}

func checkW29(ctx ScanContext) CheckResult {
	const code = "W-29"
	const description = "불필요한 SNMP 서비스 구동 점검"
	input, errs := loadW29Input(ctx)
	result := evalW29(input)
	result.Code = code
	result.Description = description
	return resultWithErrors(result, errs)
}

func loadW29Input(ctx ScanContext) (W29Input, []string) {
	var input W29Input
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

func evalW29(input W29Input) CheckResult {
	rawConfig := buildRawConfig("service.SNMP", input.ServiceSNMP, "snmpCommunities", input.SnmpCommunities)
	if isDisabled(input.ServiceSNMP) {
		return goodResult("SNMP 서비스를 사용하지 않습니다.", rawConfig)
	}
	if len(nonEmptyLines(input.SnmpCommunities)) > 0 {
		return goodResult("SNMP Community String이 설정되어 있습니다.", rawConfig)
	}
	vulnerableConfig := buildRawConfig("service.SNMP", input.ServiceSNMP, "snmpCommunities", "<empty>")
	return vulnerableResult("SNMP 서비스가 구동 중이나 Community String이 없습니다.", vulnerableConfig, rawConfig)
}
