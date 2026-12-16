package main

type W25Input struct {
	ServiceDNS string
	DnsZones   string
}

func checkW25(ctx ScanContext) CheckResult {
	const code = "W-25"
	const description = "DNS Zone Transfer 설정"
	input, hasData, err := loadW25Input(ctx)
	return newCheckResultBuilder(evalW25(input)).
		withError(err, hasData).
		withCheck(code, description).
		build()
}

func loadW25Input(ctx ScanContext) (W25Input, bool, error) {
	var input W25Input
	var err error
	hasData := false
	if ctx.ServiceErr != nil {
		err = appendError(err, ctx.ServiceErr)
	} else if service, ok := windowsService(ctx.Services, "DNS"); ok {
		input.ServiceDNS = serviceEvidence(service)
		hasData = true
	} else {
		input.ServiceDNS = "NOT_INSTALLED"
		hasData = true
	}
	if output, commandErr := runPowerShell(`
$ErrorActionPreference='Stop'
if (Get-Command Get-DnsServerZone -ErrorAction SilentlyContinue) { Get-DnsServerZone | ForEach-Object { $_.ZoneName + '|' + $_.DynamicUpdate + '|' + $_.SecureSecondaries } }
`); commandErr != nil {
		err = appendError(err, commandErr)
	} else {
		input.DnsZones = output
		hasData = true
	}
	return input, hasData, err
}

func evalW25(input W25Input) CheckResult {
	rawConfig := buildRawConfig("service.DNS", input.ServiceDNS, "dnsZones", input.DnsZones)
	if isDisabled(input.ServiceDNS) {
		return goodResult(rawConfig, rawConfig)
	}
	return interviewResult(rawConfig, rawConfig)
}
