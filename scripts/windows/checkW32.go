package main

import "strings"

type W32Input struct {
	ServiceDNS string
	DnsZones   string
}

func checkW32(ctx ScanContext) CheckResult {
	const code = "W-32"
	const description = "DNS 서비스 구동 점검"
	input, hasData, err := loadW32Input(ctx)
	return newCheckResultBuilder(evalW32(input)).
		withError(err, hasData).
		withCheck(code, description).
		build()
}

func loadW32Input(ctx ScanContext) (W32Input, bool, error) {
	var input W32Input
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

func evalW32(input W32Input) CheckResult {
	rawConfig := buildRawConfig("service.DNS", input.ServiceDNS, "dnsZones", input.DnsZones)
	processed := buildRawConfig("service.DNS", input.ServiceDNS, "dnsZones", input.DnsZones)
	if isDisabled(input.ServiceDNS) {
		return goodResult(processed, rawConfig)
	}
	zones := input.DnsZones
	if evidenceUnavailable(zones) {
		return interviewResult(processed, rawConfig)
	}
	if allLinesContain(zones, "|None|") || allLinesContain(zones, "|0|") {
		return goodResult(processed, rawConfig)
	}
	var vulnerableLines []string
	for _, line := range nonEmptyLines(zones) {
		if !strings.Contains(line, "|None|") && !strings.Contains(line, "|0|") {
			vulnerableLines = append(vulnerableLines, line)
		}
	}
	return vulnerableResult(processed, strings.Join(vulnerableLines, "\n"), rawConfig)
}
