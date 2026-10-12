package main

import "strings"

type W32Input struct {
	ServiceDNS string
	DnsZones   string
}

func checkW32(ctx ScanContext) CheckResult {
	const code = "W-32"
	const description = "DNS 서비스 구동 점검"
	input, errs := loadW32Input(ctx)
	result := evalW32(input)
	result.Code = code
	result.Description = description
	return resultWithErrors(result, errs)
}

func loadW32Input(ctx ScanContext) (W32Input, []string) {
	var input W32Input
	var errs []string
	if ctx.ServiceErr != nil {
		errs = append(errs, ctx.ServiceErr.Error())
	} else if service, ok := windowsService(ctx.Services, "DNS"); ok {
		input.ServiceDNS = serviceEvidence(service)
	} else {
		input.ServiceDNS = "NOT_INSTALLED"
	}
	if output, err := runPowerShell(`
$ErrorActionPreference='Stop'
if (Get-Command Get-DnsServerZone -ErrorAction SilentlyContinue) { Get-DnsServerZone | ForEach-Object { $_.ZoneName + '|' + $_.DynamicUpdate + '|' + $_.SecureSecondaries } }
`); err != nil {
		errs = append(errs, err.Error())
	} else {
		input.DnsZones = output
	}
	return input, errs
}

func evalW32(input W32Input) CheckResult {
	rawConfig := buildRawConfig("service.DNS", input.ServiceDNS, "dnsZones", input.DnsZones)
	if isDisabled(input.ServiceDNS) {
		return goodResult("DNS 서비스를 사용하지 않습니다.", rawConfig)
	}
	zones := input.DnsZones
	if evidenceUnavailable(zones) {
		return interviewResult("DNS 영역의 동적 업데이트 설정을 수집할 수 없습니다.", rawConfig)
	}
	if allLinesContain(zones, "|None|") || allLinesContain(zones, "|0|") {
		return goodResult("모든 DNS 영역의 동적 업데이트가 없음입니다.", rawConfig)
	}
	var vulnerableLines []string
	for _, line := range nonEmptyLines(zones) {
		if !strings.Contains(line, "|None|") && !strings.Contains(line, "|0|") {
			vulnerableLines = append(vulnerableLines, line)
		}
	}
	return vulnerableResult("DNS 동적 업데이트가 허용된 영역이 있습니다.", strings.Join(vulnerableLines, "\n"), rawConfig)
}
