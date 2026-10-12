package main

type W25Input struct {
	ServiceDNS string
	DnsZones   string
}

func checkW25(ctx ScanContext) CheckResult {
	const code = "W-25"
	const description = "DNS Zone Transfer 설정"
	input, errs := loadW25Input(ctx)
	result := evalW25(input)
	result.Code = code
	result.Description = description
	return resultWithErrors(result, errs)
}

func loadW25Input(ctx ScanContext) (W25Input, []string) {
	var input W25Input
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

func evalW25(input W25Input) CheckResult {
	rawConfig := buildRawConfig("service.DNS", input.ServiceDNS, "dnsZones", input.DnsZones)
	if isDisabled(input.ServiceDNS) {
		return goodResult("DNS 서비스를 사용하지 않습니다.", rawConfig)
	}
	return interviewResult("DNS 서비스를 사용 중입니다. 영역 전송을 금지하거나 지정 보조 서버로만 제한했는지 확인해야 합니다.", rawConfig)
}
