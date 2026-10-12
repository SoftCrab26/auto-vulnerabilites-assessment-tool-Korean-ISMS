package main

type W34Input struct {
	Os             string
	ServiceTlntSvr string
}

func checkW34(ctx ScanContext) CheckResult {
	const code = "W-34"
	const description = "Telnet 서비스 비활성화"
	input, errs := loadW34Input(ctx)
	result := evalW34(input)
	result.Code = code
	result.Description = description
	return resultWithErrors(result, errs)
}

func loadW34Input(ctx ScanContext) (W34Input, []string) {
	var input W34Input
	var errs []string
	if output, err := runPowerShell(`
$ErrorActionPreference='Stop'
Get-CimInstance Win32_OperatingSystem | ForEach-Object { $_.Caption + '|' + $_.Version + '|' + $_.BuildNumber }
`); err != nil {
		errs = append(errs, err.Error())
	} else {
		input.Os = output
	}
	if ctx.ServiceErr != nil {
		errs = append(errs, ctx.ServiceErr.Error())
	} else if service, ok := windowsService(ctx.Services, "TlntSvr"); ok {
		input.ServiceTlntSvr = serviceEvidence(service)
	} else {
		input.ServiceTlntSvr = "NOT_INSTALLED"
	}
	return input, errs
}

func evalW34(input W34Input) CheckResult {
	rawConfig := buildRawConfig("os", input.Os, "service.TlntSvr", input.ServiceTlntSvr)
	if !evidenceUnavailable(input.Os) && versionAtLeast(input.Os, 10) {
		return notApplicableResult("W-34는 Windows Server 2012 이하에 적용합니다.", rawConfig)
	}
	if isDisabled(input.ServiceTlntSvr) {
		return goodResult("Telnet 서비스가 설치되지 않았거나 중지되어 있습니다.", rawConfig)
	}
	return interviewResult("Telnet 서비스가 구동 중입니다. NTLM 인증만 허용하는지 확인하거나 서비스를 중지해야 합니다.", rawConfig)
}
