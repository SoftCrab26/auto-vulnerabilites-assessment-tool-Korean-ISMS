package main

type W34Input struct {
	Os             string
	ServiceTlntSvr string
}

func checkW34(ctx ScanContext) CheckResult {
	const code = "W-34"
	const description = "Telnet 서비스 비활성화"
	input, hasData, err := loadW34Input(ctx)
	return newCheckResultBuilder(evalW34(input)).
		withError(err, hasData).
		withCheck(code, description).
		build()
}

func loadW34Input(ctx ScanContext) (W34Input, bool, error) {
	var input W34Input
	var err error
	hasData := false
	if output, commandErr := runPowerShell(`
$ErrorActionPreference='Stop'
Get-CimInstance Win32_OperatingSystem | ForEach-Object { $_.Caption + '|' + $_.Version + '|' + $_.BuildNumber }
`); commandErr != nil {
		err = appendError(err, commandErr)
	} else {
		input.Os = output
		hasData = true
	}
	if ctx.ServiceErr != nil {
		err = appendError(err, ctx.ServiceErr)
	} else if service, ok := windowsService(ctx.Services, "TlntSvr"); ok {
		input.ServiceTlntSvr = serviceEvidence(service)
		hasData = true
	} else {
		input.ServiceTlntSvr = "NOT_INSTALLED"
		hasData = true
	}
	return input, hasData, err
}

func evalW34(input W34Input) CheckResult {
	rawConfig := buildRawConfig("os", input.Os, "service.TlntSvr", input.ServiceTlntSvr)
	if !evidenceUnavailable(input.Os) && versionAtLeast(input.Os, 10) {
		return notApplicableResult(rawConfig, rawConfig)
	}
	if isDisabled(input.ServiceTlntSvr) {
		return goodResult(rawConfig, rawConfig)
	}
	return interviewResult(rawConfig, rawConfig)
}
