package main

type W26Input struct {
	Os           string
	ServiceW3SVC string
}

func checkW26(ctx ScanContext) CheckResult {
	const code = "W-26"
	const description = "RDS(Remote Data Services) 제거"
	input, hasData, err := loadW26Input(ctx)
	return newCheckResultBuilder(evalW26(input)).
		withError(err, hasData).
		withCheck(code, description).
		build()
}

func loadW26Input(ctx ScanContext) (W26Input, bool, error) {
	var input W26Input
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
	} else if service, ok := windowsService(ctx.Services, "W3SVC"); ok {
		input.ServiceW3SVC = serviceEvidence(service)
		hasData = true
	} else {
		input.ServiceW3SVC = "NOT_INSTALLED"
		hasData = true
	}
	return input, hasData, err
}

func evalW26(input W26Input) CheckResult {
	rawConfig := buildRawConfig("os", input.Os, "service.W3SVC", input.ServiceW3SVC)
	if versionAtLeast(input.Os, 6) {
		return notApplicableResult(rawConfig, rawConfig)
	}
	return interviewResult(rawConfig, rawConfig)
}
