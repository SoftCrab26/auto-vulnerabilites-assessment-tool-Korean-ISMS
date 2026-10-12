package main

type W26Input struct {
	Os           string
	ServiceW3SVC string
}

func checkW26(ctx ScanContext) CheckResult {
	const code = "W-26"
	const description = "RDS(Remote Data Services) 제거"
	input, errs := loadW26Input(ctx)
	result := evalW26(input)
	result.Code = code
	result.Description = description
	return resultWithErrors(result, errs)
}

func loadW26Input(ctx ScanContext) (W26Input, []string) {
	var input W26Input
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
	} else if service, ok := windowsService(ctx.Services, "W3SVC"); ok {
		input.ServiceW3SVC = serviceEvidence(service)
	} else {
		input.ServiceW3SVC = "NOT_INSTALLED"
	}
	return input, errs
}

func evalW26(input W26Input) CheckResult {
	rawConfig := buildRawConfig("os", input.Os, "service.W3SVC", input.ServiceW3SVC)
	if versionAtLeast(input.Os, 6) {
		return notApplicableResult("Windows Server 2008 이상에서는 RDS(Remote Data Services) 항목이 적용되지 않습니다.", rawConfig)
	}
	return interviewResult("레거시 OS입니다. IIS의 msadc 가상 디렉터리와 ADC 레지스트리 키를 확인해야 합니다.", rawConfig)
}
