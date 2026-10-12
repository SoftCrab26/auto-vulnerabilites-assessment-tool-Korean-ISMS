package main

type W19Input struct {
	ServiceW3SVC string
}

func checkW19(ctx ScanContext) CheckResult {
	const code = "W-19"
	const description = "불필요한 IIS 서비스 구동 점검"
	input, errs := loadW19Input(ctx)
	result := evalW19(input)
	result.Code = code
	result.Description = description
	return resultWithErrors(result, errs)
}

func loadW19Input(ctx ScanContext) (W19Input, []string) {
	var input W19Input
	var errs []string
	if ctx.ServiceErr != nil {
		errs = append(errs, ctx.ServiceErr.Error())
	} else if service, ok := windowsService(ctx.Services, "W3SVC"); ok {
		input.ServiceW3SVC = serviceEvidence(service)
	} else {
		input.ServiceW3SVC = "NOT_INSTALLED"
	}
	return input, errs
}

func evalW19(input W19Input) CheckResult {
	rawConfig := buildRawConfig("service.W3SVC", input.ServiceW3SVC)
	if isDisabled(input.ServiceW3SVC) {
		return goodResult("IIS 웹 서비스가 설치되지 않았거나 중지되어 있습니다.", rawConfig)
	}
	return interviewResult("IIS 서비스가 구동 중입니다. 업무상 필요성을 확인해야 합니다.", rawConfig)
}
