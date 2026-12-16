package main

type W19Input struct {
	ServiceW3SVC string
}

func checkW19(ctx ScanContext) CheckResult {
	const code = "W-19"
	const description = "불필요한 IIS 서비스 구동 점검"
	input, hasData, err := loadW19Input(ctx)
	return newCheckResultBuilder(evalW19(input)).
		withError(err, hasData).
		withCheck(code, description).
		build()
}

func loadW19Input(ctx ScanContext) (W19Input, bool, error) {
	var input W19Input
	var err error
	hasData := false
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

func evalW19(input W19Input) CheckResult {
	rawConfig := buildRawConfig("service.W3SVC", input.ServiceW3SVC)
	processed := "service.W3SVC=" + input.ServiceW3SVC
	if isDisabled(input.ServiceW3SVC) {
		return goodResult(processed, rawConfig)
	}
	return interviewResult(processed, rawConfig)
}
