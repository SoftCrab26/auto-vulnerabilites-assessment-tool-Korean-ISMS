package main

type W23Input struct {
	ServiceMSFTPSVC string
	ServiceFtpsvc   string
}

func checkW23(ctx ScanContext) CheckResult {
	const code = "W-23"
	const description = "공유 서비스에 대한 익명 접근 제한 설정"
	input, hasData, err := loadW23Input(ctx)
	return newCheckResultBuilder(evalW23(input)).
		withError(err, hasData).
		withCheck(code, description).
		build()
}

func loadW23Input(ctx ScanContext) (W23Input, bool, error) {
	var input W23Input
	var err error
	hasData := false
	if ctx.ServiceErr != nil {
		err = appendError(err, ctx.ServiceErr)
	} else if service, ok := windowsService(ctx.Services, "MSFTPSVC"); ok {
		input.ServiceMSFTPSVC = serviceEvidence(service)
		hasData = true
	} else {
		input.ServiceMSFTPSVC = "NOT_INSTALLED"
		hasData = true
	}
	if ctx.ServiceErr != nil {
		err = appendError(err, ctx.ServiceErr)
	} else if service, ok := windowsService(ctx.Services, "ftpsvc"); ok {
		input.ServiceFtpsvc = serviceEvidence(service)
		hasData = true
	} else {
		input.ServiceFtpsvc = "NOT_INSTALLED"
		hasData = true
	}
	return input, hasData, err
}

func evalW23(input W23Input) CheckResult {
	rawConfig := buildRawConfig("service.MSFTPSVC", input.ServiceMSFTPSVC, "service.ftpsvc", input.ServiceFtpsvc)
	if isDisabled(input.ServiceMSFTPSVC) && isDisabled(input.ServiceFtpsvc) {
		return goodResult(rawConfig, rawConfig)
	}
	return interviewResult(rawConfig, rawConfig)
}
