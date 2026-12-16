package main

type W24Input struct {
	ServiceMSFTPSVC string
	ServiceFtpsvc   string
}

func checkW24(ctx ScanContext) CheckResult {
	const code = "W-24"
	const description = "FTP 접근 제어 설정"
	input, hasData, err := loadW24Input(ctx)
	return newCheckResultBuilder(evalW24(input)).
		withError(err, hasData).
		withCheck(code, description).
		build()
}

func loadW24Input(ctx ScanContext) (W24Input, bool, error) {
	var input W24Input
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

func evalW24(input W24Input) CheckResult {
	rawConfig := buildRawConfig("service.MSFTPSVC", input.ServiceMSFTPSVC, "service.ftpsvc", input.ServiceFtpsvc)
	if isDisabled(input.ServiceMSFTPSVC) && isDisabled(input.ServiceFtpsvc) {
		return goodResult(rawConfig, rawConfig)
	}
	return interviewResult(rawConfig, rawConfig)
}
