package main

type W21Input struct {
	ServiceMSFTPSVC string
	ServiceFtpsvc   string
}

func checkW21(ctx ScanContext) CheckResult {
	const code = "W-21"
	const description = "암호화되지 않는 FTP 서비스 비활성화"
	input, hasData, err := loadW21Input(ctx)
	return newCheckResultBuilder(evalW21(input)).
		withError(err, hasData).
		withCheck(code, description).
		build()
}

func loadW21Input(ctx ScanContext) (W21Input, bool, error) {
	var input W21Input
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

func evalW21(input W21Input) CheckResult {
	rawConfig := buildRawConfig("service.MSFTPSVC", input.ServiceMSFTPSVC, "service.ftpsvc", input.ServiceFtpsvc)
	if isDisabled(input.ServiceMSFTPSVC) && isDisabled(input.ServiceFtpsvc) {
		return goodResult(rawConfig, rawConfig)
	}
	return interviewResult(rawConfig, rawConfig)
}
