package main

type W33Input struct {
	ServiceW3SVC    string
	ServiceMSFTPSVC string
	ServiceFtpsvc   string
	ServiceSMTPSVC  string
}

func checkW33(ctx ScanContext) CheckResult {
	const code = "W-33"
	const description = "HTTP/FTP/SMTP 배너 차단"
	input, hasData, err := loadW33Input(ctx)
	return newCheckResultBuilder(evalW33(input)).
		withError(err, hasData).
		withCheck(code, description).
		build()
}

func loadW33Input(ctx ScanContext) (W33Input, bool, error) {
	var input W33Input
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
	if ctx.ServiceErr != nil {
		err = appendError(err, ctx.ServiceErr)
	} else if service, ok := windowsService(ctx.Services, "SMTPSVC"); ok {
		input.ServiceSMTPSVC = serviceEvidence(service)
		hasData = true
	} else {
		input.ServiceSMTPSVC = "NOT_INSTALLED"
		hasData = true
	}
	return input, hasData, err
}

func evalW33(input W33Input) CheckResult {
	rawConfig := buildRawConfig("service.W3SVC", input.ServiceW3SVC, "service.MSFTPSVC", input.ServiceMSFTPSVC, "service.ftpsvc", input.ServiceFtpsvc, "service.SMTPSVC", input.ServiceSMTPSVC)
	if isDisabled(input.ServiceW3SVC) && isDisabled(input.ServiceMSFTPSVC) && isDisabled(input.ServiceFtpsvc) && isDisabled(input.ServiceSMTPSVC) {
		return goodResult(rawConfig, rawConfig)
	}
	return interviewResult(rawConfig, rawConfig)
}
