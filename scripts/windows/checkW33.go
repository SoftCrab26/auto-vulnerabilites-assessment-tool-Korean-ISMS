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
	input, errs := loadW33Input(ctx)
	result := evalW33(input)
	result.Code = code
	result.Description = description
	return resultWithErrors(result, errs)
}

func loadW33Input(ctx ScanContext) (W33Input, []string) {
	var input W33Input
	var errs []string
	if ctx.ServiceErr != nil {
		errs = append(errs, ctx.ServiceErr.Error())
	} else if service, ok := windowsService(ctx.Services, "W3SVC"); ok {
		input.ServiceW3SVC = serviceEvidence(service)
	} else {
		input.ServiceW3SVC = "NOT_INSTALLED"
	}
	if ctx.ServiceErr != nil {
		errs = append(errs, ctx.ServiceErr.Error())
	} else if service, ok := windowsService(ctx.Services, "MSFTPSVC"); ok {
		input.ServiceMSFTPSVC = serviceEvidence(service)
	} else {
		input.ServiceMSFTPSVC = "NOT_INSTALLED"
	}
	if ctx.ServiceErr != nil {
		errs = append(errs, ctx.ServiceErr.Error())
	} else if service, ok := windowsService(ctx.Services, "ftpsvc"); ok {
		input.ServiceFtpsvc = serviceEvidence(service)
	} else {
		input.ServiceFtpsvc = "NOT_INSTALLED"
	}
	if ctx.ServiceErr != nil {
		errs = append(errs, ctx.ServiceErr.Error())
	} else if service, ok := windowsService(ctx.Services, "SMTPSVC"); ok {
		input.ServiceSMTPSVC = serviceEvidence(service)
	} else {
		input.ServiceSMTPSVC = "NOT_INSTALLED"
	}
	return input, errs
}

func evalW33(input W33Input) CheckResult {
	rawConfig := buildRawConfig("service.W3SVC", input.ServiceW3SVC, "service.MSFTPSVC", input.ServiceMSFTPSVC, "service.ftpsvc", input.ServiceFtpsvc, "service.SMTPSVC", input.ServiceSMTPSVC)
	if isDisabled(input.ServiceW3SVC) && isDisabled(input.ServiceMSFTPSVC) && isDisabled(input.ServiceFtpsvc) && isDisabled(input.ServiceSMTPSVC) {
		return goodResult("HTTP, FTP, SMTP 서비스가 구동되지 않아 배너가 노출되지 않습니다.", rawConfig)
	}
	return interviewResult("HTTP/FTP/SMTP 배너 노출은 실제 접속 응답으로 확인해야 합니다.", rawConfig)
}
