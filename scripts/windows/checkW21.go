package main

type W21Input struct {
	ServiceMSFTPSVC string
	ServiceFtpsvc   string
}

func checkW21(ctx ScanContext) CheckResult {
	const code = "W-21"
	const description = "암호화되지 않는 FTP 서비스 비활성화"
	input, errs := loadW21Input(ctx)
	result := evalW21(input)
	result.Code = code
	result.Description = description
	return resultWithErrors(result, errs)
}

func loadW21Input(ctx ScanContext) (W21Input, []string) {
	var input W21Input
	var errs []string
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
	return input, errs
}

func evalW21(input W21Input) CheckResult {
	rawConfig := buildRawConfig("service.MSFTPSVC", input.ServiceMSFTPSVC, "service.ftpsvc", input.ServiceFtpsvc)
	if isDisabled(input.ServiceMSFTPSVC) && isDisabled(input.ServiceFtpsvc) {
		return goodResult("평문 FTP 서비스가 중지되어 있습니다.", rawConfig)
	}
	return interviewResult("FTP 서비스가 구동 중입니다. Secure FTP 사용 여부를 확인해야 합니다.", rawConfig)
}
