package main

type W23Input struct {
	ServiceMSFTPSVC string
	ServiceFtpsvc   string
}

func checkW23(ctx ScanContext) CheckResult {
	const code = "W-23"
	const description = "공유 서비스에 대한 익명 접근 제한 설정"
	input, errs := loadW23Input(ctx)
	result := evalW23(input)
	result.Code = code
	result.Description = description
	return resultWithErrors(result, errs)
}

func loadW23Input(ctx ScanContext) (W23Input, []string) {
	var input W23Input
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

func evalW23(input W23Input) CheckResult {
	rawConfig := buildRawConfig("service.MSFTPSVC", input.ServiceMSFTPSVC, "service.ftpsvc", input.ServiceFtpsvc)
	if isDisabled(input.ServiceMSFTPSVC) && isDisabled(input.ServiceFtpsvc) {
		return goodResult("FTP 서비스를 사용하지 않습니다.", rawConfig)
	}
	return interviewResult("FTP 서비스가 구동 중입니다. 홈 디렉터리 ACL, 익명 인증, IP 접근 제어를 IIS 설정에서 확인해야 합니다.", rawConfig)
}
