package main

type W44Input struct {
	ServiceRemoteRegistry string
}

func checkW44(ctx ScanContext) CheckResult {
	const code = "W-44"
	const description = "원격으로 액세스할 수 있는 레지스트리 경로"
	input, errs := loadW44Input(ctx)
	result := evalW44(input)
	result.Code = code
	result.Description = description
	return resultWithErrors(result, errs)
}

func loadW44Input(ctx ScanContext) (W44Input, []string) {
	var input W44Input
	var errs []string
	if ctx.ServiceErr != nil {
		errs = append(errs, ctx.ServiceErr.Error())
	} else if service, ok := windowsService(ctx.Services, "RemoteRegistry"); ok {
		input.ServiceRemoteRegistry = serviceEvidence(service)
	} else {
		input.ServiceRemoteRegistry = "NOT_INSTALLED"
	}
	return input, errs
}

func evalW44(input W44Input) CheckResult {
	rawConfig := buildRawConfig("service.RemoteRegistry", input.ServiceRemoteRegistry)
	if isDisabled(input.ServiceRemoteRegistry) {
		return goodResult("Remote Registry 서비스가 중지되어 있습니다.", rawConfig)
	}
	return vulnerableResult("Remote Registry 서비스="+input.ServiceRemoteRegistry, input.ServiceRemoteRegistry, rawConfig)
}
