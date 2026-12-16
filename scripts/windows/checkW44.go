package main

type W44Input struct {
	ServiceRemoteRegistry string
}

func checkW44(ctx ScanContext) CheckResult {
	const code = "W-44"
	const description = "원격으로 액세스할 수 있는 레지스트리 경로"
	input, hasData, err := loadW44Input(ctx)
	return newCheckResultBuilder(evalW44(input)).
		withError(err, hasData).
		withCheck(code, description).
		build()
}

func loadW44Input(ctx ScanContext) (W44Input, bool, error) {
	var input W44Input
	var err error
	hasData := false
	if ctx.ServiceErr != nil {
		err = appendError(err, ctx.ServiceErr)
	} else if service, ok := windowsService(ctx.Services, "RemoteRegistry"); ok {
		input.ServiceRemoteRegistry = serviceEvidence(service)
		hasData = true
	} else {
		input.ServiceRemoteRegistry = "NOT_INSTALLED"
		hasData = true
	}
	return input, hasData, err
}

func evalW44(input W44Input) CheckResult {
	rawConfig := buildRawConfig("service.RemoteRegistry", input.ServiceRemoteRegistry)
	processed := "service.RemoteRegistry=" + input.ServiceRemoteRegistry
	if isDisabled(input.ServiceRemoteRegistry) {
		return goodResult(processed, rawConfig)
	}
	return vulnerableResult(processed, processed, rawConfig)
}
