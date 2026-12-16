package main

type W22Input struct {
	ServiceMSFTPSVC string
	ServiceFtpsvc   string
	ShareAccess     string
}

func checkW22(ctx ScanContext) CheckResult {
	const code = "W-22"
	const description = "FTP 디렉터리 접근권한 설정"
	input, hasData, err := loadW22Input(ctx)
	return newCheckResultBuilder(evalW22(input)).
		withError(err, hasData).
		withCheck(code, description).
		build()
}

func loadW22Input(ctx ScanContext) (W22Input, bool, error) {
	var input W22Input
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
	if output, commandErr := runPowerShell(`
$ErrorActionPreference='Stop'
if (Get-Command Get-SmbShareAccess -ErrorAction SilentlyContinue) {
    Get-SmbShare | Where-Object { -not $_.Special } | ForEach-Object {
      $share = $_.Name
      Get-SmbShareAccess -Name $share | ForEach-Object { $share + '|' + $_.AccountName + '|' + $_.AccessControlType + '|' + $_.AccessRight }
    }
  }
`); commandErr != nil {
		err = appendError(err, commandErr)
	} else {
		input.ShareAccess = output
		hasData = true
	}
	return input, hasData, err
}

func evalW22(input W22Input) CheckResult {
	rawConfig := buildRawConfig("service.MSFTPSVC", input.ServiceMSFTPSVC, "service.ftpsvc", input.ServiceFtpsvc, "shareAccess", input.ShareAccess)
	if isDisabled(input.ServiceMSFTPSVC) && isDisabled(input.ServiceFtpsvc) {
		return goodResult(rawConfig, rawConfig)
	}
	return interviewResult(rawConfig, rawConfig)
}
