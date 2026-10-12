package main

type W22Input struct {
	ServiceMSFTPSVC string
	ServiceFtpsvc   string
	ShareAccess     string
}

func checkW22(ctx ScanContext) CheckResult {
	const code = "W-22"
	const description = "FTP 디렉터리 접근권한 설정"
	input, errs := loadW22Input(ctx)
	result := evalW22(input)
	result.Code = code
	result.Description = description
	return resultWithErrors(result, errs)
}

func loadW22Input(ctx ScanContext) (W22Input, []string) {
	var input W22Input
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
	if output, err := runPowerShell(`
$ErrorActionPreference='Stop'
if (Get-Command Get-SmbShareAccess -ErrorAction SilentlyContinue) {
    Get-SmbShare | Where-Object { -not $_.Special } | ForEach-Object {
      $share = $_.Name
      Get-SmbShareAccess -Name $share | ForEach-Object { $share + '|' + $_.AccountName + '|' + $_.AccessControlType + '|' + $_.AccessRight }
    }
  }
`); err != nil {
		errs = append(errs, err.Error())
	} else {
		input.ShareAccess = output
	}
	return input, errs
}

func evalW22(input W22Input) CheckResult {
	rawConfig := buildRawConfig("service.MSFTPSVC", input.ServiceMSFTPSVC, "service.ftpsvc", input.ServiceFtpsvc, "shareAccess", input.ShareAccess)
	if isDisabled(input.ServiceMSFTPSVC) && isDisabled(input.ServiceFtpsvc) {
		return goodResult("FTP 서비스를 사용하지 않습니다.", rawConfig)
	}
	return interviewResult("FTP 서비스가 구동 중입니다. 홈 디렉터리 ACL, 익명 인증, IP 접근 제어를 IIS 설정에서 확인해야 합니다.", rawConfig)
}
