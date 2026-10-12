package main

import "strconv"

type W36Input struct {
	ServiceTermService string
	RegMaxIdleTime     string
}

func checkW36(ctx ScanContext) CheckResult {
	const code = "W-36"
	const description = "원격터미널 접속 타임아웃 설정"
	input, errs := loadW36Input(ctx)
	result := evalW36(input)
	result.Code = code
	result.Description = description
	return resultWithErrors(result, errs)
}

func loadW36Input(ctx ScanContext) (W36Input, []string) {
	var input W36Input
	var errs []string
	if ctx.ServiceErr != nil {
		errs = append(errs, ctx.ServiceErr.Error())
	} else if service, ok := windowsService(ctx.Services, "TermService"); ok {
		input.ServiceTermService = serviceEvidence(service)
	} else {
		input.ServiceTermService = "NOT_INSTALLED"
	}
	if output, err := runPowerShell(`
$ErrorActionPreference='Stop'; $path='HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services'; $name='MaxIdleTime'
if(-not(Test-Path -LiteralPath $path -ErrorAction Stop)){'__MISSING__'}else{$item=Get-ItemProperty -LiteralPath $path -ErrorAction Stop;$p=$item.PSObject.Properties[$name];if($null -eq $p){'__MISSING__'}elseif($null -eq $p.Value){'__EMPTY__'}else{[string]$p.Value}}
`); err != nil {
		errs = append(errs, err.Error())
	} else {
		input.RegMaxIdleTime = output
	}
	return input, errs
}

func evalW36(input W36Input) CheckResult {
	rawConfig := buildRawConfig("service.TermService", input.ServiceTermService, "reg.maxIdleTime", input.RegMaxIdleTime)
	if isDisabled(input.ServiceTermService) {
		return goodResult("원격 데스크톱 서비스를 사용하지 않습니다.", rawConfig)
	}
	value := intValue(input.RegMaxIdleTime, -1)
	if value > 0 && value <= 1800000 {
		return goodResult("원격터미널 유휴 세션 제한="+strconv.Itoa(value)+"ms", rawConfig)
	}
	return vulnerableResult("MaxIdleTime="+input.RegMaxIdleTime, "MaxIdleTime="+input.RegMaxIdleTime, rawConfig)
}
