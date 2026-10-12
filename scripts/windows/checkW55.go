package main

type W55Input struct {
	RegAddPrinterDrivers string
	Secpol               string
}

func checkW55(ctx ScanContext) CheckResult {
	const code = "W-55"
	const description = "사용자가 프린터 드라이버를 설치할 수 없게 함"
	input, errs := loadW55Input(ctx)
	result := evalW55(input)
	result.Code = code
	result.Description = description
	return resultWithErrors(result, errs)
}

func loadW55Input(ctx ScanContext) (W55Input, []string) {
	var input W55Input
	var errs []string
	if output, err := runPowerShell(`
$ErrorActionPreference='Stop'; $path='HKLM:\SYSTEM\CurrentControlSet\Control\Print\Providers\LanMan Print Services\Servers'; $name='AddPrinterDrivers'
if(-not(Test-Path -LiteralPath $path -ErrorAction Stop)){'__MISSING__'}else{$item=Get-ItemProperty -LiteralPath $path -ErrorAction Stop;$p=$item.PSObject.Properties[$name];if($null -eq $p){'__MISSING__'}elseif($null -eq $p.Value){'__EMPTY__'}else{[string]$p.Value}}
`); err != nil {
		errs = append(errs, err.Error())
	} else {
		input.RegAddPrinterDrivers = output
	}
	if output, err := runPowerShell(`
$ErrorActionPreference='Stop'; $path=Join-Path $env:TEMP ('secuwow-w55-'+[guid]::NewGuid().ToString()+'.inf')
try { secedit.exe /export /cfg $path /areas SECURITYPOLICY USER_RIGHTS /quiet | Out-Null; Get-Content -LiteralPath $path -Raw -ErrorAction Stop }
finally { if(Test-Path -LiteralPath $path){Remove-Item -LiteralPath $path -Force -ErrorAction SilentlyContinue} }
`); err != nil {
		errs = append(errs, err.Error())
	} else {
		input.Secpol = output
	}
	return input, errs
}

func evalW55(input W55Input) CheckResult {
	rawConfig := buildRawConfig("reg.addPrinterDrivers", input.RegAddPrinterDrivers, "secpol", input.Secpol)
	policy := input.Secpol
	if input.RegAddPrinterDrivers == "1" || policyValue(policy, "AddPrinterDrivers") == "1" {
		return goodResult("사용자의 프린터 드라이버 설치가 금지되어 있습니다.", rawConfig)
	}
	if registryMissing(input.RegAddPrinterDrivers) && policyValue(policy, "AddPrinterDrivers") == "" {
		return interviewResult("프린터 드라이버 설치 금지 정책의 유효 값을 수집할 수 없습니다.", rawConfig)
	}
	vulnerableConfig := "AddPrinterDrivers=" + input.RegAddPrinterDrivers
	if value := policyValue(policy, "AddPrinterDrivers"); value != "" {
		vulnerableConfig += "\n" + configLine(policy, "AddPrinterDrivers")
	}
	return vulnerableResult("AddPrinterDrivers="+input.RegAddPrinterDrivers, vulnerableConfig, rawConfig)
}
