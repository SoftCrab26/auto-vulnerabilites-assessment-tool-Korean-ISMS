package main

type W59Input struct {
	RegLmCompatibilityLevel string
	Os                      string
}

func checkW59(ctx ScanContext) CheckResult {
	const code = "W-59"
	const description = "LAN Manager 인증 수준"
	input, errs := loadW59Input(ctx)
	result := evalW59(input)
	result.Code = code
	result.Description = description
	return resultWithErrors(result, errs)
}

func loadW59Input(ctx ScanContext) (W59Input, []string) {
	var input W59Input
	var errs []string
	if output, err := runPowerShell(`
$ErrorActionPreference='Stop'; $path='HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'; $name='LmCompatibilityLevel'
if(-not(Test-Path -LiteralPath $path -ErrorAction Stop)){'__MISSING__'}else{$item=Get-ItemProperty -LiteralPath $path -ErrorAction Stop;$p=$item.PSObject.Properties[$name];if($null -eq $p){'__MISSING__'}elseif($null -eq $p.Value){'__EMPTY__'}else{[string]$p.Value}}
`); err != nil {
		errs = append(errs, err.Error())
	} else {
		input.RegLmCompatibilityLevel = output
	}
	if output, err := runPowerShell(`
$ErrorActionPreference='Stop'
Get-CimInstance Win32_OperatingSystem | ForEach-Object { $_.Caption + '|' + $_.Version + '|' + $_.BuildNumber }
`); err != nil {
		errs = append(errs, err.Error())
	} else {
		input.Os = output
	}
	return input, errs
}

func evalW59(input W59Input) CheckResult {
	rawConfig := buildRawConfig("reg.lmCompatibilityLevel", input.RegLmCompatibilityLevel, "os", input.Os)
	if registryMissing(input.RegLmCompatibilityLevel) {
		if versionAtLeast(input.Os, 10) {
			return goodResult("Windows 10 이상 기본 LAN Manager 인증 수준(NTLMv2 응답만 보냄 이상)이 적용됩니다.", rawConfig)
		}
		return interviewResult("LAN Manager 인증 수준의 유효 값을 수집할 수 없습니다.", rawConfig)
	}
	if intValue(input.RegLmCompatibilityLevel, -1) >= 3 {
		return goodResult("LAN Manager 인증 수준이 NTLMv2 응답만 보냄 이상입니다.", rawConfig)
	}
	return vulnerableResult("LmCompatibilityLevel="+input.RegLmCompatibilityLevel, "LmCompatibilityLevel="+input.RegLmCompatibilityLevel, rawConfig)
}
