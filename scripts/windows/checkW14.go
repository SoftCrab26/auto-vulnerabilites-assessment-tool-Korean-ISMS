package main

type W14Input struct {
	RegFDenyTSConnections string
	RemoteDesktopUsers    string
	Secpol                string
}

func checkW14(ctx ScanContext) CheckResult {
	const code = "W-14"
	const description = "원격터미널 접속 가능한 사용자 그룹 제한"
	input, errs := loadW14Input(ctx)
	result := evalW14(input)
	result.Code = code
	result.Description = description
	return resultWithErrors(result, errs)
}

func loadW14Input(ctx ScanContext) (W14Input, []string) {
	var input W14Input
	var errs []string
	if output, err := runPowerShell(`
$ErrorActionPreference='Stop'; $path='HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server'; $name='fDenyTSConnections'
if(-not(Test-Path -LiteralPath $path -ErrorAction Stop)){'__MISSING__'}else{$item=Get-ItemProperty -LiteralPath $path -ErrorAction Stop;$p=$item.PSObject.Properties[$name];if($null -eq $p){'__MISSING__'}elseif($null -eq $p.Value){'__EMPTY__'}else{[string]$p.Value}}
`); err != nil {
		errs = append(errs, err.Error())
	} else {
		input.RegFDenyTSConnections = output
	}
	if output, err := runPowerShell(`
$ErrorActionPreference='Stop'
if (Get-Command Get-LocalGroupMember -ErrorAction SilentlyContinue) { Get-LocalGroupMember -SID 'S-1-5-32-555' | ForEach-Object { $_.Name + '|' + $_.SID.Value } }
`); err != nil {
		errs = append(errs, err.Error())
	} else {
		input.RemoteDesktopUsers = output
	}
	if output, err := runPowerShell(`
$ErrorActionPreference='Stop'; $path=Join-Path $env:TEMP ('secuwow-w14-'+[guid]::NewGuid().ToString()+'.inf')
try { secedit.exe /export /cfg $path /areas SECURITYPOLICY USER_RIGHTS /quiet | Out-Null; Get-Content -LiteralPath $path -Raw -ErrorAction Stop }
finally { if(Test-Path -LiteralPath $path){Remove-Item -LiteralPath $path -Force -ErrorAction SilentlyContinue} }
`); err != nil {
		errs = append(errs, err.Error())
	} else {
		input.Secpol = output
	}
	return input, errs
}

func evalW14(input W14Input) CheckResult {
	rawConfig := buildRawConfig("reg.fDenyTSConnections", input.RegFDenyTSConnections, "remoteDesktopUsers", input.RemoteDesktopUsers, "secpol", input.Secpol)
	if input.RegFDenyTSConnections == "1" {
		return goodResult("원격 데스크톱 접속이 허용되지 않아 원격터미널 사용자 그룹 점검이 불필요합니다.", rawConfig)
	}
	if len(nonEmptyLines(input.RemoteDesktopUsers)) == 0 && input.RegFDenyTSConnections == "0" {
		return goodResult("원격 데스크톱이 허용되어 있으나 Remote Desktop Users 그룹에 별도 사용자가 없습니다.", rawConfig)
	}
	return interviewResult("원격터미널 로그온 권한을 수집했습니다. 별도 원격 접속 계정과 그룹 구성원의 업무 필요성을 확인해야 합니다.", rawConfig)
}
