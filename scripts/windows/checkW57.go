package main

import "strings"

type W57Input struct {
	RegLegalNoticeCaption string
	RegLegalNoticeText    string
}

func checkW57(ctx ScanContext) CheckResult {
	const code = "W-57"
	const description = "로그온 시 경고 메시지 설정"
	input, errs := loadW57Input(ctx)
	result := evalW57(input)
	result.Code = code
	result.Description = description
	return resultWithErrors(result, errs)
}

func loadW57Input(ctx ScanContext) (W57Input, []string) {
	var input W57Input
	var errs []string
	if output, err := runPowerShell(`
$ErrorActionPreference='Stop'; $path='HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'; $name='LegalNoticeCaption'
if(-not(Test-Path -LiteralPath $path -ErrorAction Stop)){'__MISSING__'}else{$item=Get-ItemProperty -LiteralPath $path -ErrorAction Stop;$p=$item.PSObject.Properties[$name];if($null -eq $p){'__MISSING__'}elseif($null -eq $p.Value){'__EMPTY__'}else{[string]$p.Value}}
`); err != nil {
		errs = append(errs, err.Error())
	} else {
		input.RegLegalNoticeCaption = output
	}
	if output, err := runPowerShell(`
$ErrorActionPreference='Stop'; $path='HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'; $name='LegalNoticeText'
if(-not(Test-Path -LiteralPath $path -ErrorAction Stop)){'__MISSING__'}else{$item=Get-ItemProperty -LiteralPath $path -ErrorAction Stop;$p=$item.PSObject.Properties[$name];if($null -eq $p){'__MISSING__'}elseif($null -eq $p.Value){'__EMPTY__'}else{[string]$p.Value}}
`); err != nil {
		errs = append(errs, err.Error())
	} else {
		input.RegLegalNoticeText = output
	}
	return input, errs
}

func evalW57(input W57Input) CheckResult {
	rawConfig := buildRawConfig("reg.legalNoticeCaption", input.RegLegalNoticeCaption, "reg.legalNoticeText", input.RegLegalNoticeText)
	if !registryNotSet(input.RegLegalNoticeCaption) && !registryNotSet(input.RegLegalNoticeText) {
		return goodResult("로그온 경고 메시지 제목과 내용이 설정되어 있습니다.", rawConfig)
	}
	var vulnerableLines []string
	if registryNotSet(input.RegLegalNoticeCaption) {
		vulnerableLines = append(vulnerableLines, "LegalNoticeCaption="+input.RegLegalNoticeCaption)
	}
	if registryNotSet(input.RegLegalNoticeText) {
		vulnerableLines = append(vulnerableLines, "LegalNoticeText="+input.RegLegalNoticeText)
	}
	return vulnerableResult("LegalNoticeCaption/LegalNoticeText 설정이 비어 있습니다.", strings.Join(vulnerableLines, "\n"), rawConfig)
}
