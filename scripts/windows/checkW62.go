package main

import "strings"

type W62Input struct {
	StartupCommands string
}

func checkW62(ctx ScanContext) CheckResult {
	const code = "W-62"
	const description = "시작프로그램 목록 분석"
	input, errs := loadW62Input(ctx)
	result := evalW62(input)
	result.Code = code
	result.Description = description
	return resultWithErrors(result, errs)
}

func loadW62Input(ctx ScanContext) (W62Input, []string) {
	var input W62Input
	var errs []string
	if output, err := runPowerShell(`
$ErrorActionPreference='Stop'
Get-CimInstance Win32_StartupCommand | ForEach-Object { $_.Name + '|' + $_.Command + '|' + $_.Location }
`); err != nil {
		errs = append(errs, err.Error())
	} else {
		input.StartupCommands = output
	}
	return input, errs
}

func evalW62(input W62Input) CheckResult {
	rawConfig := buildRawConfig("startupCommands", input.StartupCommands)
	if len(nonEmptyLines(input.StartupCommands)) == 0 {
		return goodResult("시작 프로그램이 수집되지 않았습니다.", rawConfig)
	}
	allKnownCommands := true
	for _, command := range nonEmptyLines(input.StartupCommands) {
		normalized := strings.ToLower(strings.ReplaceAll(command, "/", "\\"))
		if !strings.Contains(normalized, "\\windows\\system32\\onedrivesetup.exe") && !strings.Contains(normalized, "\\microsoft\\onedrive\\onedrive.exe") {
			allKnownCommands = false
			break
		}
	}
	if allKnownCommands {
		return goodResult("수집된 시작 프로그램이 Windows OneDrive 기본 구성 요소입니다.", rawConfig)
	}
	return interviewResult("시작 프로그램 목록을 수집했습니다. 불필요하거나 의심스러운 항목을 정기 검토해야 합니다.", rawConfig)
}
