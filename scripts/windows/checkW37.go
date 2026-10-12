package main

import "strings"

type W37Input struct {
	ScheduledTasks string
}

func checkW37(ctx ScanContext) CheckResult {
	const code = "W-37"
	const description = "예약된 작업에 의심스러운 명령이 등록되어 있는지 점검"
	input, errs := loadW37Input(ctx)
	result := evalW37(input)
	result.Code = code
	result.Description = description
	return resultWithErrors(result, errs)
}

func loadW37Input(ctx ScanContext) (W37Input, []string) {
	var input W37Input
	var errs []string
	if output, err := runPowerShell(`
$ErrorActionPreference='Stop'
if (Get-Command Get-ScheduledTask -ErrorAction SilentlyContinue) { Get-ScheduledTask | Where-Object { $_.TaskPath -notlike '\Microsoft*' } | ForEach-Object { $actions = ($_.Actions | ForEach-Object { $_.Execute + ' ' + $_.Arguments }) -join '; '; $_.TaskPath + $_.TaskName + '|' + $_.State + '|' + $actions } }
`); err != nil {
		errs = append(errs, err.Error())
	} else {
		input.ScheduledTasks = output
	}
	return input, errs
}

func evalW37(input W37Input) CheckResult {
	rawConfig := buildRawConfig("scheduledTasks", input.ScheduledTasks)
	if len(nonEmptyLines(input.ScheduledTasks)) == 0 {
		return goodResult("비표준 예약 작업이 수집되지 않았습니다.", rawConfig)
	}
	allKnownTasks := true
	for _, task := range nonEmptyLines(input.ScheduledTasks) {
		name := strings.ToLower(strings.TrimSpace(strings.SplitN(task, "|", 2)[0]))
		switch {
		case strings.HasPrefix(name, "\\microsoft\\"):
		case strings.HasPrefix(name, "\\microsoftedgeupdate"):
		case strings.HasPrefix(name, "\\onedrive"):
		case strings.HasPrefix(name, "\\agent activation runtime\\"):
		default:
			allKnownTasks = false
		}
		if !allKnownTasks {
			break
		}
	}
	if allKnownTasks {
		return goodResult("수집된 비표준 예약 작업이 Microsoft Edge, OneDrive, Agent Activation Runtime의 알려진 작업입니다.", rawConfig)
	}
	return interviewResult("비표준 예약 작업이 있습니다. 실행 명령과 파일의 업무 필요성을 확인해야 합니다.", rawConfig)
}
