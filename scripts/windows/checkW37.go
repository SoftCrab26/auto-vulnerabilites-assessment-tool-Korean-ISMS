package main

import "strings"

type W37Input struct {
	ScheduledTasks string
}

func checkW37(ctx ScanContext) CheckResult {
	const code = "W-37"
	const description = "예약된 작업에 의심스러운 명령이 등록되어 있는지 점검"
	input, hasData, err := loadW37Input(ctx)
	return newCheckResultBuilder(evalW37(input)).
		withError(err, hasData).
		withCheck(code, description).
		build()
}

func loadW37Input(ctx ScanContext) (W37Input, bool, error) {
	var input W37Input
	var err error
	hasData := false
	if output, commandErr := runPowerShell(`
$ErrorActionPreference='Stop'
if (Get-Command Get-ScheduledTask -ErrorAction SilentlyContinue) { Get-ScheduledTask | Where-Object { $_.TaskPath -notlike '\Microsoft*' } | ForEach-Object { $actions = ($_.Actions | ForEach-Object { $_.Execute + ' ' + $_.Arguments }) -join '; '; $_.TaskPath + $_.TaskName + '|' + $_.State + '|' + $actions } }
`); commandErr != nil {
		err = appendError(err, commandErr)
	} else {
		input.ScheduledTasks = output
		hasData = true
	}
	return input, hasData, err
}

func evalW37(input W37Input) CheckResult {
	rawConfig := buildRawConfig("scheduledTasks", input.ScheduledTasks)
	if len(nonEmptyLines(input.ScheduledTasks)) == 0 {
		return goodResult("scheduledTasks=<empty>", rawConfig)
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
		return goodResult(input.ScheduledTasks, rawConfig)
	}
	return interviewResult(input.ScheduledTasks, rawConfig)
}
