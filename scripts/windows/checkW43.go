package main

import "strings"

type W43Input struct {
	EventLogAcl string
}

func checkW43(ctx ScanContext) CheckResult {
	const code = "W-43"
	const description = "이벤트 로그 파일 접근 통제 설정"
	input, hasData, err := loadW43Input(ctx)
	return newCheckResultBuilder(evalW43(input)).
		withError(err, hasData).
		withCheck(code, description).
		build()
}

func loadW43Input(ctx ScanContext) (W43Input, bool, error) {
	var input W43Input
	var err error
	hasData := false
	if output, commandErr := runPowerShell(`
$ErrorActionPreference='Stop'
foreach ($path in @(
    (Join-Path $env:SystemRoot 'System32\config'),
    (Join-Path $env:SystemRoot 'System32\LogFiles'),
    (Join-Path $env:SystemRoot 'System32\winevt\Logs')
  )) {
    if (Test-Path -LiteralPath $path) {
      (Get-Acl -LiteralPath $path).Access | ForEach-Object { $path + '|' + $_.IdentityReference.Value + '|' + $_.FileSystemRights + '|' + $_.AccessControlType }
    }
  }
`); commandErr != nil {
		err = appendError(err, commandErr)
	} else {
		input.EventLogAcl = output
		hasData = true
	}
	return input, hasData, err
}

func evalW43(input W43Input) CheckResult {
	rawConfig := buildRawConfig("eventLogAcl", input.EventLogAcl)
	acl := strings.ToLower(input.EventLogAcl)
	if evidenceUnavailable(acl) {
		return interviewResult("eventLogAcl=<unavailable>", rawConfig)
	}
	if strings.Contains(acl, "|everyone|") || strings.Contains(acl, "|모든 사용자|") || strings.Contains(acl, "|s-1-1-0|") {
		var vulnerableLines []string
		for _, line := range nonEmptyLines(input.EventLogAcl) {
			lower := strings.ToLower(line)
			if strings.Contains(lower, "|everyone|") || strings.Contains(lower, "|모든 사용자|") || strings.Contains(lower, "|s-1-1-0|") {
				vulnerableLines = append(vulnerableLines, line)
			}
		}
		return vulnerableResult(input.EventLogAcl, strings.Join(vulnerableLines, "\n"), rawConfig)
	}
	return goodResult(input.EventLogAcl, rawConfig)
}
