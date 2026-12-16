package main

import "strings"

type W16Input struct {
	Shares      string
	ShareAccess string
}

func checkW16(ctx ScanContext) CheckResult {
	const code = "W-16"
	const description = "공유 권한 및 사용자 그룹 설정"
	input, hasData, err := loadW16Input(ctx)
	return newCheckResultBuilder(evalW16(input)).
		withError(err, hasData).
		withCheck(code, description).
		build()
}

func loadW16Input(ctx ScanContext) (W16Input, bool, error) {
	var input W16Input
	var err error
	hasData := false
	if output, commandErr := runPowerShell(`
$ErrorActionPreference='Stop'
Get-CimInstance Win32_Share | ForEach-Object { $_.Name + '|' + $_.Path + '|' + $_.Type }
`); commandErr != nil {
		err = appendError(err, commandErr)
	} else {
		input.Shares = output
		hasData = true
	}
	if output, commandErr := runPowerShell(`
$ErrorActionPreference='Stop'
if (Get-Command Get-SmbShareAccess -ErrorAction SilentlyContinue) {
    Get-SmbShare | Where-Object { -not $_.Special } | ForEach-Object {
      $share = $_.Name
      Get-SmbShareAccess -Name $share | ForEach-Object { $share + '|' + $_.AccountName + '|' + $_.AccessControlType + '|' + $_.AccessRight }
    }
  }
`); commandErr != nil {
		err = appendError(err, commandErr)
	} else {
		input.ShareAccess = output
		hasData = true
	}
	return input, hasData, err
}

func evalW16(input W16Input) CheckResult {
	rawConfig := buildRawConfig("shares", input.Shares, "shareAccess", input.ShareAccess)
	processed := buildRawConfig("shares", input.Shares, "shareAccess", input.ShareAccess)
	access := strings.ToLower(input.ShareAccess)
	if access == "" {
		hasGeneralShare := false
		for _, share := range nonEmptyLines(input.Shares) {
			name := strings.TrimSpace(strings.SplitN(share, "|", 2)[0])
			if name != "" && !strings.HasSuffix(name, "$") {
				hasGeneralShare = true
				break
			}
		}
		if !hasGeneralShare {
			return goodResult(processed, rawConfig)
		}
		return interviewResult(processed, rawConfig)
	}
	if strings.Contains(access, "|everyone|allow") || strings.Contains(access, "|모든 사용자|allow") || strings.Contains(access, "|s-1-1-0|allow") {
		var vulnerableLines []string
		for _, line := range nonEmptyLines(input.ShareAccess) {
			lower := strings.ToLower(line)
			if strings.Contains(lower, "|everyone|allow") || strings.Contains(lower, "|모든 사용자|allow") || strings.Contains(lower, "|s-1-1-0|allow") {
				vulnerableLines = append(vulnerableLines, line)
			}
		}
		return vulnerableResult(processed, strings.Join(vulnerableLines, "\n"), rawConfig)
	}
	return goodResult(processed, rawConfig)
}
