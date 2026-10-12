package main

import "strings"

type W16Input struct {
	Shares      string
	ShareAccess string
}

func checkW16(ctx ScanContext) CheckResult {
	const code = "W-16"
	const description = "공유 권한 및 사용자 그룹 설정"
	input, errs := loadW16Input(ctx)
	result := evalW16(input)
	result.Code = code
	result.Description = description
	return resultWithErrors(result, errs)
}

func loadW16Input(ctx ScanContext) (W16Input, []string) {
	var input W16Input
	var errs []string
	if output, err := runPowerShell(`
$ErrorActionPreference='Stop'
Get-CimInstance Win32_Share | ForEach-Object { $_.Name + '|' + $_.Path + '|' + $_.Type }
`); err != nil {
		errs = append(errs, err.Error())
	} else {
		input.Shares = output
	}
	if output, err := runPowerShell(`
$ErrorActionPreference='Stop'
if (Get-Command Get-SmbShareAccess -ErrorAction SilentlyContinue) {
    Get-SmbShare | Where-Object { -not $_.Special } | ForEach-Object {
      $share = $_.Name
      Get-SmbShareAccess -Name $share | ForEach-Object { $share + '|' + $_.AccountName + '|' + $_.AccessControlType + '|' + $_.AccessRight }
    }
  }
`); err != nil {
		errs = append(errs, err.Error())
	} else {
		input.ShareAccess = output
	}
	return input, errs
}

func evalW16(input W16Input) CheckResult {
	rawConfig := buildRawConfig("shares", input.Shares, "shareAccess", input.ShareAccess)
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
			return goodResult("일반 공유 디렉터리가 없습니다.", rawConfig)
		}
		return interviewResult("일반 공유의 ACL을 수집할 수 없습니다. Everyone 권한을 확인해야 합니다.", rawConfig)
	}
	if strings.Contains(access, "|everyone|allow") || strings.Contains(access, "|모든 사용자|allow") || strings.Contains(access, "|s-1-1-0|allow") {
		var vulnerableLines []string
		for _, line := range nonEmptyLines(input.ShareAccess) {
			lower := strings.ToLower(line)
			if strings.Contains(lower, "|everyone|allow") || strings.Contains(lower, "|모든 사용자|allow") || strings.Contains(lower, "|s-1-1-0|allow") {
				vulnerableLines = append(vulnerableLines, line)
			}
		}
		return vulnerableResult("일반 공유에 Everyone 허용 권한이 있습니다.", strings.Join(vulnerableLines, "\n"), rawConfig)
	}
	return goodResult("일반 공유 권한에서 Everyone 허용이 확인되지 않았습니다.", rawConfig)
}
