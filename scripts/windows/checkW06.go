package main

import (
	"strconv"
	"strings"
)

type W06Input struct {
	Administrators string
	Accounts       string
}

func checkW06(ctx ScanContext) CheckResult {
	const code = "W-06"
	const description = "관리자 그룹에 최소한의 사용자 포함"
	input, errs := loadW06Input()
	result := evalW06(input)
	result.Code = code
	result.Description = description
	return resultWithErrors(result, errs)
}

func loadW06Input() (W06Input, []string) {
	const administratorsScript = `
$ErrorActionPreference = 'Stop'
if (Get-Command Get-LocalGroupMember -ErrorAction SilentlyContinue) {
  Get-LocalGroupMember -SID 'S-1-5-32-544' | ForEach-Object { $_.Name + '|' + $_.SID.Value }
} else {
  $group = [ADSI]'WinNT://./Administrators,group'
  @($group.psbase.Invoke('Members')) | ForEach-Object {
    $name = $_.GetType().InvokeMember('Name', 'GetProperty', $null, $_, $null)
    $sid = (New-Object System.Security.Principal.NTAccount($name)).Translate([System.Security.Principal.SecurityIdentifier]).Value
    $name + '|' + $sid
  }
}
`
	const accountsScript = `
$ErrorActionPreference = 'Stop'
if (Get-Command Get-LocalUser -ErrorAction SilentlyContinue) {
  Get-LocalUser | ForEach-Object { $_.Name + '|' + $_.Enabled + '|' + $_.SID.Value }
} else {
  Get-CimInstance Win32_UserAccount -Filter "LocalAccount=True" | ForEach-Object { $_.Name + '|' + (-not $_.Disabled) + '|' + $_.SID }
}
`

	var input W06Input
	var errs []string
	if output, err := runPowerShell(administratorsScript); err != nil {
		errs = append(errs, err.Error())
	} else {
		input.Administrators = output
	}
	if output, err := runPowerShell(accountsScript); err != nil {
		errs = append(errs, err.Error())
	} else {
		input.Accounts = output
	}
	return input, errs
}

func evalW06(input W06Input) CheckResult {
	raw := "administrators:\n" + input.Administrators + "\naccounts:\n" + input.Accounts
	members := nonEmptyLines(input.Administrators)
	if len(members) == 1 {
		return goodResult("Administrators 그룹 구성원 수=1", raw)
	}
	if len(members) == 0 {
		return interviewResult("Administrators 그룹 구성원을 수집할 수 없습니다.", raw)
	}
	enabledMembers, unresolvedMembers := 0, 0
	for _, member := range members {
		parts := strings.Split(member, "|")
		if len(parts) < 2 {
			unresolvedMembers++
			continue
		}
		enabled, found := false, false
		memberSID := strings.TrimSpace(parts[1])
		for _, account := range nonEmptyLines(input.Accounts) {
			accountParts := strings.Split(account, "|")
			if len(accountParts) >= 3 && strings.EqualFold(strings.TrimSpace(accountParts[2]), memberSID) {
				enabled = strings.EqualFold(strings.TrimSpace(accountParts[1]), "true")
				found = true
				break
			}
		}
		if !found {
			unresolvedMembers++
			continue
		}
		if enabled {
			enabledMembers++
		}
	}
	if enabledMembers <= 1 && unresolvedMembers == 0 {
		return goodResult("Administrators 그룹에 활성화된 계정이 "+strconv.Itoa(enabledMembers)+"개이며, 추가 구성원은 비활성화 상태입니다.", raw)
	}
	return interviewResult("Administrators 그룹 구성원 수="+strconv.Itoa(len(members))+"입니다. 불필요한 관리자 계정을 확인해야 합니다.", raw)
}
