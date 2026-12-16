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
	input, hasData, err := loadW06Input()
	return newCheckResultBuilder(evalW06(input)).
		withError(err, hasData).
		withCheck(code, description).
		build()
}

func loadW06Input() (W06Input, bool, error) {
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
	var err error
	hasData := false
	if output, commandErr := runPowerShell(administratorsScript); commandErr != nil {
		err = appendError(err, commandErr)
	} else {
		input.Administrators = output
		hasData = true
	}
	if output, commandErr := runPowerShell(accountsScript); commandErr != nil {
		err = appendError(err, commandErr)
	} else {
		input.Accounts = output
		hasData = true
	}
	return input, hasData, err
}

func evalW06(input W06Input) CheckResult {
	raw := "administrators:\n" + input.Administrators + "\naccounts:\n" + input.Accounts
	members := nonEmptyLines(input.Administrators)
	if len(members) == 1 {
		return goodResult("AdministratorMembers:\n"+strings.Join(members, "\n"), raw)
	}
	if len(members) == 0 {
		return interviewResult("AdministratorMembers=<unavailable>", raw)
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
		processed := "AdministratorMembers:\n" + strings.Join(members, "\n") + "\nEnabledMembers=" + strconv.Itoa(enabledMembers) + "\nUnresolvedMembers=" + strconv.Itoa(unresolvedMembers)
		return goodResult(processed, raw)
	}
	processed := "AdministratorMembers:\n" + strings.Join(members, "\n") + "\nEnabledMembers=" + strconv.Itoa(enabledMembers) + "\nUnresolvedMembers=" + strconv.Itoa(unresolvedMembers)
	return interviewResult(processed, raw)
}
