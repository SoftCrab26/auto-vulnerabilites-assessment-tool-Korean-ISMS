package main

import (
	"fmt"
	"strings"
	"testing"
)

type testFacts map[string]string

type testInput struct {
	Facts testFacts
}

func testFact(facts testFacts, name string) string {
	return strings.TrimSpace(facts[name])
}

var windowsEvaluatorsForTest = map[string]func(testInput) CheckResult{
	"W-01": func(input testInput) CheckResult {
		return evalW01(W01Input{Accounts: testFact(input.Facts, "accounts")})
	},
	"W-02": func(input testInput) CheckResult {
		return evalW02(W02Input{Accounts: testFact(input.Facts, "accounts")})
	},
	"W-03": func(input testInput) CheckResult {
		return evalW03(W03Input{Accounts: testFact(input.Facts, "accounts")})
	},
	"W-04": func(input testInput) CheckResult {
		return evalW04(W04Input{SecurityPolicy: testFact(input.Facts, "secpol")})
	},
	"W-05": func(input testInput) CheckResult {
		return evalW05(W05Input{SecurityPolicy: testFact(input.Facts, "secpol")})
	},
	"W-06": func(input testInput) CheckResult {
		return evalW06(W06Input{Administrators: testFact(input.Facts, "administrators"), Accounts: testFact(input.Facts, "accounts")})
	},
	"W-07": func(input testInput) CheckResult {
		return evalW07(W07Input{SecurityPolicy: testFact(input.Facts, "secpol"), RegistryEvidence: "EveryoneIncludesAnonymous=" + testFact(input.Facts, "reg.everyoneIncludesAnonymous")})
	},
	"W-08": func(input testInput) CheckResult {
		return evalW08(W08Input{SecurityPolicy: testFact(input.Facts, "secpol")})
	},
	"W-09": func(input testInput) CheckResult {
		return evalW09(W09Input{SecurityPolicy: testFact(input.Facts, "secpol")})
	},
	"W-10": func(input testInput) CheckResult {
		return evalW10(W10Input{RegistryEvidence: "DontDisplayLastUserName=" + testFact(input.Facts, "reg.dontDisplayLastUserName")})
	},
	"W-11": func(input testInput) CheckResult {
		return evalW11(W11Input{SecurityPolicy: testFact(input.Facts, "secpol")})
	},
	"W-12": func(input testInput) CheckResult {
		return evalW12(W12Input{SecurityPolicy: testFact(input.Facts, "secpol"), RegistryEvidence: "LsaAnonymousNameLookup=" + testFact(input.Facts, "reg.lsaAnonymousNameLookup")})
	},
	"W-13": func(input testInput) CheckResult {
		return evalW13(W13Input{RegistryEvidence: "LimitBlankPasswordUse=" + testFact(input.Facts, "reg.limitBlankPasswordUse")})
	},
	"W-14": func(input testInput) CheckResult {
		return evalW14(W14Input{RegFDenyTSConnections: testFact(input.Facts, "reg.fDenyTSConnections"), RemoteDesktopUsers: testFact(input.Facts, "remoteDesktopUsers"), Secpol: testFact(input.Facts, "secpol")})
	}, "W-15": func(input testInput) CheckResult {
		return evalW15(W15Input{Os: testFact(input.Facts, "os"), Secpol: testFact(input.Facts, "secpol")})
	}, "W-16": func(input testInput) CheckResult {
		return evalW16(W16Input{Shares: testFact(input.Facts, "shares"), ShareAccess: testFact(input.Facts, "shareAccess")})
	},
	"W-17": func(input testInput) CheckResult {
		return evalW17(W17Input{RegAutoShareServer: testFact(input.Facts, "reg.autoShareServer"), RegAutoShareWks: testFact(input.Facts, "reg.autoShareWks"), Shares: testFact(input.Facts, "shares")})
	}, "W-18": func(input testInput) CheckResult {
		return evalW18(W18Input{ServiceAlerter: testFact(input.Facts, "service.Alerter"), ServiceWuauserv: testFact(input.Facts, "service.wuauserv"), ServiceClipSrv: testFact(input.Facts, "service.ClipSrv"), ServiceBrowser: testFact(input.Facts, "service.Browser"), ServiceCryptSvc: testFact(input.Facts, "service.CryptSvc"), ServiceDhcp: testFact(input.Facts, "service.Dhcp"), ServiceTrkWks: testFact(input.Facts, "service.TrkWks"), ServiceTrkSrv: testFact(input.Facts, "service.TrkSrv"), ServiceDnscache: testFact(input.Facts, "service.Dnscache"), ServiceWerSvc: testFact(input.Facts, "service.WerSvc"), ServiceHidserv: testFact(input.Facts, "service.hidserv"), ServiceImapiService: testFact(input.Facts, "service.ImapiService"), ServiceIrmon: testFact(input.Facts, "service.Irmon"), ServiceMessenger: testFact(input.Facts, "service.Messenger"), ServiceMnmsrvc: testFact(input.Facts, "service.mnmsrvc"), ServiceWmdmPmSN: testFact(input.Facts, "service.WmdmPmSN"), ServiceSpooler: testFact(input.Facts, "service.Spooler"), ServiceRemoteRegistry: testFact(input.Facts, "service.RemoteRegistry"), ServiceSimpTcp: testFact(input.Facts, "service.SimpTcp"), ServiceSSDPSRV: testFact(input.Facts, "service.SSDPSRV"), ServiceWZCSVC: testFact(input.Facts, "service.WZCSVC"), ServiceWlanSvc: testFact(input.Facts, "service.WlanSvc")})
	}, "W-19": func(input testInput) CheckResult {
		return evalW19(W19Input{ServiceW3SVC: testFact(input.Facts, "service.W3SVC")})
	}, "W-20": func(input testInput) CheckResult { return evalW20(W20Input{Netbios: testFact(input.Facts, "netbios")}) },
	"W-21": func(input testInput) CheckResult {
		return evalW21(W21Input{ServiceMSFTPSVC: testFact(input.Facts, "service.MSFTPSVC"), ServiceFtpsvc: testFact(input.Facts, "service.ftpsvc")})
	}, "W-22": func(input testInput) CheckResult {
		return evalW22(W22Input{ServiceMSFTPSVC: testFact(input.Facts, "service.MSFTPSVC"), ServiceFtpsvc: testFact(input.Facts, "service.ftpsvc"), ShareAccess: testFact(input.Facts, "shareAccess")})
	}, "W-23": func(input testInput) CheckResult {
		return evalW23(W23Input{ServiceMSFTPSVC: testFact(input.Facts, "service.MSFTPSVC"), ServiceFtpsvc: testFact(input.Facts, "service.ftpsvc")})
	}, "W-24": func(input testInput) CheckResult {
		return evalW24(W24Input{ServiceMSFTPSVC: testFact(input.Facts, "service.MSFTPSVC"), ServiceFtpsvc: testFact(input.Facts, "service.ftpsvc")})
	},
	"W-25": func(input testInput) CheckResult {
		return evalW25(W25Input{ServiceDNS: testFact(input.Facts, "service.DNS"), DnsZones: testFact(input.Facts, "dnsZones")})
	}, "W-26": func(input testInput) CheckResult {
		return evalW26(W26Input{Os: testFact(input.Facts, "os"), ServiceW3SVC: testFact(input.Facts, "service.W3SVC")})
	}, "W-27": func(input testInput) CheckResult {
		return evalW27(W27Input{Os: testFact(input.Facts, "os"), Hotfixes: testFact(input.Facts, "hotfixes")})
	}, "W-28": func(input testInput) CheckResult {
		return evalW28(W28Input{ServiceTermService: testFact(input.Facts, "service.TermService"), RegMinEncryptionLevel: testFact(input.Facts, "reg.minEncryptionLevel")})
	},
	"W-29": func(input testInput) CheckResult {
		return evalW29(W29Input{ServiceSNMP: testFact(input.Facts, "service.SNMP"), SnmpCommunities: testFact(input.Facts, "snmpCommunities")})
	}, "W-30": func(input testInput) CheckResult {
		return evalW30(W30Input{ServiceSNMP: testFact(input.Facts, "service.SNMP"), SnmpCommunities: testFact(input.Facts, "snmpCommunities")})
	}, "W-31": func(input testInput) CheckResult {
		return evalW31(W31Input{ServiceSNMP: testFact(input.Facts, "service.SNMP"), SnmpManagers: testFact(input.Facts, "snmpManagers")})
	}, "W-32": func(input testInput) CheckResult {
		return evalW32(W32Input{ServiceDNS: testFact(input.Facts, "service.DNS"), DnsZones: testFact(input.Facts, "dnsZones")})
	},
	"W-33": func(input testInput) CheckResult {
		return evalW33(W33Input{ServiceW3SVC: testFact(input.Facts, "service.W3SVC"), ServiceMSFTPSVC: testFact(input.Facts, "service.MSFTPSVC"), ServiceFtpsvc: testFact(input.Facts, "service.ftpsvc"), ServiceSMTPSVC: testFact(input.Facts, "service.SMTPSVC")})
	}, "W-34": func(input testInput) CheckResult {
		return evalW34(W34Input{Os: testFact(input.Facts, "os"), ServiceTlntSvr: testFact(input.Facts, "service.TlntSvr")})
	}, "W-35": func(input testInput) CheckResult { return evalW35(W35Input{OdbcDSN: testFact(input.Facts, "odbcDSN")}) }, "W-36": func(input testInput) CheckResult {
		return evalW36(W36Input{ServiceTermService: testFact(input.Facts, "service.TermService"), RegMaxIdleTime: testFact(input.Facts, "reg.maxIdleTime")})
	},
	"W-37": func(input testInput) CheckResult {
		return evalW37(W37Input{ScheduledTasks: testFact(input.Facts, "scheduledTasks")})
	}, "W-38": func(input testInput) CheckResult {
		return evalW38(W38Input{Os: testFact(input.Facts, "os"), Hotfixes: testFact(input.Facts, "hotfixes")})
	}, "W-39": func(input testInput) CheckResult {
		return evalW39(W39Input{Antivirus: testFact(input.Facts, "antivirus")})
	}, "W-40": func(input testInput) CheckResult {
		return evalW40(W40Input{Secpol: testFact(input.Facts, "secpol"), AuditPolicy: testFact(input.Facts, "auditPolicy")})
	},
	"W-41": func(input testInput) CheckResult {
		return evalW41(W41Input{TimeStatus: testFact(input.Facts, "timeStatus")})
	}, "W-42": func(input testInput) CheckResult {
		return evalW42(W42Input{Os: testFact(input.Facts, "os"), EventLogs: testFact(input.Facts, "eventLogs")})
	}, "W-43": func(input testInput) CheckResult {
		return evalW43(W43Input{EventLogAcl: testFact(input.Facts, "eventLogAcl")})
	}, "W-44": func(input testInput) CheckResult {
		return evalW44(W44Input{ServiceRemoteRegistry: testFact(input.Facts, "service.RemoteRegistry")})
	},
	"W-45": func(input testInput) CheckResult {
		return evalW45(W45Input{Antivirus: testFact(input.Facts, "antivirus")})
	}, "W-46": func(input testInput) CheckResult { return evalW46(W46Input{SamAcl: testFact(input.Facts, "samAcl")}) }, "W-47": func(input testInput) CheckResult {
		return evalW47(W47Input{RegScreenSaveActive: testFact(input.Facts, "reg.screenSaveActive"), RegScreenSaveTimeOut: testFact(input.Facts, "reg.screenSaveTimeOut"), RegScreenSaverIsSecure: testFact(input.Facts, "reg.screenSaverIsSecure")})
	}, "W-48": func(input testInput) CheckResult {
		return evalW48(W48Input{RegShutdownWithoutLogon: testFact(input.Facts, "reg.shutdownWithoutLogon")})
	},
	"W-49": func(input testInput) CheckResult { return evalW49(W49Input{Secpol: testFact(input.Facts, "secpol")}) }, "W-50": func(input testInput) CheckResult {
		return evalW50(W50Input{RegCrashOnAuditFail: testFact(input.Facts, "reg.crashOnAuditFail")})
	}, "W-51": func(input testInput) CheckResult {
		return evalW51(W51Input{RegRestrictAnonymous: testFact(input.Facts, "reg.restrictAnonymous")})
	}, "W-52": func(input testInput) CheckResult {
		return evalW52(W52Input{RegAutoAdminLogon: testFact(input.Facts, "reg.autoAdminLogon"), RegDefaultPassword: testFact(input.Facts, "reg.defaultPassword")})
	},
	"W-53": func(input testInput) CheckResult { return evalW53(W53Input{Secpol: testFact(input.Facts, "secpol")}) }, "W-54": func(input testInput) CheckResult {
		return evalW54(W54Input{RegSynAttackProtect: testFact(input.Facts, "reg.synAttackProtect"), RegEnableDeadGWDetect: testFact(input.Facts, "reg.enableDeadGWDetect"), RegKeepAliveTime: testFact(input.Facts, "reg.keepAliveTime"), RegNoNameReleaseOnDemand: testFact(input.Facts, "reg.noNameReleaseOnDemand")})
	}, "W-55": func(input testInput) CheckResult {
		return evalW55(W55Input{RegAddPrinterDrivers: testFact(input.Facts, "reg.addPrinterDrivers"), Secpol: testFact(input.Facts, "secpol")})
	}, "W-56": func(input testInput) CheckResult {
		return evalW56(W56Input{RegEnableForcedLogOff: testFact(input.Facts, "reg.enableForcedLogOff"), RegAutoDisconnect: testFact(input.Facts, "reg.autoDisconnect")})
	},
	"W-57": func(input testInput) CheckResult {
		return evalW57(W57Input{RegLegalNoticeCaption: testFact(input.Facts, "reg.legalNoticeCaption"), RegLegalNoticeText: testFact(input.Facts, "reg.legalNoticeText")})
	}, "W-58": func(input testInput) CheckResult {
		return evalW58(W58Input{ProfileAcl: testFact(input.Facts, "profileAcl")})
	}, "W-59": func(input testInput) CheckResult {
		return evalW59(W59Input{RegLmCompatibilityLevel: testFact(input.Facts, "reg.lmCompatibilityLevel"), Os: testFact(input.Facts, "os")})
	}, "W-60": func(input testInput) CheckResult {
		return evalW60(W60Input{DomainRole: testFact(input.Facts, "domainRole"), RegRequireSignOrSeal: testFact(input.Facts, "reg.requireSignOrSeal"), RegSealSecureChannel: testFact(input.Facts, "reg.sealSecureChannel"), RegSignSecureChannel: testFact(input.Facts, "reg.signSecureChannel")})
	},
	"W-61": func(input testInput) CheckResult { return evalW61(W61Input{Volumes: testFact(input.Facts, "volumes")}) }, "W-62": func(input testInput) CheckResult {
		return evalW62(W62Input{StartupCommands: testFact(input.Facts, "startupCommands")})
	}, "W-63": func(input testInput) CheckResult {
		return evalW63(W63Input{Os: testFact(input.Facts, "os"), DomainRole: testFact(input.Facts, "domainRole"), RegMaxClockSkew: testFact(input.Facts, "reg.maxClockSkew")})
	}, "W-64": func(input testInput) CheckResult {
		return evalW64(W64Input{Firewall: testFact(input.Facts, "firewall")})
	},
}

func evalWindowsByCode(code string, input testInput) CheckResult {
	evaluator, ok := windowsEvaluatorsForTest[code]
	if !ok {
		return CheckResult{Status: StatusError, ErrMsg: "점검 평가 함수가 구현되지 않았습니다."}
	}
	return evaluator(input)
}

func TestWindowsGuideCoverage(t *testing.T) {
	if len(windowsEvaluatorsForTest) != 64 {
		t.Fatalf("evaluator count = %d, want 64", len(windowsEvaluatorsForTest))
	}

	for number := 1; number <= 64; number++ {
		code := fmt.Sprintf("W-%02d", number)
		if _, ok := windowsEvaluatorsForTest[code]; !ok {
			t.Fatalf("missing evaluator for %s", code)
		}
		result := evalWindowsByCode(code, testInput{Facts: testFacts{}})
		if result.Status == StatusManual || result.Status == StatusError {
			t.Fatalf("%s still has a stub/manual evaluator: %+v", code, result)
		}
		if strings.TrimSpace(result.ProcessedConfig) == "" {
			t.Fatalf("%s has an empty ProcessedConfig", code)
		}
		if result.Status == StatusVulnerable && strings.TrimSpace(result.VulnerableConfig) == "" {
			t.Fatalf("%s is vulnerable but has no concrete VulnerableConfig", code)
		}
		if result.Status != StatusVulnerable && result.VulnerableConfig != "" {
			t.Fatalf("%s is not vulnerable but has VulnerableConfig=%q", code, result.VulnerableConfig)
		}
	}
}

func TestRepresentativeGuideJudgements(t *testing.T) {
	tests := []struct {
		code   string
		facts  testFacts
		status Status
	}{
		{
			code:   "W-04",
			facts:  testFacts{"secpol": "LockoutBadCount = 5"},
			status: StatusGood,
		},
		{
			code:   "W-09",
			facts:  testFacts{"secpol": "MinimumPasswordLength = 8\nMinimumPasswordAge = 1\nMaximumPasswordAge = 90\nPasswordHistorySize = 4\nPasswordComplexity = 1"},
			status: StatusGood,
		},
		{
			code:   "W-54",
			facts:  testFacts{"reg.synAttackProtect": "1", "reg.enableDeadGWDetect": "0", "reg.keepAliveTime": "300000", "reg.noNameReleaseOnDemand": "1"},
			status: StatusGood,
		},
		{
			code:   "W-64",
			facts:  testFacts{"firewall": "Domain|True\nPrivate|False\nPublic|True"},
			status: StatusVulnerable,
		},
	}

	for _, test := range tests {
		t.Run(test.code, func(t *testing.T) {
			result := evalWindowsByCode(test.code, testInput{Facts: test.facts})
			if result.Status != test.status {
				t.Fatalf("status = %v, want %v; result=%+v", result.Status, test.status, result)
			}
		})
	}
}

func TestObservedEvidencePromotesDeterministicItems(t *testing.T) {
	tests := []struct {
		code   string
		facts  testFacts
		status Status
	}{
		{
			code: "W-06",
			facts: testFacts{
				"administrators": "COMPUTER\\Administrator|S-1-5-21-1-2-3-500\nCOMPUTER\\kimsiwon|S-1-5-21-1-2-3-1001",
				"accounts":       "Administrator|False|S-1-5-21-1-2-3-500\nkimsiwon|True|S-1-5-21-1-2-3-1001",
			},
			status: StatusGood,
		},
		{code: "W-08", facts: testFacts{"secpol": "LockoutBadCount = 0"}, status: StatusVulnerable},
		{
			code:   "W-12",
			facts:  testFacts{"reg.lsaAnonymousNameLookup": "__MISSING__", "secpol": "LSAAnonymousNameLookup = 0"},
			status: StatusGood,
		},
		{
			code: "W-33",
			facts: testFacts{
				"service.W3SVC":    "NOT_INSTALLED",
				"service.MSFTPSVC": "NOT_INSTALLED",
				"service.ftpsvc":   "NOT_INSTALLED",
				"service.SMTPSVC":  "NOT_INSTALLED",
			},
			status: StatusGood,
		},
		{
			code:   "W-39",
			facts:  testFacts{"antivirus": "Defender|True|True|2026-09-01T00:57:59|2"},
			status: StatusGood,
		},
		{
			code: "W-40",
			facts: testFacts{
				"auditPolicy": "auditpol evidence",
				"secpol":      "AuditAccountManage = 2\nAuditAccountLogon = 3\nAuditPrivilegeUse = 3\nAuditDSAccess = 2\nAuditLogonEvents = 3\nAuditPolicyChange = 3",
			},
			status: StatusGood,
		},
		{
			code: "W-40",
			facts: testFacts{
				"auditPolicy": "auditpol evidence",
				"secpol":      "AuditAccountManage = 0\nAuditAccountLogon = 0\nAuditPrivilegeUse = 0\nAuditDSAccess = 0\nAuditLogonEvents = 0\nAuditPolicyChange = 0",
			},
			status: StatusVulnerable,
		},
		{
			code: "W-42",
			facts: testFacts{
				"os":        "Microsoft Windows 11 Pro|10.0.26200|26200",
				"eventLogs": "System|maxSize: 20971520|retention: false\nSecurity|maxSize: 20971520|retention: false\nApplication|maxSize: 20971520|retention: false",
			},
			status: StatusGood,
		},
		{code: "W-46", facts: testFacts{"samAcl": "NT AUTHORITY\\SYSTEM|FullControl|Allow\nBUILTIN\\Administrators|FullControl|Allow"}, status: StatusGood},
		{code: "W-53", facts: testFacts{"secpol": "[Privilege Rights]"}, status: StatusGood},
		{code: "W-56", facts: testFacts{"reg.enableForcedLogOff": "1", "reg.autoDisconnect": "__MISSING__"}, status: StatusGood},
		{code: "W-59", facts: testFacts{"os": "Microsoft Windows 11 Pro|10.0.26200|26200", "reg.lmCompatibilityLevel": "__MISSING__"}, status: StatusGood},
		{
			code:   "W-62",
			facts:  testFacts{"startupCommands": "OneDriveSetup|C:\\Windows\\System32\\OneDriveSetup.exe /thfirstsetup|HKLM\\Run\nOneDrive|\"C:\\Users\\kimsiwon\\AppData\\Local\\Microsoft\\OneDrive\\OneDrive.exe\" /background|HKCU\\Run"},
			status: StatusGood,
		},
	}

	for _, test := range tests {
		t.Run(test.code, func(t *testing.T) {
			result := evalWindowsByCode(test.code, testInput{Facts: test.facts})
			if result.Status != test.status {
				t.Fatalf("status = %v, want %v; result=%+v", result.Status, test.status, result)
			}
		})
	}
}

func TestAmbiguousEvidenceDoesNotCreateFalsePositive(t *testing.T) {
	tests := []struct {
		code   string
		facts  testFacts
		status Status
	}{
		{
			code:   "W-02",
			facts:  testFacts{"accounts": "ERROR: access denied"},
			status: StatusInterview,
		},
		{
			code:   "W-20",
			facts:  testFacts{"netbios": ""},
			status: StatusInterview,
		},
		{
			code:   "W-20",
			facts:  testFacts{"netbios": "Ethernet|0"},
			status: StatusInterview,
		},
		{
			code:   "W-12",
			facts:  testFacts{"reg.lsaAnonymousNameLookup": "__MISSING__"},
			status: StatusInterview,
		},
		{
			code:   "W-16",
			facts:  testFacts{"shares": "ADMIN$|C:\\Windows|2147483648", "shareAccess": ""},
			status: StatusGood,
		},
		{
			code:   "W-40",
			facts:  testFacts{"auditPolicy": "Account Management|No Auditing"},
			status: StatusInterview,
		},
		{
			code:   "W-43",
			facts:  testFacts{"eventLogAcl": ""},
			status: StatusInterview,
		},
		{
			code:   "W-52",
			facts:  testFacts{"reg.autoAdminLogon": "__MISSING__", "reg.defaultPassword": "__MISSING__"},
			status: StatusGood,
		},
		{
			code:   "W-50",
			facts:  testFacts{"reg.crashOnAuditFail": "__MISSING__"},
			status: StatusGood,
		},
		{
			code:   "W-60",
			facts:  testFacts{"domainRole": "False|3", "reg.requireSignOrSeal": "__UNAVAILABLE__", "reg.sealSecureChannel": "__UNAVAILABLE__", "reg.signSecureChannel": "__UNAVAILABLE__"},
			status: StatusNotApplicable,
		},
		{
			code:   "W-63",
			facts:  testFacts{"os": "Windows Server 2022|10.0|20348", "domainRole": "True|3", "reg.maxClockSkew": "__UNAVAILABLE__"},
			status: StatusNotApplicable,
		},
		{
			code:   "W-34",
			facts:  testFacts{"os": "Windows Server 2022|10.0|20348", "service.TlntSvr": "__UNAVAILABLE__"},
			status: StatusNotApplicable,
		},
	}

	for _, test := range tests {
		t.Run(test.code, func(t *testing.T) {
			result := evalWindowsByCode(test.code, testInput{Facts: test.facts})
			if result.Status != test.status {
				t.Fatalf("status = %v, want %v; result=%+v", result.Status, test.status, result)
			}
		})
	}
}

func TestCollectWindowsServicesBuildsCaseInsensitiveMap(t *testing.T) {
	services, err := parseWindowsServices(`[{"Name":"W3SVC","DisplayName":"World Wide Web Publishing Service","State":"Running","StartMode":"Auto","PathName":"C:\\Windows\\System32\\svchost.exe"}]`)
	if err != nil {
		t.Fatalf("collectWindowsServices returned error: %v", err)
	}

	service, ok := windowsService(services, "w3svc")
	if !ok {
		t.Fatal("W3SVC was not indexed case-insensitively")
	}
	if !service.IsRunning() || service.IsDisabled() {
		t.Fatalf("unexpected service state: %+v", service)
	}
}

func TestResultConfigurationSemantics(t *testing.T) {
	guestLine := "Guest|True|S-1-5-21-1-2-3-501"
	guestResult := evalW02(W02Input{Accounts: "Administrator|True|S-1-5-21-1-2-3-500\n" + guestLine})
	if guestResult.VulnerableConfig != guestLine {
		t.Fatalf("W-02 VulnerableConfig = %q, want exact vulnerable line %q", guestResult.VulnerableConfig, guestLine)
	}
	if guestResult.ProcessedConfig != guestLine {
		t.Fatalf("W-02 ProcessedConfig = %q, want extracted Guest account line", guestResult.ProcessedConfig)
	}

	policyLine := "LockoutBadCount = 10"
	policyResult := evalW04(W04Input{SecurityPolicy: "[System Access]\n" + policyLine})
	if policyResult.VulnerableConfig != policyLine {
		t.Fatalf("W-04 VulnerableConfig = %q, want exact vulnerable line %q", policyResult.VulnerableConfig, policyLine)
	}

	interview := evalW03(W03Input{Accounts: "local-user|True|S-1-5-21-1-2-3-1001"})
	if interview.VulnerableConfig != "" {
		t.Fatalf("interview result must not report unconfirmed vulnerable config: %q", interview.VulnerableConfig)
	}

	firewallResult := evalW64(W64Input{Firewall: "Domain|True\nPrivate|False\nPublic|True"})
	if firewallResult.VulnerableConfig != "Private|False" {
		t.Fatalf("W-64 VulnerableConfig = %q, want only the disabled profile", firewallResult.VulnerableConfig)
	}

	dosResult := evalW54(W54Input{
		RegSynAttackProtect:      "1",
		RegEnableDeadGWDetect:    "1",
		RegKeepAliveTime:         "300000",
		RegNoNameReleaseOnDemand: "0",
	})
	if dosResult.VulnerableConfig != "EnableDeadGWDetect=1\nNoNameReleaseOnDemand=0" {
		t.Fatalf("W-54 VulnerableConfig = %q, want only failing values", dosResult.VulnerableConfig)
	}

	samLine := `BUILTIN\Users|ReadAndExecute|Allow`
	samResult := evalW46(W46Input{SamAcl: "NT AUTHORITY\\SYSTEM|FullControl|Allow\n" + samLine})
	if samResult.VulnerableConfig != samLine {
		t.Fatalf("W-46 VulnerableConfig = %q, want exact vulnerable ACL", samResult.VulnerableConfig)
	}
}

func TestW01ToW54ConfigurationLayers(t *testing.T) {
	policy := "[System Access]\nLockoutBadCount = 10\nMinimumPasswordLength = 7\nMinimumPasswordAge = 0\nMaximumPasswordAge = 120\nPasswordHistorySize = 2\nPasswordComplexity = 0\nUnrelatedSetting = 99"

	lockout := evalW04(W04Input{SecurityPolicy: policy})
	if lockout.RawConfig != policy {
		t.Fatalf("W-04 RawConfig must preserve the complete command output: %q", lockout.RawConfig)
	}
	if lockout.ProcessedConfig != "LockoutBadCount = 10" {
		t.Fatalf("W-04 ProcessedConfig = %q", lockout.ProcessedConfig)
	}
	if lockout.VulnerableConfig != "LockoutBadCount = 10" {
		t.Fatalf("W-04 VulnerableConfig = %q", lockout.VulnerableConfig)
	}

	password := evalW09(W09Input{SecurityPolicy: policy})
	if strings.Contains(password.ProcessedConfig, "UnrelatedSetting") {
		t.Fatalf("W-09 ProcessedConfig contains an unrelated raw setting: %q", password.ProcessedConfig)
	}
	for _, key := range []string{"MinimumPasswordLength", "MinimumPasswordAge", "MaximumPasswordAge", "PasswordHistorySize", "PasswordComplexity"} {
		if !strings.Contains(password.ProcessedConfig, key) {
			t.Fatalf("W-09 ProcessedConfig is missing %s: %q", key, password.ProcessedConfig)
		}
	}
	if strings.Contains(password.VulnerableConfig, "UnrelatedSetting") {
		t.Fatalf("W-09 VulnerableConfig contains an unrelated setting: %q", password.VulnerableConfig)
	}

	eventLogs := "System|maxSize: 20971520|retention: false\nSecurity|maxSize: 1024|retention: false\nApplication|maxSize: 20971520|retention: false"
	eventResult := evalW42(W42Input{Os: "Windows Server 2025|10.0|26100", EventLogs: eventLogs})
	if !strings.Contains(eventResult.RawConfig, eventLogs) || !strings.Contains(eventResult.ProcessedConfig, eventLogs) {
		t.Fatalf("W-42 did not preserve and extract event log evidence: %+v", eventResult)
	}
	if eventResult.VulnerableConfig != "Security|maxSize: 1024|retention: false" {
		t.Fatalf("W-42 VulnerableConfig = %q", eventResult.VulnerableConfig)
	}

	screenSaver := evalW47(W47Input{RegScreenSaveActive: "1", RegScreenSaveTimeOut: "900", RegScreenSaverIsSecure: "0"})
	if screenSaver.ProcessedConfig != "ScreenSaveActive=1\nScreenSaveTimeOut=900\nScreenSaverIsSecure=0" {
		t.Fatalf("W-47 ProcessedConfig = %q", screenSaver.ProcessedConfig)
	}
	if screenSaver.VulnerableConfig != "ScreenSaveTimeOut=900\nScreenSaverIsSecure=0" {
		t.Fatalf("W-47 VulnerableConfig = %q", screenSaver.VulnerableConfig)
	}

	autoLogon := evalW52(W52Input{RegAutoAdminLogon: "1", RegDefaultPassword: "actual-password-value"})
	if autoLogon.ProcessedConfig != "AutoAdminLogon=1\nDefaultPassword=actual-password-value" {
		t.Fatalf("W-52 ProcessedConfig = %q", autoLogon.ProcessedConfig)
	}
	if autoLogon.VulnerableConfig != autoLogon.ProcessedConfig {
		t.Fatalf("W-52 VulnerableConfig must contain the actual vulnerable values: %q", autoLogon.VulnerableConfig)
	}
}

func TestW55ToW64ConfigurationLayers(t *testing.T) {
	printer := evalW55(W55Input{RegAddPrinterDrivers: "0", Secpol: "AddPrinterDrivers = 0\nUnrelatedSetting = 1"})
	if strings.Contains(printer.ProcessedConfig, "UnrelatedSetting") {
		t.Fatalf("W-55 ProcessedConfig contains unrelated raw policy: %q", printer.ProcessedConfig)
	}
	if printer.VulnerableConfig != "Registry.AddPrinterDrivers=0\nPolicy.AddPrinterDrivers=0" {
		t.Fatalf("W-55 VulnerableConfig = %q", printer.VulnerableConfig)
	}

	secureChannel := evalW60(W60Input{
		DomainRole:           "True|3",
		RegRequireSignOrSeal: "0",
		RegSealSecureChannel: "1",
		RegSignSecureChannel: "0",
	})
	if secureChannel.VulnerableConfig != "RequireSignOrSeal=0\nSignSecureChannel=0" {
		t.Fatalf("W-60 VulnerableConfig = %q", secureChannel.VulnerableConfig)
	}

	volumes := evalW61(W61Input{Volumes: "C:|NTFS\nD:|FAT32"})
	if volumes.RawConfig != "volumes=C:|NTFS\nD:|FAT32" || volumes.ProcessedConfig != volumes.RawConfig {
		t.Fatalf("W-61 raw/processed evidence mismatch: %+v", volumes)
	}
	if volumes.VulnerableConfig != "D:|FAT32" {
		t.Fatalf("W-61 VulnerableConfig = %q", volumes.VulnerableConfig)
	}

	firewall := evalW64(W64Input{Firewall: "Domain|True\nPrivate|False\nPublic|True"})
	if firewall.ProcessedConfig != "firewall=Domain|True\nPrivate|False\nPublic|True" {
		t.Fatalf("W-64 ProcessedConfig = %q", firewall.ProcessedConfig)
	}
	if firewall.VulnerableConfig != "Private|False" {
		t.Fatalf("W-64 VulnerableConfig = %q", firewall.VulnerableConfig)
	}
}

func TestErrorResultAndAppendError(t *testing.T) {
	failed := errorResult("summary", "raw", "service collection failed")
	if failed.Status != StatusError || failed.ErrMsg != "service collection failed" || failed.VulnerableConfig != "" {
		t.Fatalf("complete collection failure must produce Error: %+v", failed)
	}

	err := appendError(nil, fmt.Errorf("service collection failed"))
	err = appendError(err, fmt.Errorf("service collection failed"))
	if err == nil || err.Error() != "service collection failed" {
		t.Fatalf("duplicate collection errors must be collapsed: %v", err)
	}
	err = appendError(err, fmt.Errorf("secondary evidence failed"))
	if err.Error() != "service collection failed\nsecondary evidence failed" {
		t.Fatalf("independent collection errors must be preserved: %v", err)
	}
}

func TestCheckResultBuilderHandlesCollectionErrors(t *testing.T) {
	partial := newCheckResultBuilder(vulnerableResult("setting=0", "setting=0", "raw")).
		withError(fmt.Errorf("secondary evidence failed"), true).
		withCheck("W-99", "test").
		build()
	if partial.Status != StatusVulnerable || partial.VulnerableConfig != "setting=0" || partial.ErrMsg != "secondary evidence failed" {
		t.Fatalf("partial failure must preserve the judgement: %+v", partial)
	}

	failed := newCheckResultBuilder(vulnerableResult("summary", "unsafe=value", "raw")).
		withError(fmt.Errorf("all evidence failed"), false).
		withCheck("W-99", "test").
		build()
	if failed.Status != StatusError || failed.VulnerableConfig != "" || failed.ErrMsg != "all evidence failed" {
		t.Fatalf("complete failure must produce an error result: %+v", failed)
	}
	if failed.Code != "W-99" || failed.Description != "test" {
		t.Fatalf("builder lost check metadata: %+v", failed)
	}
}

func TestSanitizeFilename(t *testing.T) {
	if got := sanitizeFilename("WIN SERVER:01"); got != "WIN_SERVER_01" {
		t.Fatalf("sanitizeFilename() = %q", got)
	}
}
