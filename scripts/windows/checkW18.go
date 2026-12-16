package main

import "strings"

type W18Input struct {
	ServiceAlerter        string
	ServiceWuauserv       string
	ServiceClipSrv        string
	ServiceBrowser        string
	ServiceCryptSvc       string
	ServiceDhcp           string
	ServiceTrkWks         string
	ServiceTrkSrv         string
	ServiceDnscache       string
	ServiceWerSvc         string
	ServiceHidserv        string
	ServiceImapiService   string
	ServiceIrmon          string
	ServiceMessenger      string
	ServiceMnmsrvc        string
	ServiceWmdmPmSN       string
	ServiceSpooler        string
	ServiceRemoteRegistry string
	ServiceSimpTcp        string
	ServiceSSDPSRV        string
	ServiceWZCSVC         string
	ServiceWlanSvc        string
}

func checkW18(ctx ScanContext) CheckResult {
	const code = "W-18"
	const description = "불필요한 서비스 제거"
	input, hasData, err := loadW18Input(ctx)
	return newCheckResultBuilder(evalW18(input)).
		withError(err, hasData).
		withCheck(code, description).
		build()
}

func loadW18Input(ctx ScanContext) (W18Input, bool, error) {
	var input W18Input
	var err error
	hasData := false
	if ctx.ServiceErr != nil {
		err = appendError(err, ctx.ServiceErr)
	} else if service, ok := windowsService(ctx.Services, "Alerter"); ok {
		input.ServiceAlerter = serviceEvidence(service)
		hasData = true
	} else {
		input.ServiceAlerter = "NOT_INSTALLED"
		hasData = true
	}
	if ctx.ServiceErr != nil {
		err = appendError(err, ctx.ServiceErr)
	} else if service, ok := windowsService(ctx.Services, "wuauserv"); ok {
		input.ServiceWuauserv = serviceEvidence(service)
		hasData = true
	} else {
		input.ServiceWuauserv = "NOT_INSTALLED"
		hasData = true
	}
	if ctx.ServiceErr != nil {
		err = appendError(err, ctx.ServiceErr)
	} else if service, ok := windowsService(ctx.Services, "ClipSrv"); ok {
		input.ServiceClipSrv = serviceEvidence(service)
		hasData = true
	} else {
		input.ServiceClipSrv = "NOT_INSTALLED"
		hasData = true
	}
	if ctx.ServiceErr != nil {
		err = appendError(err, ctx.ServiceErr)
	} else if service, ok := windowsService(ctx.Services, "Browser"); ok {
		input.ServiceBrowser = serviceEvidence(service)
		hasData = true
	} else {
		input.ServiceBrowser = "NOT_INSTALLED"
		hasData = true
	}
	if ctx.ServiceErr != nil {
		err = appendError(err, ctx.ServiceErr)
	} else if service, ok := windowsService(ctx.Services, "CryptSvc"); ok {
		input.ServiceCryptSvc = serviceEvidence(service)
		hasData = true
	} else {
		input.ServiceCryptSvc = "NOT_INSTALLED"
		hasData = true
	}
	if ctx.ServiceErr != nil {
		err = appendError(err, ctx.ServiceErr)
	} else if service, ok := windowsService(ctx.Services, "Dhcp"); ok {
		input.ServiceDhcp = serviceEvidence(service)
		hasData = true
	} else {
		input.ServiceDhcp = "NOT_INSTALLED"
		hasData = true
	}
	if ctx.ServiceErr != nil {
		err = appendError(err, ctx.ServiceErr)
	} else if service, ok := windowsService(ctx.Services, "TrkWks"); ok {
		input.ServiceTrkWks = serviceEvidence(service)
		hasData = true
	} else {
		input.ServiceTrkWks = "NOT_INSTALLED"
		hasData = true
	}
	if ctx.ServiceErr != nil {
		err = appendError(err, ctx.ServiceErr)
	} else if service, ok := windowsService(ctx.Services, "TrkSrv"); ok {
		input.ServiceTrkSrv = serviceEvidence(service)
		hasData = true
	} else {
		input.ServiceTrkSrv = "NOT_INSTALLED"
		hasData = true
	}
	if ctx.ServiceErr != nil {
		err = appendError(err, ctx.ServiceErr)
	} else if service, ok := windowsService(ctx.Services, "Dnscache"); ok {
		input.ServiceDnscache = serviceEvidence(service)
		hasData = true
	} else {
		input.ServiceDnscache = "NOT_INSTALLED"
		hasData = true
	}
	if ctx.ServiceErr != nil {
		err = appendError(err, ctx.ServiceErr)
	} else if service, ok := windowsService(ctx.Services, "WerSvc"); ok {
		input.ServiceWerSvc = serviceEvidence(service)
		hasData = true
	} else {
		input.ServiceWerSvc = "NOT_INSTALLED"
		hasData = true
	}
	if ctx.ServiceErr != nil {
		err = appendError(err, ctx.ServiceErr)
	} else if service, ok := windowsService(ctx.Services, "hidserv"); ok {
		input.ServiceHidserv = serviceEvidence(service)
		hasData = true
	} else {
		input.ServiceHidserv = "NOT_INSTALLED"
		hasData = true
	}
	if ctx.ServiceErr != nil {
		err = appendError(err, ctx.ServiceErr)
	} else if service, ok := windowsService(ctx.Services, "ImapiService"); ok {
		input.ServiceImapiService = serviceEvidence(service)
		hasData = true
	} else {
		input.ServiceImapiService = "NOT_INSTALLED"
		hasData = true
	}
	if ctx.ServiceErr != nil {
		err = appendError(err, ctx.ServiceErr)
	} else if service, ok := windowsService(ctx.Services, "Irmon"); ok {
		input.ServiceIrmon = serviceEvidence(service)
		hasData = true
	} else {
		input.ServiceIrmon = "NOT_INSTALLED"
		hasData = true
	}
	if ctx.ServiceErr != nil {
		err = appendError(err, ctx.ServiceErr)
	} else if service, ok := windowsService(ctx.Services, "Messenger"); ok {
		input.ServiceMessenger = serviceEvidence(service)
		hasData = true
	} else {
		input.ServiceMessenger = "NOT_INSTALLED"
		hasData = true
	}
	if ctx.ServiceErr != nil {
		err = appendError(err, ctx.ServiceErr)
	} else if service, ok := windowsService(ctx.Services, "mnmsrvc"); ok {
		input.ServiceMnmsrvc = serviceEvidence(service)
		hasData = true
	} else {
		input.ServiceMnmsrvc = "NOT_INSTALLED"
		hasData = true
	}
	if ctx.ServiceErr != nil {
		err = appendError(err, ctx.ServiceErr)
	} else if service, ok := windowsService(ctx.Services, "WmdmPmSN"); ok {
		input.ServiceWmdmPmSN = serviceEvidence(service)
		hasData = true
	} else {
		input.ServiceWmdmPmSN = "NOT_INSTALLED"
		hasData = true
	}
	if ctx.ServiceErr != nil {
		err = appendError(err, ctx.ServiceErr)
	} else if service, ok := windowsService(ctx.Services, "Spooler"); ok {
		input.ServiceSpooler = serviceEvidence(service)
		hasData = true
	} else {
		input.ServiceSpooler = "NOT_INSTALLED"
		hasData = true
	}
	if ctx.ServiceErr != nil {
		err = appendError(err, ctx.ServiceErr)
	} else if service, ok := windowsService(ctx.Services, "RemoteRegistry"); ok {
		input.ServiceRemoteRegistry = serviceEvidence(service)
		hasData = true
	} else {
		input.ServiceRemoteRegistry = "NOT_INSTALLED"
		hasData = true
	}
	if ctx.ServiceErr != nil {
		err = appendError(err, ctx.ServiceErr)
	} else if service, ok := windowsService(ctx.Services, "SimpTcp"); ok {
		input.ServiceSimpTcp = serviceEvidence(service)
		hasData = true
	} else {
		input.ServiceSimpTcp = "NOT_INSTALLED"
		hasData = true
	}
	if ctx.ServiceErr != nil {
		err = appendError(err, ctx.ServiceErr)
	} else if service, ok := windowsService(ctx.Services, "SSDPSRV"); ok {
		input.ServiceSSDPSRV = serviceEvidence(service)
		hasData = true
	} else {
		input.ServiceSSDPSRV = "NOT_INSTALLED"
		hasData = true
	}
	if ctx.ServiceErr != nil {
		err = appendError(err, ctx.ServiceErr)
	} else if service, ok := windowsService(ctx.Services, "WZCSVC"); ok {
		input.ServiceWZCSVC = serviceEvidence(service)
		hasData = true
	} else {
		input.ServiceWZCSVC = "NOT_INSTALLED"
		hasData = true
	}
	if ctx.ServiceErr != nil {
		err = appendError(err, ctx.ServiceErr)
	} else if service, ok := windowsService(ctx.Services, "WlanSvc"); ok {
		input.ServiceWlanSvc = serviceEvidence(service)
		hasData = true
	} else {
		input.ServiceWlanSvc = "NOT_INSTALLED"
		hasData = true
	}
	return input, hasData, err
}

func evalW18(input W18Input) CheckResult {
	rawConfig := buildRawConfig("service.Alerter", input.ServiceAlerter, "service.wuauserv", input.ServiceWuauserv, "service.ClipSrv", input.ServiceClipSrv, "service.Browser", input.ServiceBrowser, "service.CryptSvc", input.ServiceCryptSvc, "service.Dhcp", input.ServiceDhcp, "service.TrkWks", input.ServiceTrkWks, "service.TrkSrv", input.ServiceTrkSrv, "service.Dnscache", input.ServiceDnscache, "service.WerSvc", input.ServiceWerSvc, "service.hidserv", input.ServiceHidserv, "service.ImapiService", input.ServiceImapiService, "service.Irmon", input.ServiceIrmon, "service.Messenger", input.ServiceMessenger, "service.mnmsrvc", input.ServiceMnmsrvc, "service.WmdmPmSN", input.ServiceWmdmPmSN, "service.Spooler", input.ServiceSpooler, "service.RemoteRegistry", input.ServiceRemoteRegistry, "service.SimpTcp", input.ServiceSimpTcp, "service.SSDPSRV", input.ServiceSSDPSRV, "service.WZCSVC", input.ServiceWZCSVC, "service.WlanSvc", input.ServiceWlanSvc)
	active := activeWindowsServiceNames(
		"Alerter", input.ServiceAlerter, "wuauserv", input.ServiceWuauserv,
		"ClipSrv", input.ServiceClipSrv, "Browser", input.ServiceBrowser,
		"CryptSvc", input.ServiceCryptSvc, "Dhcp", input.ServiceDhcp,
		"TrkWks", input.ServiceTrkWks, "TrkSrv", input.ServiceTrkSrv,
		"Dnscache", input.ServiceDnscache, "WerSvc", input.ServiceWerSvc,
		"hidserv", input.ServiceHidserv, "ImapiService", input.ServiceImapiService,
		"Irmon", input.ServiceIrmon, "Messenger", input.ServiceMessenger,
		"mnmsrvc", input.ServiceMnmsrvc, "WmdmPmSN", input.ServiceWmdmPmSN,
		"Spooler", input.ServiceSpooler, "RemoteRegistry", input.ServiceRemoteRegistry,
		"SimpTcp", input.ServiceSimpTcp, "SSDPSRV", input.ServiceSSDPSRV,
		"WZCSVC", input.ServiceWZCSVC, "WlanSvc", input.ServiceWlanSvc,
	)
	if len(active) == 0 {
		return goodResult(rawConfig, rawConfig)
	}
	return interviewResult("activeServices="+strings.Join(active, "\n"), rawConfig)
}
