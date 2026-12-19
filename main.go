package main

import (
	"fmt"
	"log"
	"net/http"
	"os"
	"slices"
	"time"

	"dmh/internal/api"
	"dmh/internal/execute"
	"dmh/internal/metric"
	"dmh/internal/state"
	"dmh/internal/vault"
)

var (
	getActionsInterval     = 5
	getActionsIntervalUnit = time.Minute
	actionProcessUnit      = time.Hour
	// mocks for tests
	stateNew         = state.New
	executeNew       = execute.New
	vaultNew         = vault.New
	metricInitialize = metric.Initialize
)

func main() {
	log.SetFlags(log.Ldate | log.Ltime | log.Llongfile)

	configFile := os.Getenv("DMH_CONFIG_FILE")
	if configFile == "" {
		configFile = "config.yaml"
	}

	k := readConfig(configFile)

	enabledComponents := k.Strings("components")

	actionProcessUnit = processUnit(k)

	authConfig := getAuthConfig(k)

	var s state.StateInterface
	var v vault.VaultInterface
	var e execute.ExecuteInterface
	var err error
	if slices.Contains(enabledComponents, "dmh") {
		log.Printf("starting DMH component")
		s, err = stateNew(stateOptions(k))
		if err != nil {
			log.Panicf("unable to create state: %s", err)
		}

		e, err = executeNew(&execute.Options{
			BulkSMSConf:     getBulkSMSConfig(k),
			MailConf:        getMailConfig(k),
			ExecConf:        getExecConfig(k),
			SignedURLSecret: authConfig.SignedURL.Secret,
			SignedURLTTL:    authConfig.SignedURL.TTL,
		})
		if err != nil {
			log.Panicf("unable to create execute: %s", err)
		}
	}

	if slices.Contains(enabledComponents, "vault") {
		log.Printf("starting vault component")
		v, err = vaultNew(vaultOptions(k))
		if err != nil {
			log.Panicf("unable to create vault: %s", err)
		}
	}

	m := metricInitialize(&metric.Options{State: s, VaultToken: k.String("remote_vault.token")})

	if slices.Contains(enabledComponents, "dmh") {
		go dispatcher(s, e, m, actionProcessUnit, make(chan bool))
	}

	httpRouter := api.NewRouter(&api.Options{
		State:           s,
		Vault:           v,
		Execute:         e,
		Auth:            authConfig,
		VaultURL:        k.String("remote_vault.url"),
		VaultClientUUID: k.String("remote_vault.client_uuid"),
		VaultToken:      k.String("remote_vault.token"),
		DMHEnabled:      slices.Contains(enabledComponents, "dmh"),
		VaultEnabled:    slices.Contains(enabledComponents, "vault"),
		Debug:           k.Bool("debug"),
		Metric:          m,
	})

	httpServer := &http.Server{
		Addr:         fmt.Sprintf(":%d", api.HTTPPort),
		Handler:      httpRouter,
		ReadTimeout:  15 * time.Second,
		WriteTimeout: 15 * time.Second,
		IdleTimeout:  60 * time.Second,
	}

	log.Fatal(httpServer.ListenAndServe())
}

func dispatcher(s state.StateInterface, e execute.ExecuteInterface, m *metric.PromCollector, actionProcessUnit time.Duration, chStop chan bool) {
	processActionsTicker := time.NewTicker(time.Duration(getActionsInterval) * getActionsIntervalUnit)
	for {
		select {
		case <-processActionsTicker.C:
			for _, a := range s.GetActions() {
				processAction(s, e, m, a, actionProcessUnit)
			}
		// used only for tests
		case <-chStop:
			return
		}
	}
}

// processAction runs action when it is released and its MinInterval passed,
// then marks it as processed when it is not repeatable.
func processAction(s state.StateInterface, e execute.ExecuteInterface, m *metric.PromCollector, a *state.EncryptedAction, actionProcessUnit time.Duration) {
	if a.Processed == 2 {
		return
	}
	now := time.Now()
	if now.Sub(s.GetLastSeen()) <= time.Duration(a.ProcessAfter)*actionProcessUnit {
		return
	}
	lastRun, err := s.GetActionLastRun(a.UUID)
	if err != nil {
		log.Printf("unable to get action last run  %s: %s", a.UUID, err)
		m.UpdateDMHActionErrors(a.UUID, "GetActionLastRun", 1)
		return
	}
	if now.Sub(lastRun) <= time.Duration(a.MinInterval)*actionProcessUnit {
		return
	}
	if a.Processed == 0 {
		log.Printf("running action %s (kind:%s, comment:%s)", a.UUID, a.Kind, a.Comment)
		decryptedAction, err := s.DecryptAction(a.UUID)
		if err != nil {
			log.Printf("unable to decrypt action %s: %s", a.UUID, err)
			m.UpdateDMHActionErrors(a.UUID, "DecryptAction", 1)
			return
		}
		if err := e.Run(decryptedAction); err != nil {
			log.Printf("unable to run action %s: %s", a.UUID, err)
			m.UpdateDMHActionErrors(a.UUID, "Run", 1)
			return
		}
		if err := s.UpdateActionLastRun(a.UUID); err != nil {
			log.Printf("unable to update action last run %s: %s", a.UUID, err)
			m.UpdateDMHActionErrors(a.UUID, "UpdateActionLastRun", 1)
			return
		}
	}
	if a.MinInterval <= 0 {
		if err := s.MarkActionAsProcessed(a.UUID); err != nil {
			log.Printf("unable to mark action %s as processed: %s", a.UUID, err)
			m.UpdateDMHActionErrors(a.UUID, "MarkActionAsProcessed", 1)
		}
	}
}
