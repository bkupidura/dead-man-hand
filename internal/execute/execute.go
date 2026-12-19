package execute

import (
	"encoding/json"
	"fmt"

	"dmh/internal/state"
)

var (
	// mocks for tests
	jsonMarshal = json.Marshal
)

// executeData describes interface for every execute plugin.
type executeData interface {
	Run() error                    // Run executes plugin
	populateConfig(*Execute) error // populateConfig copies and validates plugin config
	populate(*state.Action) error  // populate parses and validates Action.Data, config is already populated
}

// plugins maps Action.Kind into plugin constructor.
var plugins = map[string]func() executeData{
	"json_post": func() executeData { return &ExecuteJSONPost{} },
	"bulksms":   func() executeData { return &ExecuteBulkSMS{} },
	"mail":      func() executeData { return &ExecuteMail{} },
	"dummy":     func() executeData { return &ExecuteDummy{} },
	"exec":      func() executeData { return &ExecuteExec{} },
}

// ExecuteInterface describes interface for Execute.
type ExecuteInterface interface {
	Run(*state.Action) error
	CheckAction(*state.Action) error
}

// Execute stores internal data.
type Execute struct {
	bulkSMSConf     BulkSMSConfig
	mailConf        MailConfig
	execConf        ExecConfig
	signedURLSecret string
	signedURLTTL    int
}

// New returns new instance of Execute.
func New(opts *Options) (ExecuteInterface, error) {
	e := &Execute{
		bulkSMSConf:     opts.BulkSMSConf,
		mailConf:        opts.MailConf,
		execConf:        opts.ExecConf,
		signedURLSecret: opts.SignedURLSecret,
		signedURLTTL:    opts.SignedURLTTL,
	}

	return e, nil
}

// Run will execute Action.
func (e *Execute) Run(a *state.Action) error {
	action := *a
	e.expandSigAuth(&action)
	data, err := e.prepare(&action)
	if err != nil {
		return err
	}
	return data.Run()
}

// CheckAction validates Action without running it.
func (e *Execute) CheckAction(a *state.Action) error {
	_, err := e.prepare(a)
	return err
}

// prepare populates config and Action.Data into the matching plugin.
func (e *Execute) prepare(action *state.Action) (executeData, error) {
	newPlugin, ok := plugins[action.Kind]
	if !ok {
		return nil, fmt.Errorf("unknown kind %s", action.Kind)
	}
	data := newPlugin()
	if err := data.populateConfig(e); err != nil {
		return nil, err
	}
	if err := data.populate(action); err != nil {
		return nil, err
	}
	return data, nil
}
