package execute

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"net/mail"
	"slices"
	"time"

	"dmh/internal/state"

	gomail "github.com/wneessen/go-mail"
)

// mailTimeout bounds the entire SMTP exchange (dial + send) for a single action.
const mailTimeout = 30 * time.Second

type MailConfig struct {
	Username    string `koanf:"username"`
	Password    string `koanf:"password"`
	Server      string `koanf:"server"`
	From        string `koanf:"from"`
	TLSPolicy   string `koanf:"tls_policy"`
	TLSInsecure bool   `koanf:"tls_insecure"`
}

type ExecuteMail struct {
	Message     string   `json:"message"`
	Destination []string `json:"destination"`
	Subject     string   `json:"subject"`
	config      MailConfig
}

// Run will sent email over SMTP.
func (d *ExecuteMail) Run() error {
	var tlsPolicy gomail.Option
	switch d.config.TLSPolicy {
	case "tls_mandatory":
		tlsPolicy = gomail.WithTLSPortPolicy(gomail.TLSMandatory)
	case "tls_opportunistic":
		tlsPolicy = gomail.WithTLSPortPolicy(gomail.TLSOpportunistic)
	case "no_tls":
		tlsPolicy = gomail.WithTLSPortPolicy(gomail.NoTLS)
	}

	var client *gomail.Client
	var err error

	if d.config.Username != "" {
		client, err = gomail.NewClient(d.config.Server, tlsPolicy, gomail.WithSMTPAuth(gomail.SMTPAuthPlain), gomail.WithUsername(d.config.Username), gomail.WithPassword(d.config.Password), gomail.WithTimeout(mailTimeout))
	} else {
		client, err = gomail.NewClient(d.config.Server, tlsPolicy, gomail.WithTimeout(mailTimeout))
	}

	if err != nil {
		return err
	}

	if d.config.TLSInsecure {
		client.SetTLSConfig(&tls.Config{
			InsecureSkipVerify: true,
		})
	}

	message := gomail.NewMsg()
	if err := message.From(d.config.From); err != nil {
		return err
	}
	if err := message.To(d.Destination...); err != nil {
		return fmt.Errorf("destination must be a valid address")
	}

	message.Subject(d.Subject)
	message.SetBodyString(gomail.TypeTextPlain, d.Message)

	ctx, cancel := context.WithTimeout(context.Background(), mailTimeout)
	defer cancel()

	// send errors list recipients and server replies echoing them, so only reason and code are kept.
	if err := client.DialAndSendWithContext(ctx, message); err != nil {
		var sendErr *gomail.SendError
		if errors.As(err, &sendErr) {
			return fmt.Errorf("unable to send mail: %s, smtp code %d", sendErr.Reason, sendErr.ErrorCode())
		}
		return err
	}

	return nil
}

func (d *ExecuteMail) populate(a *state.Action) error {
	err := json.Unmarshal([]byte(a.Data), &d)
	if err != nil {
		return err
	}
	if d.Message == "" {
		return fmt.Errorf("message must be provided")
	}
	if d.Subject == "" {
		return fmt.Errorf("subject must be provided")
	}
	if len(d.Destination) == 0 {
		return fmt.Errorf("destination must be provided")
	}

	for _, destination := range d.Destination {
		if _, err := mail.ParseAddress(destination); err != nil {
			return fmt.Errorf("destination must be a valid address")
		}
	}

	return nil
}

// Validate normalizes and checks MailConfig.
func (c *MailConfig) Validate() error {
	if (c.Username == "" && c.Password != "") || (c.Username != "" && c.Password == "") {
		return fmt.Errorf("username and password must be set together")
	}
	if c.Server == "" {
		return fmt.Errorf("server must be provided")
	}
	if _, err := mail.ParseAddress(c.From); err != nil {
		return fmt.Errorf("from must be a valid address %s", err)
	}

	if c.TLSPolicy == "" {
		c.TLSPolicy = "tls_mandatory"
	}

	if !slices.Contains([]string{"tls_mandatory", "tls_opportunistic", "no_tls"}, c.TLSPolicy) {
		return fmt.Errorf("tls_policy must be tls_mandatory, tls_opportunistic or no_tls")
	}

	return nil
}

func (d *ExecuteMail) populateConfig(e *Execute) error {
	d.config = e.mailConf
	return d.config.Validate()
}
