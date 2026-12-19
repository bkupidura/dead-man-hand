package execute

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"time"

	"dmh/internal/state"
)

type ExecuteJSONPost struct {
	URL         string            `json:"url"`
	Headers     map[string]string `json:"headers"`
	Data        json.RawMessage   `json:"data"`
	SuccessCode []int             `json:"success_code"`
}

// Run will sent HTTP POST request which application/json encoding.
func (d *ExecuteJSONPost) Run() error {
	req, err := http.NewRequest("POST", d.URL, bytes.NewBuffer(d.Data))
	if err != nil {
		return withoutURL(err)
	}

	req.Header.Set("Content-Type", "application/json")
	for k, v := range d.Headers {
		req.Header.Set(k, v)
	}

	client := &http.Client{
		Timeout: 30 * time.Second,
		// dont follow redirects.
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	resp, err := client.Do(req)
	if err != nil {
		return withoutURL(err)
	}
	defer resp.Body.Close()

	if slices.Contains(d.SuccessCode, resp.StatusCode) {
		return nil
	}

	return fmt.Errorf("received wrong status code %d", resp.StatusCode)
}

// withoutURL drops the request URL from err, so its path and query never reach logs.
func withoutURL(err error) error {
	var urlErr *url.Error
	if errors.As(err, &urlErr) {
		return urlErr.Err
	}
	return err
}

func (d *ExecuteJSONPost) populateConfig(e *Execute) error {
	return nil
}

func (d *ExecuteJSONPost) populate(a *state.Action) error {
	err := json.Unmarshal([]byte(a.Data), &d)
	if err != nil {
		return err
	}
	if d.URL == "" {
		return fmt.Errorf("url must be provided")
	}
	if len(d.SuccessCode) == 0 {
		return fmt.Errorf("success_code must be provided")
	}
	// data is sent as provided, so it is checked without decoding values (numbers keep their precision).
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(d.Data, &fields); err != nil || len(fields) == 0 {
		return fmt.Errorf("data must be provided")
	}
	return nil
}
