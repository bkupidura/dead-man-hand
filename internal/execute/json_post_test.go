package execute

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"dmh/internal/state"

	"github.com/stretchr/testify/require"
)

func TestJsonPostRun(t *testing.T) {
	tests := []struct {
		inputPlugin    func(string) *ExecuteJSONPost
		fakeHTTPServer func() *httptest.Server
		expectedError  bool
	}{
		{
			inputPlugin: func(string) *ExecuteJSONPost {
				return &ExecuteJSONPost{
					URL:  "broken\r",
					Data: json.RawMessage(`{"test":"test"}`),
				}
			},
			expectedError: true,
		},
		{
			inputPlugin: func(string) *ExecuteJSONPost {
				return &ExecuteJSONPost{
					URL:  "http://non-existing/path?token=secret",
					Data: json.RawMessage(`{"test":"test"}`),
				}
			},
			expectedError: true,
		},
		{
			inputPlugin: func(url string) *ExecuteJSONPost {
				return &ExecuteJSONPost{
					URL:         url,
					Data:        json.RawMessage(`{"data":true,"test":"test"}`),
					Headers:     map[string]string{"header1": "value1", "header2": "value2"},
					SuccessCode: []int{http.StatusCreated},
				}
			},
			fakeHTTPServer: func() *httptest.Server {
				s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					contentType := r.Header.Get("Content-Type")
					require.Equal(t, "application/json", contentType)
					body, err := io.ReadAll(r.Body)
					require.Nil(t, err)
					require.Equal(t, `{"data":true,"test":"test"}`, string(body))
					require.Equal(t, "value1", r.Header.Get("header1"))
					require.Equal(t, "value2", r.Header.Get("header2"))
					w.WriteHeader(http.StatusOK)
				}))
				return s
			},
			expectedError: true,
		},
		{
			inputPlugin: func(url string) *ExecuteJSONPost {
				return &ExecuteJSONPost{
					URL:         url,
					Data:        json.RawMessage(`{"data":true,"test":"test"}`),
					Headers:     map[string]string{"header1": "value1", "header2": "value2"},
					SuccessCode: []int{http.StatusCreated},
				}
			},
			fakeHTTPServer: func() *httptest.Server {
				s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					contentType := r.Header.Get("Content-Type")
					require.Equal(t, "application/json", contentType)
					body, err := io.ReadAll(r.Body)
					require.Nil(t, err)
					require.Equal(t, `{"data":true,"test":"test"}`, string(body))
					require.Equal(t, "value1", r.Header.Get("header1"))
					require.Equal(t, "value2", r.Header.Get("header2"))
					w.WriteHeader(http.StatusCreated)
				}))
				return s
			},
		},
		{
			inputPlugin: func(url string) *ExecuteJSONPost {
				plugin := &ExecuteJSONPost{}
				err := plugin.populate(&state.Action{Kind: "json_post", Data: fmt.Sprintf(`{"url": "%s", "success_code": [200], "data": {"account":12345678901234567890123,"amount":0.1000000000000000055511151231257827,"id":9007199254740993}}`, url)})
				require.Nil(t, err)
				return plugin
			},
			fakeHTTPServer: func() *httptest.Server {
				s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					body, err := io.ReadAll(r.Body)
					require.Nil(t, err)
					require.Equal(t, `{"account":12345678901234567890123,"amount":0.1000000000000000055511151231257827,"id":9007199254740993}`, string(body))
					w.WriteHeader(http.StatusOK)
				}))
				return s
			},
		},
		{
			inputPlugin: func(url string) *ExecuteJSONPost {
				return &ExecuteJSONPost{
					URL:         url + "/redirect",
					Data:        json.RawMessage(`{"test":"test"}`),
					SuccessCode: []int{http.StatusFound},
				}
			},
			fakeHTTPServer: func() *httptest.Server {
				mux := http.NewServeMux()
				mux.HandleFunc("/redirect", func(w http.ResponseWriter, r *http.Request) {
					http.Redirect(w, r, "/followed", http.StatusFound)
				})
				mux.HandleFunc("/followed", func(w http.ResponseWriter, r *http.Request) {
					require.FailNow(t, "redirect target must not be requested")
				})
				return httptest.NewServer(mux)
			},
		},
	}
	for _, test := range tests {
		var fakeServer *httptest.Server
		var fakeURL string
		if test.fakeHTTPServer != nil {
			fakeServer = test.fakeHTTPServer()
			fakeURL = fakeServer.URL
			defer fakeServer.Close()

		}
		plugin := test.inputPlugin(fakeURL)
		err := plugin.Run()
		if test.expectedError {
			require.NotNil(t, err)
			require.NotContains(t, err.Error(), plugin.URL)
		} else {
			require.Nil(t, err)
		}
	}
}

func TestWithoutURL(t *testing.T) {
	tests := []struct {
		inputError    error
		expectedError error
	}{
		{
			inputError:    &url.Error{Op: "Post", URL: "http://test/path?token=secret", Err: fmt.Errorf("connection refused")},
			expectedError: fmt.Errorf("connection refused"),
		},
		{
			inputError:    fmt.Errorf("plain error"),
			expectedError: fmt.Errorf("plain error"),
		},
	}
	for _, test := range tests {
		err := withoutURL(test.inputError)
		require.Equal(t, test.expectedError, err)
	}
}

func TestJsonPostPopulate(t *testing.T) {
	tests := []struct {
		inputPlugin   *ExecuteJSONPost
		inputAction   *state.Action
		expectedError string
	}{
		{
			inputPlugin:   &ExecuteJSONPost{},
			inputAction:   &state.Action{Kind: "json_post", Data: `{"broken"`},
			expectedError: "unexpected end of JSON input",
		},
		{
			inputPlugin:   &ExecuteJSONPost{},
			inputAction:   &state.Action{Kind: "json_post", Data: `{"url": ""}`},
			expectedError: "url must be provided",
		},
		{
			inputPlugin:   &ExecuteJSONPost{},
			inputAction:   &state.Action{Kind: "json_post", Data: `{"url": "test", "success_code":[]}`},
			expectedError: "success_code must be provided",
		},
		{
			inputPlugin:   &ExecuteJSONPost{},
			inputAction:   &state.Action{Kind: "json_post", Data: `{"url": "test", "success_code":[200], "data": {}}`},
			expectedError: "data must be provided",
		},
		{
			inputPlugin:   &ExecuteJSONPost{},
			inputAction:   &state.Action{Kind: "json_post", Data: `{"url": "test", "success_code":[200], "data": ["test"]}`},
			expectedError: "data must be provided",
		},
		{
			inputPlugin: &ExecuteJSONPost{},
			inputAction: &state.Action{Kind: "json_post", Data: `{"url": "test", "success_code":[200], "data": {"pin": 1e999}}`},
		},
		{
			inputPlugin: &ExecuteJSONPost{},
			inputAction: &state.Action{Kind: "json_post", Data: `{"url": "test", "success_code":[200], "data": {"test": "test"}}`},
		},
	}
	for _, test := range tests {
		plugin := test.inputPlugin
		err := plugin.populate(test.inputAction)
		if test.expectedError == "" {
			require.Nil(t, err)
		} else {
			require.NotNil(t, err)
			require.Equal(t, test.expectedError, err.Error())
		}
	}
}
