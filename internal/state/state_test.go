package state

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
	"time"

	"dmh/internal/crypt"

	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

type mockCrypt struct {
	mock.Mock
}

func (m *mockCrypt) Encrypt(data string) (string, error) {
	args := m.Called(data)
	return args.String(0), args.Error(1)
}

func (m *mockCrypt) Decrypt(data string) (string, error) {
	args := m.Called(data)
	return args.String(0), args.Error(1)
}

func (m *mockCrypt) GetPrivateKey() string {
	args := m.Called()
	return args.String(0)
}

func (m *mockCrypt) Kind() string {
	args := m.Called()
	return args.String(0)
}

func TestActionValidate(t *testing.T) {
	tests := []struct {
		inputAction   *Action
		expectedError error
	}{
		{
			inputAction:   &Action{Kind: "dummy", ProcessAfter: 10},
			expectedError: fmt.Errorf("data is required"),
		},
		{
			inputAction:   &Action{Data: `{"message": "test"}`, ProcessAfter: 10},
			expectedError: fmt.Errorf("kind is required"),
		},
		{
			inputAction:   &Action{Kind: "unsupported", Data: `{"message": "test"}`, ProcessAfter: 10},
			expectedError: fmt.Errorf("kind unsupported is not supported"),
		},
		{
			inputAction:   &Action{Kind: "dummy", Data: `{"message": "test"}`},
			expectedError: fmt.Errorf("process_after should be greater than 0"),
		},
		{
			inputAction:   &Action{Kind: "dummy", Data: `{"message": "test"}`, ProcessAfter: -1},
			expectedError: fmt.Errorf("process_after should be greater than 0"),
		},
		{
			inputAction:   &Action{Kind: "dummy", Data: `{"message": "test"}`, ProcessAfter: 10, MinInterval: -1},
			expectedError: fmt.Errorf("min_interval should be greater or equal 0"),
		},
		{
			inputAction: &Action{Kind: "dummy", Data: `{"message": "test"}`, ProcessAfter: 10},
		},
		{
			inputAction: &Action{Kind: "dummy", Data: `{"message": "test"}`, ProcessAfter: 10, MinInterval: 5},
		},
	}
	for _, test := range tests {
		err := test.inputAction.Validate()
		require.Equal(t, test.expectedError, err)
	}
}

func TestNew(t *testing.T) {
	tests := []struct {
		inputOptions          *Options
		expectedErrorContains string
		expectedLog           string
		expectedState         func() StateInterface
		statePathFunc         func()
	}{
		{
			inputOptions: &Options{
				VaultURL:        "https://dmh-vault.com/endpoint",
				VaultClientUUID: "random-uuid",
				SavePath:        "test_state.json",
			},
			expectedState: func() StateInterface {
				return &State{
					data: &data{
						LastSeen: time.Now(),
						Actions:  []*EncryptedAction{},
					},
					vaultURL:        "https://dmh-vault.com/endpoint",
					vaultClientUUID: "random-uuid",
				}
			},
			statePathFunc: func() {},
		},
		{
			inputOptions: &Options{
				VaultURL:        "https://dmh-vault.com/endpoint",
				VaultClientUUID: "random-uuid",
				SavePath:        "test_state.json",
			},
			expectedState: func() StateInterface {
				return &State{
					data: &data{
						LastSeen: time.Now(),
						Actions:  []*EncryptedAction{},
					},
					vaultURL:        "https://dmh-vault.com/endpoint",
					vaultClientUUID: "random-uuid",
					savePath:        "test_state.json",
				}
			},
			expectedErrorContains: "unexpected EOF",
			statePathFunc: func() {
				f, err := os.Create("test_state.json")
				require.Nil(t, err)
				defer f.Close()
				_, err = f.WriteString(`{"broken json`)
				require.Nil(t, err)
			},
		},
		{
			inputOptions: &Options{
				VaultURL:        "https://dmh-vault.com/endpoint",
				VaultClientUUID: "random-uuid",
				SavePath:        "test_state.json",
			},
			expectedState: func() StateInterface {
				mockTime, err := time.Parse("2006-01-02T15:04:05.999999-07:00", "2025-03-26T14:55:40.119447+01:00")
				require.Nil(t, err)
				return &State{
					data: &data{
						LastSeen: mockTime,
						Actions: []*EncryptedAction{
							{
								Action: Action{
									Kind:         "mail",
									ProcessAfter: 10,
									Comment:      "",
									Data:         "some-encrypted-content",
								},
								UUID:           "9acc344e-a65b-4675-9723-5664c0e73c76",
								Processed:      0,
								EncryptionMeta: EncryptionMeta{VaultURL: "https://dmh-vault.com/endpoint"},
							},
							{
								Action: Action{
									Kind:         "mail",
									ProcessAfter: 10,
									Comment:      "test",
									Data:         "some-encrypted-content2",
								},
								UUID:           "7df7c024-d0a8-4183-83fa-373ea4a7735a",
								Processed:      1,
								EncryptionMeta: EncryptionMeta{VaultURL: "https://dmh-vault.com/endpoint"},
							},
						},
					},
					vaultURL:        "https://dmh-vault.com/endpoint",
					vaultClientUUID: "random-uuid",
					savePath:        "test_state.json",
				}
			},
			statePathFunc: func() {
				f, err := os.Create("test_state.json")
				require.Nil(t, err)
				defer f.Close()
				_, err = f.WriteString(`{"last_seen":"2025-03-26T14:55:40.119447+01:00","actions":[{"uuid":"9acc344e-a65b-4675-9723-5664c0e73c76","kind":"mail","data":"some-encrypted-content","process_after":10,"comment":"","processed":0,"encryption":{"vault_url":"https://dmh-vault.com/endpoint"}},{"uuid":"7df7c024-d0a8-4183-83fa-373ea4a7735a","kind":"mail","data":"some-encrypted-content2","process_after":10,"comment":"test","processed":1,"encryption":{"vault_url":"https://dmh-vault.com/endpoint"}}]}`)
				require.Nil(t, err)
			},
		},
		{
			inputOptions: &Options{
				VaultURL:        "https://dmh-vault.com/endpoint",
				VaultClientUUID: "random-uuid",
				SavePath:        "test_state.json",
			},
			expectedLog: "action 7df7c024-d0a8-4183-83fa-373ea4a7735a (kind:mail) is encrypted with X25519, check https://github.com/bkupidura/dead-man-hand/wiki/Security#use-post-quantum-encryption",
			expectedState: func() StateInterface {
				mockTime, err := time.Parse("2006-01-02T15:04:05.999999-07:00", "2025-03-26T14:55:40.119447+01:00")
				require.Nil(t, err)
				return &State{
					data: &data{
						LastSeen: mockTime,
						Actions: []*EncryptedAction{
							{
								Action: Action{
									Kind:         "mail",
									ProcessAfter: 10,
									Data:         "some-encrypted-content",
								},
								UUID:           "9acc344e-a65b-4675-9723-5664c0e73c76",
								EncryptionMeta: EncryptionMeta{Kind: "mlkem768x25519", VaultURL: "https://dmh-vault.com/endpoint"},
							},
							{
								Action: Action{
									Kind:         "mail",
									ProcessAfter: 10,
									Data:         "some-encrypted-content2",
								},
								UUID:           "7df7c024-d0a8-4183-83fa-373ea4a7735a",
								EncryptionMeta: EncryptionMeta{Kind: "X25519", VaultURL: "https://dmh-vault.com/endpoint"},
							},
						},
					},
				}
			},
			statePathFunc: func() {
				f, err := os.Create("test_state.json")
				require.Nil(t, err)
				defer f.Close()
				_, err = f.WriteString(`{"last_seen":"2025-03-26T14:55:40.119447+01:00","actions":[{"uuid":"9acc344e-a65b-4675-9723-5664c0e73c76","kind":"mail","data":"some-encrypted-content","process_after":10,"encryption":{"kind":"mlkem768x25519","vault_url":"https://dmh-vault.com/endpoint"}},{"uuid":"7df7c024-d0a8-4183-83fa-373ea4a7735a","kind":"mail","data":"some-encrypted-content2","process_after":10,"encryption":{"kind":"X25519","vault_url":"https://dmh-vault.com/endpoint"}}]}`)
				require.Nil(t, err)
			},
		},
		{
			inputOptions: &Options{
				VaultURL:        "https://dmh-vault.com/endpoint",
				VaultClientUUID: "random-uuid",
				SavePath:        "test_state.json",
			},
			expectedErrorContains: "action 9acc344e-a65b-4675-9723-5664c0e73c76 (kind:unsupported) failed validation: kind unsupported is not supported",
			statePathFunc: func() {
				f, err := os.Create("test_state.json")
				require.Nil(t, err)
				defer f.Close()
				_, err = f.WriteString(`{"last_seen":"2025-03-26T14:55:40.119447+01:00","actions":[{"uuid":"9acc344e-a65b-4675-9723-5664c0e73c76","kind":"unsupported","data":"some-encrypted-content","process_after":10,"comment":"","processed":0}]}`)
				require.Nil(t, err)
			},
		},
		{
			inputOptions: &Options{
				VaultURL:        "https://dmh-vault.com/endpoint",
				VaultClientUUID: "random-uuid",
				SavePath:        "test_state.json",
			},
			expectedErrorContains: "action 9acc344e-a65b-4675-9723-5664c0e73c76 (kind:dummy) has invalid processed value 3",
			statePathFunc: func() {
				f, err := os.Create("test_state.json")
				require.Nil(t, err)
				defer f.Close()
				_, err = f.WriteString(`{"last_seen":"2025-03-26T14:55:40.119447+01:00","actions":[{"uuid":"9acc344e-a65b-4675-9723-5664c0e73c76","kind":"dummy","data":"some-encrypted-content","process_after":10,"comment":"","processed":3}]}`)
				require.Nil(t, err)
			},
		},
		{
			inputOptions: &Options{
				VaultURL:        "https://dmh-vault.com/endpoint",
				VaultClientUUID: "random-uuid",
				SavePath:        "test_state.json",
			},
			expectedErrorContains: "action 9acc344e-a65b-4675-9723-5664c0e73c76 (kind:dummy) has last_run 2099-01-01 00:00:00 +0000 UTC in the future",
			statePathFunc: func() {
				f, err := os.Create("test_state.json")
				require.Nil(t, err)
				defer f.Close()
				_, err = f.WriteString(`{"last_seen":"2025-03-26T14:55:40.119447+01:00","actions":[{"uuid":"9acc344e-a65b-4675-9723-5664c0e73c76","kind":"dummy","data":"some-encrypted-content","process_after":10,"comment":"","processed":0,"last_run":"2099-01-01T00:00:00Z","encryption":{"vault_url":"https://dmh-vault.com/endpoint"}}]}`)
				require.Nil(t, err)
			},
		},
		{
			inputOptions: &Options{
				VaultURL:        "https://dmh-vault.com/endpoint",
				VaultClientUUID: "random-uuid",
				SavePath:        "test_state.json",
			},
			expectedErrorContains: "action 9acc344e-a65b-4675-9723-5664c0e73c76 (kind:dummy) is missing encryption vault_url",
			statePathFunc: func() {
				f, err := os.Create("test_state.json")
				require.Nil(t, err)
				defer f.Close()
				_, err = f.WriteString(`{"last_seen":"2025-03-26T14:55:40.119447+01:00","actions":[{"uuid":"9acc344e-a65b-4675-9723-5664c0e73c76","kind":"dummy","data":"some-encrypted-content","process_after":10,"comment":"","processed":0}]}`)
				require.Nil(t, err)
			},
		},
		{
			inputOptions: &Options{
				VaultURL:        "https://dmh-vault.com/endpoint",
				VaultClientUUID: "random-uuid",
				SavePath:        "test_state.json",
			},
			expectedErrorContains: "last_seen 2099-01-01 00:00:00 +0000 UTC is in the future",
			statePathFunc: func() {
				f, err := os.Create("test_state.json")
				require.Nil(t, err)
				defer f.Close()
				_, err = f.WriteString(`{"last_seen":"2099-01-01T00:00:00Z","actions":[]}`)
				require.Nil(t, err)
			},
		},
		{
			inputOptions: &Options{
				VaultURL:        "https://dmh-vault.com/endpoint",
				VaultClientUUID: "random-uuid",
				SavePath:        "test_state.json",
			},
			expectedErrorContains: "state.json contains a nil action",
			statePathFunc: func() {
				f, err := os.Create("test_state.json")
				require.Nil(t, err)
				defer f.Close()
				_, err = f.WriteString(`{"last_seen":"2025-03-26T14:55:40.119447+01:00","actions":[null,{"uuid":"9acc344e-a65b-4675-9723-5664c0e73c76","kind":"dummy","data":"some-encrypted-content","process_after":10,"comment":"","processed":0}]}`)
				require.Nil(t, err)
			},
		},
		{
			inputOptions: &Options{
				VaultURL:        "https://dmh-vault.com/endpoint",
				VaultClientUUID: "random-uuid",
				SavePath:        "test_blocker/state.json",
			},
			expectedErrorContains: "unable to open state file",
			statePathFunc: func() {
				require.NoError(t, os.WriteFile("test_blocker", []byte("x"), 0600))
			},
		},
	}
	for _, test := range tests {
		os.Remove("test_state.json")
		test.statePathFunc()
		defer os.Remove("test_state.json")
		defer os.Remove("test_blocker")
		logBuf := &bytes.Buffer{}
		log.SetOutput(logBuf)
		defer log.SetOutput(os.Stderr)

		s, err := New(test.inputOptions)

		if test.expectedErrorContains == "" {
			require.NoError(t, err)
		} else {
			require.ErrorContains(t, err, test.expectedErrorContains)
		}
		if test.expectedLog == "" {
			require.NotContains(t, logBuf.String(), "post-quantum")
		} else {
			require.Contains(t, logBuf.String(), test.expectedLog)
		}

		if err != nil {
			continue
		}

		expectedState := test.expectedState()

		require.GreaterOrEqual(t, float64(1), expectedState.(*State).data.LastSeen.Sub(s.(*State).data.LastSeen).Seconds())
		require.Equal(t, expectedState.(*State).data.Actions, s.(*State).data.Actions)
	}
}

func TestUpdateLastSeen(t *testing.T) {
	os.Remove("test_state.json")
	defer os.Remove("test_state.json")
	mockTime, err := time.Parse("2006-01-02T15:04:05.999999-07:00", "2025-03-26T14:55:40.119447+01:00")
	require.Nil(t, err)

	s := &State{
		data: &data{
			LastSeen: mockTime,
		},
		savePath: "test_state.json",
	}
	s.UpdateLastSeen()
	require.GreaterOrEqual(t, float64(1), time.Since(s.data.LastSeen).Seconds())
}

func TestGetLastSeen(t *testing.T) {
	mockTime, err := time.Parse("2006-01-02T15:04:05.999999-07:00", "2025-03-26T14:55:40.119447+01:00")
	require.Nil(t, err)

	s := &State{
		data: &data{
			LastSeen: mockTime,
		},
	}
	require.Equal(t, s.data.LastSeen, s.GetLastSeen())
}

func TestUpdateActionLastRun(t *testing.T) {
	os.Remove("test_state.json")
	defer os.Remove("test_state.json")

	s := &State{
		data: &data{
			Actions: []*EncryptedAction{
				{UUID: "test"},
			},
		},
		savePath: "test_state.json",
	}
	err := s.UpdateActionLastRun("non-existing")
	require.NotNil(t, err)
	err = s.UpdateActionLastRun("test")
	require.Nil(t, err)
	require.GreaterOrEqual(t, float64(1), time.Since(s.data.Actions[0].LastRun).Seconds())
}

func TestGetActionLastRun(t *testing.T) {
	mockTime, err := time.Parse("2006-01-02T15:04:05.999999-07:00", "2025-03-26T14:55:40.119447+01:00")
	require.Nil(t, err)

	s := &State{
		data: &data{
			LastSeen: mockTime,
			Actions: []*EncryptedAction{
				{UUID: "test", LastRun: mockTime},
			},
		},
	}
	lr, err := s.GetActionLastRun("non-existing")
	require.NotNil(t, err)
	require.Equal(t, time.Time{}, lr)

	lr, err = s.GetActionLastRun("test")
	require.Nil(t, err)
	require.Equal(t, s.data.Actions[0].LastRun, lr)
}

func TestVaultRequest(t *testing.T) {
	tests := []struct {
		method        string
		inputToken    string
		inputPath     string
		inputURL      string
		body          io.Reader
		mockHandler   http.HandlerFunc
		expectedError bool
	}{
		{
			method:     "GET",
			inputToken: "test-vault-token",
			inputPath:  "/api/vault/store/client-uuid/secret-uuid",
			mockHandler: func(w http.ResponseWriter, r *http.Request) {
				require.Equal(t, "GET", r.Method)
				require.Equal(t, "/api/vault/store/client-uuid/secret-uuid", r.URL.Path)
				require.Equal(t, "Bearer test-vault-token", r.Header.Get("Authorization"))
				require.Empty(t, r.Header.Get("Content-Type"))
				body, err := io.ReadAll(r.Body)
				require.Nil(t, err)
				require.Empty(t, body)
				w.WriteHeader(http.StatusOK)
			},
		},
		{
			method:    "GET",
			inputPath: "/api/vault/alive/client-uuid",
			mockHandler: func(w http.ResponseWriter, r *http.Request) {
				require.Equal(t, "GET", r.Method)
				require.Equal(t, "/api/vault/alive/client-uuid", r.URL.Path)
				require.Empty(t, r.Header.Get("Authorization"))
				require.Empty(t, r.Header.Get("Content-Type"))
				w.WriteHeader(http.StatusOK)
			},
		},
		{
			method:    "POST",
			inputPath: "/api/vault/store/client-uuid/secret-uuid",
			body:      bytes.NewBufferString(`{"test": true}`),
			mockHandler: func(w http.ResponseWriter, r *http.Request) {
				require.Equal(t, "POST", r.Method)
				require.Equal(t, "/api/vault/store/client-uuid/secret-uuid", r.URL.Path)
				require.Empty(t, r.Header.Get("Authorization"))
				require.Equal(t, "application/json", r.Header.Get("Content-Type"))
				body, err := io.ReadAll(r.Body)
				require.Nil(t, err)
				require.Equal(t, `{"test": true}`, string(body))
				w.WriteHeader(http.StatusOK)
			},
		},
		{
			method:     "POST",
			inputToken: "post-vault-token",
			inputPath:  "/api/vault/store/client-uuid/secret-uuid",
			body:       bytes.NewBufferString(`{"post": true}`),
			mockHandler: func(w http.ResponseWriter, r *http.Request) {
				require.Equal(t, "POST", r.Method)
				require.Equal(t, "/api/vault/store/client-uuid/secret-uuid", r.URL.Path)
				require.Equal(t, "Bearer post-vault-token", r.Header.Get("Authorization"))
				require.Equal(t, "application/json", r.Header.Get("Content-Type"))
				body, err := io.ReadAll(r.Body)
				require.Nil(t, err)
				require.Equal(t, `{"post": true}`, string(body))
				w.WriteHeader(http.StatusOK)
			},
		},
		{
			method:     "DELETE",
			inputToken: "delete-vault-token",
			inputPath:  "/api/vault/store/client-uuid/secret-uuid",
			mockHandler: func(w http.ResponseWriter, r *http.Request) {
				require.Equal(t, "DELETE", r.Method)
				require.Equal(t, "/api/vault/store/client-uuid/secret-uuid", r.URL.Path)
				require.Equal(t, "Bearer delete-vault-token", r.Header.Get("Authorization"))
				require.Empty(t, r.Header.Get("Content-Type"))
				body, err := io.ReadAll(r.Body)
				require.Nil(t, err)
				require.Empty(t, body)
				w.WriteHeader(http.StatusOK)
			},
		},
		{
			method:        "POST",
			inputURL:      "http\r",
			expectedError: true,
		},
	}
	for _, test := range tests {
		requestURL := test.inputURL
		if test.mockHandler != nil {
			fakeServer := httptest.NewServer(test.mockHandler)
			defer fakeServer.Close()
			requestURL = fakeServer.URL + test.inputPath
		}

		s := &State{
			vaultToken: test.inputToken,
		}

		resp, err := s.vaultRequest(test.method, requestURL, test.body)
		if test.expectedError {
			require.Error(t, err)
		} else {
			require.Nil(t, err)
			resp.Body.Close()
		}
	}
}

func TestAddAction(t *testing.T) {
	tests := []struct {
		inputAction     []*Action
		inputState      func() *State
		expectedError   bool
		expectedActions []*EncryptedAction
		mockCryptFunc   func(string) (crypt.AgeInterface, error)
		mockJsonMarshal func(any) ([]byte, error)
		fakeHTTPServer  func() *httptest.Server
	}{
		{
			inputAction: []*Action{
				{
					Kind:         "mail",
					ProcessAfter: 10,
					Comment:      "a",
				},
			},
			inputState: func() *State {
				s := &State{
					data: &data{
						LastSeen: time.Now(),
						Actions:  []*EncryptedAction{},
					},
					vaultURL:        "",
					vaultClientUUID: "random-uuid",
					savePath:        "test_state.json",
				}
				return s
			},
			expectedError: true,
		},
		{
			inputAction: []*Action{
				{
					Kind:         "mail",
					ProcessAfter: 10,
					Comment:      "a",
					Data:         "test",
				},
			},
			inputState: func() *State {
				s := &State{
					data: &data{
						LastSeen: time.Now(),
						Actions:  []*EncryptedAction{},
					},
					vaultURL:        "",
					vaultClientUUID: "random-uuid",
					savePath:        "test_state.json",
				}
				return s
			},
			mockCryptFunc: func(string) (crypt.AgeInterface, error) {
				return nil, fmt.Errorf("mockCryptFunc error")
			},
			expectedError: true,
		},
		{
			inputAction: []*Action{
				{
					Kind:         "mail",
					ProcessAfter: 10,
					Comment:      "a",
					Data:         "test",
				},
			},
			inputState: func() *State {
				s := &State{
					data: &data{
						LastSeen: time.Now(),
						Actions:  []*EncryptedAction{},
					},
					vaultURL:        "\r",
					vaultClientUUID: "random-uuid",
					savePath:        "test_state.json",
				}
				return s
			},
			mockCryptFunc: func(string) (crypt.AgeInterface, error) {
				c := new(mockCrypt)
				return c, nil
			},
			expectedError: true,
		},
		{
			inputAction: []*Action{
				{
					Kind:         "mail",
					ProcessAfter: 10,
					Comment:      "a",
					Data:         "test",
				},
			},
			inputState: func() *State {
				s := &State{
					data: &data{
						LastSeen: time.Now(),
						Actions:  []*EncryptedAction{},
					},
					vaultURL:        "",
					vaultClientUUID: "random-uuid",
					savePath:        "test_state.json",
				}
				return s
			},
			mockCryptFunc: func(string) (crypt.AgeInterface, error) {
				c := new(mockCrypt)
				c.On("Kind").Return("mlkem768x25519")
				c.On("Encrypt", "test").Return("", fmt.Errorf("mockCrypt error"))
				return c, nil
			},
			expectedError: true,
		},
		{
			inputAction: []*Action{
				{
					Kind:         "mail",
					ProcessAfter: 10,
					Comment:      "a",
					Data:         "test",
				},
			},
			inputState: func() *State {
				s := &State{
					data: &data{
						LastSeen: time.Now(),
						Actions:  []*EncryptedAction{},
					},
					vaultURL:        "",
					vaultClientUUID: "random-uuid",
					savePath:        "test_state.json",
				}
				return s
			},
			mockJsonMarshal: func(any) ([]byte, error) {
				return []byte{}, fmt.Errorf("mockJsonMarshal error")
			},
			expectedError: true,
		},
		{
			inputAction: []*Action{
				{
					Kind:         "mail",
					ProcessAfter: 10,
					Comment:      "a",
					Data:         "test",
				},
			},
			inputState: func() *State {
				s := &State{
					data: &data{
						LastSeen: time.Now(),
						Actions:  []*EncryptedAction{},
					},
					vaultURL:        "http://broken",
					vaultClientUUID: "random-uuid",
					savePath:        "test_state.json",
				}
				return s
			},
			expectedError: true,
		},
		{
			inputAction: []*Action{
				{
					Kind:         "mail",
					ProcessAfter: 10,
					Comment:      "a",
					Data:         "test",
				},
			},
			inputState: func() *State {
				s := &State{
					data: &data{
						LastSeen: time.Now(),
						Actions:  []*EncryptedAction{},
					},
					vaultURL:        "",
					vaultClientUUID: "random-uuid",
					savePath:        "test_state.json",
				}
				return s
			},
			expectedError: true,
			fakeHTTPServer: func() *httptest.Server {
				s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					w.WriteHeader(http.StatusNotFound)
				}))
				return s
			},
		},
		{
			inputAction: []*Action{
				{
					Kind:         "mail",
					ProcessAfter: 10,
					Comment:      "a",
					Data:         "test",
				},
			},
			inputState: func() *State {
				s := &State{
					data: &data{
						LastSeen: time.Now(),
						Actions:  []*EncryptedAction{},
					},
					vaultURL:        "",
					vaultClientUUID: "random-uuid",
					vaultToken:      "test-vault-token",
					savePath:        "test_state.json",
				}
				return s
			},
			fakeHTTPServer: func() *httptest.Server {
				s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					contentType := r.Header.Get("Content-Type")
					require.Equal(t, "application/json", contentType)
					require.Equal(t, "Bearer test-vault-token", r.Header.Get("Authorization"))
					body, err := io.ReadAll(r.Body)
					require.Nil(t, err)
					require.Equal(t, "{\"key\":\"AGE-SECRET-KEY-PQ-1Z5XZ54D2S77WV9GVECMK6N8C05SHZGPSVYZFTD6Y6VM6SN38F7NQ29SGR4\",\"process_after\":10,\"encryption\":{\"kind\":\"\"}}", string(body))
					w.WriteHeader(http.StatusCreated)
				}))
				return s
			},
			mockCryptFunc: func(string) (crypt.AgeInterface, error) {
				c, err := crypt.NewAge("AGE-SECRET-KEY-PQ-1Z5XZ54D2S77WV9GVECMK6N8C05SHZGPSVYZFTD6Y6VM6SN38F7NQ29SGR4")
				require.Nil(t, err)
				return c, nil
			},
			expectedActions: []*EncryptedAction{
				{
					Action: Action{
						Kind:         "mail",
						ProcessAfter: 10,
						Comment:      "a",
						Data:         "encrypted",
					},
					Processed: 0,
					EncryptionMeta: EncryptionMeta{
						Kind:     "mlkem768x25519",
						VaultURL: "",
					},
				},
			},
		},
		{
			inputAction: []*Action{
				{
					Kind:         "mail",
					ProcessAfter: 20,
					Comment:      "test",
					Data:         "test2",
				},
				{
					Kind:         "mail",
					ProcessAfter: 10,
					Comment:      "a",
					Data:         "test",
				},
			},
			inputState: func() *State {
				s := &State{
					data: &data{
						LastSeen: time.Now(),
						Actions:  []*EncryptedAction{},
					},
					vaultURL:        "",
					vaultClientUUID: "random-uuid",
					savePath:        "test_state.json",
				}
				return s
			},
			expectedActions: []*EncryptedAction{
				{
					Action: Action{
						Kind:         "mail",
						ProcessAfter: 20,
						Comment:      "test",
						Data:         "encrypted1",
					},
					Processed: 0,
					EncryptionMeta: EncryptionMeta{
						Kind:     "mlkem768x25519",
						VaultURL: "",
					},
				},
				{
					Action: Action{
						Kind:         "mail",
						ProcessAfter: 10,
						Comment:      "a",
						Data:         "encrypted2",
					},
					Processed: 0,
					EncryptionMeta: EncryptionMeta{
						Kind:     "mlkem768x25519",
						VaultURL: "",
					},
				},
			},
			fakeHTTPServer: func() *httptest.Server {
				s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					contentType := r.Header.Get("Content-Type")
					require.Equal(t, "application/json", contentType)
					require.Empty(t, r.Header.Get("Authorization"))
					w.WriteHeader(http.StatusCreated)
				}))
				return s
			},
			mockCryptFunc: func(string) (crypt.AgeInterface, error) {
				c, err := crypt.NewAge("")
				require.Nil(t, err)
				return c, nil
			},
		},
	}
	for _, test := range tests {
		os.Remove("test_state.json")
		defer os.Remove("test_state.json")

		cryptNewAge = crypt.NewAge
		if test.mockCryptFunc != nil {
			cryptNewAge = test.mockCryptFunc
			defer func() {
				cryptNewAge = crypt.NewAge
			}()

		}

		jsonMarshal = json.Marshal
		if test.mockJsonMarshal != nil {
			jsonMarshal = test.mockJsonMarshal
			defer func() {
				jsonMarshal = json.Marshal
			}()
		}

		s := test.inputState()

		var fakeServer *httptest.Server
		if test.fakeHTTPServer != nil {
			fakeServer = test.fakeHTTPServer()
			defer fakeServer.Close()
			s.vaultURL = fakeServer.URL

		}

		for _, a := range test.inputAction {
			err := s.AddAction(a)
			if test.expectedError {
				require.Error(t, err)
			} else {
				require.Nil(t, err)
			}
		}

		require.Equal(t, len(test.expectedActions), len(s.data.Actions))
		for i, a := range test.expectedActions {
			require.Equal(t, a.Action.Kind, s.data.Actions[i].Action.Kind)
			require.Equal(t, a.Action.ProcessAfter, s.data.Actions[i].Action.ProcessAfter)
			require.Equal(t, a.Action.Comment, s.data.Actions[i].Action.Comment)
			require.Equal(t, 0, s.data.Actions[i].Processed)
			require.Equal(t, a.EncryptionMeta.Kind, s.data.Actions[i].EncryptionMeta.Kind)
			require.Equal(t, fmt.Sprintf("%s/api/vault/store/%s/%s", s.vaultURL, s.vaultClientUUID, s.data.Actions[i].UUID), s.data.Actions[i].EncryptionMeta.VaultURL)
			require.NotEqual(t, a.Action.Data, s.data.Actions[i].Action.Data)
		}
	}
}
func TestGetActions(t *testing.T) {
	tests := []struct {
		inputState      func() StateInterface
		expectedActions []*EncryptedAction
	}{
		{
			inputState: func() StateInterface {
				s, err := New(&Options{})
				require.Nil(t, err)
				return s
			},
			expectedActions: []*EncryptedAction{},
		},
		{
			inputState: func() StateInterface {
				s, err := New(&Options{})
				require.Nil(t, err)
				s.(*State).data.Actions = []*EncryptedAction{
					{
						Action: Action{
							Kind:         "mail",
							ProcessAfter: 20,
							Data:         "encrypted",
						},
						UUID:      "test",
						Processed: 1,
					},
					{
						Action: Action{
							Kind:         "mail",
							ProcessAfter: 20,
							Comment:      "test",
							Data:         "encrypted2",
						},
						UUID:      "test2",
						Processed: 0,
					},
				}
				return s
			},
			expectedActions: []*EncryptedAction{
				{
					Action: Action{
						Kind:         "mail",
						ProcessAfter: 20,
						Data:         "encrypted",
					},
					UUID:      "test",
					Processed: 1,
				},
				{
					Action: Action{
						Kind:         "mail",
						ProcessAfter: 20,
						Comment:      "test",
						Data:         "encrypted2",
					},
					UUID:      "test2",
					Processed: 0,
				},
			},
		},
	}
	for _, test := range tests {
		s := test.inputState()
		actions := s.GetActions()
		require.Equal(t, test.expectedActions, actions)

		// Returned actions must be copies, so callers can read them without holding State lock.
		for i, a := range actions {
			require.NotSame(t, s.(*State).data.Actions[i], a)
			a.Processed = 99
			require.NotEqual(t, 99, s.(*State).data.Actions[i].Processed)
		}
	}
}
func TestGetAction(t *testing.T) {
	tests := []struct {
		inputState     func() StateInterface
		inputUUID      string
		expectedAction *EncryptedAction
		expectedIndex  int
	}{
		{
			inputState: func() StateInterface {
				s, err := New(&Options{})
				require.Nil(t, err)
				return s
			},
			inputUUID:      "test3",
			expectedAction: nil,
			expectedIndex:  -1,
		},
		{
			inputState: func() StateInterface {
				s, err := New(&Options{})
				require.Nil(t, err)
				s.(*State).data.Actions = []*EncryptedAction{
					{
						Action: Action{
							Kind:         "mail",
							ProcessAfter: 20,
							Comment:      "test",
							Data:         "encrypted",
						},
						UUID:      "test",
						Processed: 1,
					},
					{
						Action: Action{
							Kind:         "mail",
							ProcessAfter: 20,
							Comment:      "test",
							Data:         "encrypted2",
						},
						UUID:      "test2",
						Processed: 0,
					},
				}
				return s
			},
			inputUUID:      "test3",
			expectedAction: nil,
			expectedIndex:  -1,
		},
		{
			inputState: func() StateInterface {
				s, err := New(&Options{})
				require.Nil(t, err)
				s.(*State).data.Actions = []*EncryptedAction{
					{
						Action: Action{
							Kind:         "mail",
							ProcessAfter: 20,
							Comment:      "test",
							Data:         "encrypted",
						},
						UUID:      "test",
						Processed: 0,
					},
					{
						Action: Action{
							Kind:         "mail",
							ProcessAfter: 20,
							Comment:      "test",
							Data:         "encrypted2",
						},
						UUID:      "test2",
						Processed: 0,
					},
				}
				return s
			},
			inputUUID: "test2",
			expectedAction: &EncryptedAction{
				Action: Action{
					Kind:         "mail",
					ProcessAfter: 20,
					Comment:      "test",
					Data:         "encrypted2",
				},
				UUID:      "test2",
				Processed: 0,
			},
			expectedIndex: 1,
		},
	}
	for _, test := range tests {
		s := test.inputState()
		a, i := s.GetAction(test.inputUUID)
		require.Equal(t, test.expectedAction, a)
		require.Equal(t, test.expectedIndex, i)

		// Returned action must be a copy, so callers can read it without holding State lock.
		if a != nil {
			require.NotSame(t, s.(*State).data.Actions[i], a)
			a.Processed = 99
			require.NotEqual(t, 99, s.(*State).data.Actions[i].Processed)
		}
	}
}
func TestDeleteAction(t *testing.T) {
	tests := []struct {
		inputState      func() StateInterface
		inputUUID       string
		expectedActions []*EncryptedAction
		expectedError   error
	}{
		{
			inputState: func() StateInterface {
				s, err := New(&Options{})
				require.Nil(t, err)
				return s
			},
			inputUUID:       "test3",
			expectedActions: []*EncryptedAction{},
			expectedError:   fmt.Errorf("missing action with uuid test3"),
		},
		{
			inputState: func() StateInterface {
				s, err := New(&Options{SavePath: "test_state.json"})
				require.Nil(t, err)
				s.(*State).data.Actions = []*EncryptedAction{
					{
						Action: Action{
							Kind:         "mail",
							ProcessAfter: 20,
							Comment:      "test",
							Data:         "encrypted",
						},
						UUID:      "test",
						Processed: 1,
					},
					{
						Action: Action{
							Kind:         "mail",
							ProcessAfter: 20,
							Comment:      "test",
							Data:         "encrypted2",
						},
						UUID:      "test2",
						Processed: 0,
					},
				}
				return s
			},
			inputUUID: "test3",
			expectedActions: []*EncryptedAction{
				{
					Action: Action{
						Kind:         "mail",
						ProcessAfter: 20,
						Comment:      "test",
						Data:         "encrypted",
					},
					UUID:      "test",
					Processed: 1,
				},
				{
					Action: Action{
						Kind:         "mail",
						ProcessAfter: 20,
						Comment:      "test",
						Data:         "encrypted2",
					},
					UUID:      "test2",
					Processed: 0,
				},
			},
			expectedError: fmt.Errorf("missing action with uuid test3"),
		},
		{
			inputState: func() StateInterface {
				s, err := New(&Options{SavePath: "test_state.json"})
				require.Nil(t, err)
				s.(*State).data.Actions = []*EncryptedAction{
					{
						Action: Action{
							Kind:         "mail",
							ProcessAfter: 20,
							Comment:      "test",
							Data:         "encrypted",
						},
						UUID:      "test",
						Processed: 1,
					},
					{
						Action: Action{
							Kind:         "mail",
							ProcessAfter: 20,
							Comment:      "test",
							Data:         "encrypted2",
						},
						UUID:      "test2",
						Processed: 0,
					},
				}
				return s
			},
			inputUUID: "test2",
			expectedActions: []*EncryptedAction{
				{
					Action: Action{
						Kind:         "mail",
						ProcessAfter: 20,
						Comment:      "test",
						Data:         "encrypted",
					},
					UUID:      "test",
					Processed: 1,
				},
			},
		},
	}
	for _, test := range tests {
		os.Remove("test_state.json")
		defer os.Remove("test_state.json")
		s := test.inputState()
		err := s.DeleteAction(test.inputUUID)
		require.Equal(t, test.expectedActions, s.(*State).data.Actions)
		require.Equal(t, test.expectedError, err)
	}
}

func TestMarkActionAsProcessed(t *testing.T) {
	tests := []struct {
		inputState          func() StateInterface
		inputUUID           string
		expectedActions     []*EncryptedAction
		expectedError       bool
		fakeHTTPServer      func() *httptest.Server
		fakeHTTPServerState func(StateInterface) *httptest.Server
	}{
		{
			inputState: func() StateInterface {
				s, err := New(&Options{})
				require.Nil(t, err)
				return s
			},
			inputUUID:       "test3",
			expectedActions: []*EncryptedAction{},
			expectedError:   true,
		},
		{
			inputState: func() StateInterface {
				s, err := New(&Options{SavePath: "test_state.json", VaultClientUUID: "client-random-uuid"})
				require.Nil(t, err)
				s.(*State).data.Actions = []*EncryptedAction{
					{
						Action: Action{
							Kind:         "mail",
							ProcessAfter: 20,
							Comment:      "test",
							Data:         "encrypted",
						},
						UUID:      "test",
						Processed: 0,
					},
					{
						Action: Action{
							Kind:         "mail",
							ProcessAfter: 20,
							Comment:      "test",
							Data:         "encrypted2",
						},
						UUID:      "test2",
						Processed: 0,
						EncryptionMeta: EncryptionMeta{
							VaultURL: "http\r",
						},
					},
				}
				return s
			},
			inputUUID: "test2",
			expectedActions: []*EncryptedAction{
				{
					Action: Action{
						Kind:         "mail",
						ProcessAfter: 20,
						Comment:      "test",
						Data:         "encrypted",
					},
					UUID:      "test",
					Processed: 0,
				},
				{
					Action: Action{
						Kind:         "mail",
						ProcessAfter: 20,
						Comment:      "test",
						Data:         "encrypted2",
					},
					UUID:      "test2",
					Processed: 1,
					EncryptionMeta: EncryptionMeta{
						VaultURL: "http\r",
					},
				},
			},
			expectedError: true,
		},
		{
			inputState: func() StateInterface {
				s, err := New(&Options{SavePath: "test_state.json", VaultClientUUID: "client-random-uuid"})
				require.Nil(t, err)
				s.(*State).data.Actions = []*EncryptedAction{
					{
						Action: Action{
							Kind:         "mail",
							ProcessAfter: 20,
							Comment:      "test",
							Data:         "encrypted",
						},
						UUID:      "test",
						Processed: 0,
					},
					{
						Action: Action{
							Kind:         "mail",
							ProcessAfter: 20,
							Comment:      "test",
							Data:         "encrypted2",
						},
						UUID:           "test2",
						Processed:      0,
						EncryptionMeta: EncryptionMeta{},
					},
				}
				return s
			},
			inputUUID: "test2",
			expectedActions: []*EncryptedAction{
				{
					Action: Action{
						Kind:         "mail",
						ProcessAfter: 20,
						Comment:      "test",
						Data:         "encrypted",
					},
					UUID:      "test",
					Processed: 0,
				},
				{
					Action: Action{
						Kind:         "mail",
						ProcessAfter: 20,
						Comment:      "test",
						Data:         "encrypted2",
					},
					UUID:           "test2",
					Processed:      1,
					EncryptionMeta: EncryptionMeta{},
				},
			},
			fakeHTTPServer: func() *httptest.Server {
				s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					require.Equal(t, "/api/vault/store/client-random-uuid/test2", r.URL.Path)
					w.WriteHeader(http.StatusBadRequest)
				}))
				return s
			},
			expectedError: true,
		},
		{
			inputState: func() StateInterface {
				s, err := New(&Options{SavePath: "test_state.json", VaultClientUUID: "client-random-uuid"})
				require.Nil(t, err)
				s.(*State).data.Actions = []*EncryptedAction{
					{
						Action: Action{
							Kind:         "mail",
							ProcessAfter: 20,
							Comment:      "test",
							Data:         "encrypted",
						},
						UUID:      "test",
						Processed: 0,
					},
					{
						Action: Action{
							Kind:         "mail",
							ProcessAfter: 20,
							Comment:      "test",
							Data:         "encrypted2",
						},
						UUID:           "test2",
						Processed:      0,
						EncryptionMeta: EncryptionMeta{},
					},
				}
				return s
			},
			inputUUID: "test2",
			expectedActions: []*EncryptedAction{
				{
					Action: Action{
						Kind:         "mail",
						ProcessAfter: 20,
						Comment:      "test",
						Data:         "encrypted",
					},
					UUID:      "test",
					Processed: 0,
				},
				{
					Action: Action{
						Kind:         "mail",
						ProcessAfter: 20,
						Comment:      "test",
						Data:         "encrypted2",
					},
					UUID:           "test2",
					Processed:      2,
					EncryptionMeta: EncryptionMeta{},
				},
			},
			fakeHTTPServer: func() *httptest.Server {
				s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					require.Equal(t, "/api/vault/store/client-random-uuid/test2", r.URL.Path)
					w.WriteHeader(http.StatusOK)
				}))
				return s
			},
		},
		{
			inputState: func() StateInterface {
				s, err := New(&Options{SavePath: "test_state.json", VaultClientUUID: "client-random-uuid"})
				require.Nil(t, err)
				s.(*State).data.Actions = []*EncryptedAction{
					{
						Action: Action{
							Kind:         "mail",
							ProcessAfter: 20,
							Comment:      "test",
							Data:         "encrypted",
						},
						UUID:      "test",
						Processed: 0,
					},
					{
						Action: Action{
							Kind:         "mail",
							ProcessAfter: 20,
							Comment:      "test",
							Data:         "encrypted2",
						},
						UUID:           "test2",
						Processed:      0,
						EncryptionMeta: EncryptionMeta{},
					},
				}
				return s
			},
			inputUUID: "test2",
			expectedActions: []*EncryptedAction{
				{
					Action: Action{
						Kind:         "mail",
						ProcessAfter: 20,
						Comment:      "test",
						Data:         "encrypted",
					},
					UUID:      "test",
					Processed: 0,
				},
				{
					Action: Action{
						Kind:         "mail",
						ProcessAfter: 20,
						Comment:      "test",
						Data:         "encrypted2",
					},
					UUID:           "test2",
					Processed:      2,
					EncryptionMeta: EncryptionMeta{},
				},
			},
			fakeHTTPServer: func() *httptest.Server {
				s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					require.Equal(t, "/api/vault/store/client-random-uuid/test2", r.URL.Path)
					w.WriteHeader(http.StatusNotFound)
				}))
				return s
			},
		},
		{
			inputState: func() StateInterface {
				s, err := New(&Options{SavePath: "test_state.json", VaultClientUUID: "client-random-uuid"})
				require.Nil(t, err)
				s.(*State).data.Actions = []*EncryptedAction{
					{
						Action: Action{
							Kind:         "mail",
							ProcessAfter: 20,
							Comment:      "test",
							Data:         "encrypted",
						},
						UUID:           "test",
						Processed:      0,
						EncryptionMeta: EncryptionMeta{},
					},
				}
				return s
			},
			inputUUID:       "test",
			expectedActions: []*EncryptedAction{},
			fakeHTTPServerState: func(s StateInterface) *httptest.Server {
				srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					require.Nil(t, s.DeleteAction("test"))
					w.WriteHeader(http.StatusOK)
				}))
				return srv
			},
			expectedError: true,
		},
	}
	for _, test := range tests {
		os.Remove("test_state.json")
		defer os.Remove("test_state.json")
		s := test.inputState()

		var fakeServer *httptest.Server
		if test.fakeHTTPServer != nil || test.fakeHTTPServerState != nil {
			if test.fakeHTTPServer != nil {
				fakeServer = test.fakeHTTPServer()
			} else {
				fakeServer = test.fakeHTTPServerState(s)
			}
			defer fakeServer.Close()
			s.(*State).vaultURL = fakeServer.URL
			for _, a := range s.(*State).data.Actions {
				a.EncryptionMeta.VaultURL = fmt.Sprintf("%s/api/vault/store/%s/%s", s.(*State).vaultURL, s.(*State).vaultClientUUID, a.UUID)
			}
			for _, a := range test.expectedActions {
				a.EncryptionMeta.VaultURL = fmt.Sprintf("%s/api/vault/store/%s/%s", s.(*State).vaultURL, s.(*State).vaultClientUUID, a.UUID)
			}

		}

		err := s.MarkActionAsProcessed(test.inputUUID)

		require.Equal(t, test.expectedActions, s.(*State).data.Actions)
		if test.expectedError {
			require.Error(t, err)
		} else {
			require.Nil(t, err)
		}
	}
}

func TestSetActionProcessed(t *testing.T) {
	tests := []struct {
		inputUUID         string
		inputProcessed    int
		expectedError     error
		expectedProcessed int
	}{
		{
			inputUUID:      "non-existing",
			inputProcessed: 1,
			expectedError:  fmt.Errorf("missing action with uuid non-existing"),
		},
		{
			inputUUID:         "test",
			inputProcessed:    1,
			expectedProcessed: 1,
		},
		{
			inputUUID:         "test",
			inputProcessed:    2,
			expectedProcessed: 2,
		},
	}
	for _, test := range tests {
		os.Remove("test_state.json")
		defer os.Remove("test_state.json")

		s := &State{
			data: &data{
				Actions: []*EncryptedAction{
					{UUID: "test", Processed: 0},
				},
			},
			savePath: "test_state.json",
		}

		a, err := s.setActionProcessed(test.inputUUID, test.inputProcessed)
		require.Equal(t, test.expectedError, err)

		if test.expectedError != nil {
			require.Nil(t, a)
			continue
		}
		require.Equal(t, test.expectedProcessed, a.Processed)
		require.Equal(t, test.expectedProcessed, s.data.Actions[0].Processed)

		// Returned action must be a copy, so callers can read it without holding State lock.
		a.Processed = 99
		require.NotEqual(t, 99, s.data.Actions[0].Processed)
	}
}

func TestDecryptAction(t *testing.T) {
	tests := []struct {
		inputActionUUID string
		inputState      func() *State
		expectedError   bool
		expectedAction  *Action
		mockCryptFunc   func(string) (crypt.AgeInterface, error)
		fakeHTTPServer  func() *httptest.Server
	}{
		{
			inputActionUUID: "test",
			inputState: func() *State {
				c, err := crypt.NewAge("AGE-SECRET-KEY-PQ-1Z5XZ54D2S77WV9GVECMK6N8C05SHZGPSVYZFTD6Y6VM6SN38F7NQ29SGR4")
				require.Nil(t, err)
				encryptedData, err := c.Encrypt(`{"message":"test","destination":["a@a.com","b@com"],"subject":"test2"}`)
				require.Nil(t, err)
				action := &EncryptedAction{
					Action: Action{
						Kind:         "mail",
						ProcessAfter: 10,
						Comment:      "a",
						Data:         encryptedData,
					},
					Processed: 0,
					UUID:      "action-random-uuid",
					EncryptionMeta: EncryptionMeta{
						Kind:     "mlkem768x25519",
						VaultURL: "",
					},
				}
				s := &State{
					data: &data{
						LastSeen: time.Now(),
						Actions: []*EncryptedAction{
							action,
						},
					},
					vaultURL:        "",
					vaultClientUUID: "client-random-uuid",
					savePath:        "test_state.json",
				}
				return s
			},
			expectedError: true,
		},
		{
			inputActionUUID: "action-random-uuid",
			inputState: func() *State {
				c, err := crypt.NewAge("AGE-SECRET-KEY-PQ-1Z5XZ54D2S77WV9GVECMK6N8C05SHZGPSVYZFTD6Y6VM6SN38F7NQ29SGR4")
				require.Nil(t, err)
				encryptedData, err := c.Encrypt(`{"message":"test","destination":["a@a.com","b@com"],"subject":"test2"}`)
				require.Nil(t, err)
				action := &EncryptedAction{
					Action: Action{
						Kind:         "mail",
						ProcessAfter: 10,
						Comment:      "a",
						Data:         encryptedData,
					},
					Processed: 0,
					UUID:      "action-random-uuid",
					EncryptionMeta: EncryptionMeta{
						Kind:     "mlkem768x25519",
						VaultURL: "",
					},
				}
				s := &State{
					data: &data{
						LastSeen: time.Now(),
						Actions: []*EncryptedAction{
							action,
						},
					},
					vaultURL:        "",
					vaultClientUUID: "client-random-uuid",
					savePath:        "test_state.json",
				}
				return s
			},
			expectedError: true,
		},
		{
			inputActionUUID: "action-random-uuid",
			inputState: func() *State {
				c, err := crypt.NewAge("AGE-SECRET-KEY-PQ-1Z5XZ54D2S77WV9GVECMK6N8C05SHZGPSVYZFTD6Y6VM6SN38F7NQ29SGR4")
				require.Nil(t, err)
				encryptedData, err := c.Encrypt(`{"message":"test","destination":["a@a.com","b@com"],"subject":"test2"}`)
				require.Nil(t, err)
				action := &EncryptedAction{
					Action: Action{
						Kind:         "mail",
						ProcessAfter: 10,
						Comment:      "a",
						Data:         encryptedData,
					},
					Processed: 0,
					UUID:      "action-random-uuid",
					EncryptionMeta: EncryptionMeta{
						Kind:     "mlkem768x25519",
						VaultURL: "",
					},
				}
				s := &State{
					data: &data{
						LastSeen: time.Now(),
						Actions: []*EncryptedAction{
							action,
						},
					},
					vaultURL:        "",
					vaultClientUUID: "client-random-uuid",
					savePath:        "test_state.json",
				}
				return s
			},
			fakeHTTPServer: func() *httptest.Server {
				s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					require.Equal(t, "/api/vault/store/client-random-uuid/action-random-uuid", r.URL.Path)
					w.WriteHeader(http.StatusNotFound)
				}))
				return s
			},
			expectedError: true,
		},
		{
			inputActionUUID: "action-random-uuid",
			inputState: func() *State {
				c, err := crypt.NewAge("AGE-SECRET-KEY-PQ-1Z5XZ54D2S77WV9GVECMK6N8C05SHZGPSVYZFTD6Y6VM6SN38F7NQ29SGR4")
				require.Nil(t, err)
				encryptedData, err := c.Encrypt(`{"message":"test","destination":["a@a.com","b@com"],"subject":"test2"}`)
				require.Nil(t, err)
				action := &EncryptedAction{
					Action: Action{
						Kind:         "mail",
						ProcessAfter: 10,
						Comment:      "a",
						Data:         encryptedData,
					},
					Processed: 0,
					UUID:      "action-random-uuid",
					EncryptionMeta: EncryptionMeta{
						Kind:     "mlkem768x25519",
						VaultURL: "",
					},
				}
				s := &State{
					data: &data{
						LastSeen: time.Now(),
						Actions: []*EncryptedAction{
							action,
						},
					},
					vaultURL:        "",
					vaultClientUUID: "client-random-uuid",
					savePath:        "test_state.json",
				}
				return s
			},
			fakeHTTPServer: func() *httptest.Server {
				s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					require.Equal(t, "/api/vault/store/client-random-uuid/action-random-uuid", r.URL.Path)
					w.WriteHeader(http.StatusOK)
					w.Write([]byte(`{"broken json`))
				}))
				return s
			},
			expectedError: true,
		},
		{
			inputActionUUID: "action-random-uuid",
			inputState: func() *State {
				c, err := crypt.NewAge("AGE-SECRET-KEY-PQ-1Z5XZ54D2S77WV9GVECMK6N8C05SHZGPSVYZFTD6Y6VM6SN38F7NQ29SGR4")
				require.Nil(t, err)
				encryptedData, err := c.Encrypt(`{"message":"test","destination":["a@a.com","b@com"],"subject":"test2"}`)
				require.Nil(t, err)
				action := &EncryptedAction{
					Action: Action{
						Kind:         "mail",
						ProcessAfter: 10,
						Comment:      "a",
						Data:         encryptedData,
					},
					Processed: 0,
					UUID:      "action-random-uuid",
					EncryptionMeta: EncryptionMeta{
						Kind:     "mlkem768x25519",
						VaultURL: "",
					},
				}
				s := &State{
					data: &data{
						LastSeen: time.Now(),
						Actions: []*EncryptedAction{
							action,
						},
					},
					vaultURL:        "",
					vaultClientUUID: "client-random-uuid",
					savePath:        "test_state.json",
				}
				return s
			},
			fakeHTTPServer: func() *httptest.Server {
				s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					require.Equal(t, "/api/vault/store/client-random-uuid/action-random-uuid", r.URL.Path)
					w.WriteHeader(http.StatusOK)
					w.Write([]byte(`{"key": "AGE-SECRET-KEY-PQ-1Z5XZ54D2S77WV9GVECMK6N8C05SHZGPSVYZFTD6Y6VM6SN38F7NQ29SGR4", "process_after": 10}`))
				}))
				return s
			},
			mockCryptFunc: func(string) (crypt.AgeInterface, error) {
				return nil, fmt.Errorf("mockCryptFunc error")
			},
			expectedError: true,
		},
		{
			inputActionUUID: "action-random-uuid",
			inputState: func() *State {
				c, err := crypt.NewAge("AGE-SECRET-KEY-PQ-1Z5XZ54D2S77WV9GVECMK6N8C05SHZGPSVYZFTD6Y6VM6SN38F7NQ29SGR4")
				require.Nil(t, err)
				encryptedData, err := c.Encrypt(`{"message":"test","destination":["a@a.com","b@com"],"subject":"test2"}`)
				require.Nil(t, err)
				action := &EncryptedAction{
					Action: Action{
						Kind:         "mail",
						ProcessAfter: 10,
						Comment:      "a",
						Data:         encryptedData,
					},
					Processed: 0,
					UUID:      "action-random-uuid",
					EncryptionMeta: EncryptionMeta{
						Kind:     "mlkem768x25519",
						VaultURL: "",
					},
				}
				s := &State{
					data: &data{
						LastSeen: time.Now(),
						Actions: []*EncryptedAction{
							action,
						},
					},
					vaultURL:        "",
					vaultClientUUID: "client-random-uuid",
					savePath:        "test_state.json",
				}
				return s
			},
			fakeHTTPServer: func() *httptest.Server {
				s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					require.Equal(t, "/api/vault/store/client-random-uuid/action-random-uuid", r.URL.Path)
					w.WriteHeader(http.StatusOK)
					w.Write([]byte(`{"key": "AGE-SECRET-KEY-PQ-1TLVW9YR4P9PDN56CF3S6DS74GVSHP8972J5LD2SGTRCD2K8VYWDSN5GZC7", "process_after": 10}`))
				}))
				return s
			},
			expectedError: true,
		},
		{
			inputActionUUID: "action-random-uuid",
			inputState: func() *State {
				c, err := crypt.NewAge("AGE-SECRET-KEY-PQ-1Z5XZ54D2S77WV9GVECMK6N8C05SHZGPSVYZFTD6Y6VM6SN38F7NQ29SGR4")
				require.Nil(t, err)
				encryptedData, err := c.Encrypt(`{"message":"test","destination":["a@a.com","b@com"],"subject":"test2"}`)
				require.Nil(t, err)
				action := &EncryptedAction{
					Action: Action{
						Kind:         "mail",
						ProcessAfter: 10,
						MinInterval:  5,
						Comment:      "a",
						Data:         encryptedData,
					},
					Processed: 0,
					UUID:      "action-random-uuid",
					EncryptionMeta: EncryptionMeta{
						Kind:     "mlkem768x25519",
						VaultURL: "",
					},
				}
				s := &State{
					data: &data{
						LastSeen: time.Now(),
						Actions: []*EncryptedAction{
							action,
						},
					},
					vaultURL:        "",
					vaultClientUUID: "client-random-uuid",
					savePath:        "test_state.json",
				}
				return s
			},
			fakeHTTPServer: func() *httptest.Server {
				s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					require.Equal(t, "/api/vault/store/client-random-uuid/action-random-uuid", r.URL.Path)
					w.WriteHeader(http.StatusOK)
					w.Write([]byte(`{"key": "AGE-SECRET-KEY-PQ-1Z5XZ54D2S77WV9GVECMK6N8C05SHZGPSVYZFTD6Y6VM6SN38F7NQ29SGR4", "process_after": 10}`))
				}))
				return s
			},
			expectedAction: &Action{
				Kind:         "mail",
				ProcessAfter: 10,
				MinInterval:  5,
				Comment:      "a",
				Data:         `{"message":"test","destination":["a@a.com","b@com"],"subject":"test2"}`,
			},
		},
	}
	for _, test := range tests {
		os.Remove("test_state.json")
		defer os.Remove("test_state.json")

		cryptNewAge = crypt.NewAge
		if test.mockCryptFunc != nil {
			cryptNewAge = test.mockCryptFunc
			defer func() {
				cryptNewAge = crypt.NewAge
			}()

		}

		s := test.inputState()

		var fakeServer *httptest.Server
		if test.fakeHTTPServer != nil {
			fakeServer = test.fakeHTTPServer()
			defer fakeServer.Close()
			s.vaultURL = fakeServer.URL
			for _, a := range s.data.Actions {
				a.EncryptionMeta.VaultURL = fmt.Sprintf("%s/api/vault/store/%s/%s", s.vaultURL, s.vaultClientUUID, a.UUID)
			}

		}

		action, err := s.DecryptAction(test.inputActionUUID)
		if test.expectedError {
			require.Error(t, err)
		} else {
			require.Nil(t, err)
		}
		require.Equal(t, test.expectedAction, action)
	}
}

func TestSave(t *testing.T) {
	tests := []struct {
		inputActions    []*EncryptedAction
		expectedData    string
		mockAtomicWrite func(string, []byte, os.FileMode) error
		mockJsonMarshal func(any) ([]byte, error)
		shouldPanic     bool
	}{
		{
			inputActions: []*EncryptedAction{
				{
					Action: Action{
						Kind:         "mail",
						ProcessAfter: 20,
						Comment:      "test",
						Data:         "encrypted",
					},
					UUID:      "test",
					Processed: 1,
				},
			},
			mockAtomicWrite: func(string, []byte, os.FileMode) error { return fmt.Errorf("mockAtomicWrite error") },
			shouldPanic:     true,
		},
		{
			inputActions:    []*EncryptedAction{},
			mockJsonMarshal: func(any) ([]byte, error) { return nil, fmt.Errorf("mockJsonMarshal error") },
			shouldPanic:     true,
		},
		{
			inputActions: []*EncryptedAction{},
			mockAtomicWrite: func(string, []byte, os.FileMode) error {
				return fmt.Errorf("mockAtomicWrite write error")
			},
			shouldPanic: true,
		},
		{
			inputActions: []*EncryptedAction{
				{
					Action: Action{
						Kind:         "mail",
						ProcessAfter: 20,
						Comment:      "test",
						Data:         "encrypted",
					},
					UUID:      "test",
					Processed: 1,
				},
				{
					Action: Action{
						Kind:         "mail",
						ProcessAfter: 20,
						Comment:      "test",
						Data:         "encrypted2",
					},
					UUID:      "test2",
					Processed: 0,
				},
			},
			expectedData: `{"last_seen":"2025-03-26T14:55:40.119447+01:00","actions":[{"kind":"mail","process_after":20,"min_interval":0,"comment":"test","data":"encrypted","uuid":"test","processed":1,"last_run":"0001-01-01T00:00:00Z","encryption":{"kind":"","vault_url":""}},{"kind":"mail","process_after":20,"min_interval":0,"comment":"test","data":"encrypted2","uuid":"test2","processed":0,"last_run":"0001-01-01T00:00:00Z","encryption":{"kind":"","vault_url":""}}]}`,
		},
	}
	oldAtomicWrite := atomicWrite
	oldLogFatalf := logFatalf
	logFatalf = func(format string, args ...any) { panic(fmt.Sprintf(format, args...)) }
	defer func() {
		atomicWrite = oldAtomicWrite
		jsonMarshal = json.Marshal
		logFatalf = oldLogFatalf
	}()
	for _, test := range tests {
		atomicWrite = oldAtomicWrite
		if test.mockAtomicWrite != nil {
			atomicWrite = test.mockAtomicWrite
		}

		jsonMarshal = json.Marshal
		if test.mockJsonMarshal != nil {
			jsonMarshal = test.mockJsonMarshal
		}

		os.Remove("test_state.json")
		defer os.Remove("test_state.json")

		mockTime, err := time.Parse("2006-01-02T15:04:05.999999-07:00", "2025-03-26T14:55:40.119447+01:00")
		require.Nil(t, err)

		s := &State{
			data: &data{
				LastSeen: mockTime,
			},
			savePath: "test_state.json",
		}
		s.data.Actions = test.inputActions

		if test.shouldPanic {
			require.Panics(t, s.save)
		} else {
			s.save()
			data, err := os.ReadFile("test_state.json")
			require.Nil(t, err)
			require.Equal(t, test.expectedData, string(data))
		}
	}
}

func TestAtomicWriteUsesRestrictivePermissions(t *testing.T) {
	path := "test_perms_state.json"
	os.Remove(path)
	defer os.Remove(path)

	require.NoError(t, atomicWrite(path, []byte("{}"), 0600))

	info, err := os.Stat(path)
	require.NoError(t, err)
	require.Equal(t, os.FileMode(0600), info.Mode().Perm())

	// Open failure (missing directory) must surface as an error.
	require.Error(t, atomicWrite("nonexistent-dir/state.json", []byte("{}"), 0600))
}

func TestNewTightensExistingFilePermissions(t *testing.T) {
	path := "test_perms_new_state.json"
	os.Remove(path)
	defer os.Remove(path)

	// World-readable file left by an older version.
	require.NoError(t, os.WriteFile(path, []byte(`{"last_seen":"2025-03-26T14:55:40.119447+01:00","actions":[]}`), 0644))

	_, err := New(&Options{SavePath: path})
	require.NoError(t, err)

	info, err := os.Stat(path)
	require.NoError(t, err)
	require.Equal(t, os.FileMode(0600), info.Mode().Perm())
}

func TestNewChmodFailureIsNotFatal(t *testing.T) {
	path := "test_chmod_state.json"
	os.Remove(path)
	defer os.Remove(path)

	require.NoError(t, os.WriteFile(path, []byte(`{"last_seen":"2025-03-26T14:55:40.119447+01:00","actions":[]}`), 0644))

	oldOsChmod := osChmod
	defer func() { osChmod = oldOsChmod }()
	osChmod = func(string, os.FileMode) error { return fmt.Errorf("mockOsChmod error") }

	_, err := New(&Options{SavePath: path})
	require.NoError(t, err)
}
