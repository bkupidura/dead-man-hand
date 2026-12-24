package vault

import (
	"encoding/json"
	"fmt"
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

func TestSecretValidate(t *testing.T) {
	tests := []struct {
		inputSecret   *Secret
		expectedError error
	}{
		{
			inputSecret:   &Secret{ProcessAfter: 10},
			expectedError: fmt.Errorf("key is required"),
		},
		{
			inputSecret:   &Secret{Key: "test"},
			expectedError: fmt.Errorf("process_after should be greater than 0"),
		},
		{
			inputSecret:   &Secret{Key: "test", ProcessAfter: -1},
			expectedError: fmt.Errorf("process_after should be greater than 0"),
		},
		{
			inputSecret: &Secret{Key: "test", ProcessAfter: 10},
		},
	}
	for _, test := range tests {
		err := test.inputSecret.Validate()
		require.Equal(t, test.expectedError, err)
	}
}

func TestNew(t *testing.T) {
	vaultFile := "test_vault.json"
	tests := []struct {
		inputOptions          *Options
		expectedVault         func() VaultInterface
		expectedErrorContains string
		mockCryptNewAge       func(string) (crypt.AgeInterface, error)
		vaultPathFunc         func()
	}{
		{
			inputOptions: &Options{
				SavePath:          vaultFile,
				Key:               "AGE-SECRET-KEY-PQ-1TLVW9YR4P9PDN56CF3S6DS74GVSHP8972J5LD2SGTRCD2K8VYWDSN5GZC7",
				SecretProcessUnit: time.Hour,
			},
			expectedVault: func() VaultInterface {
				return &Vault{
					data:              map[string]*VaultData{},
					key:               "AGE-SECRET-KEY-PQ-1TLVW9YR4P9PDN56CF3S6DS74GVSHP8972J5LD2SGTRCD2K8VYWDSN5GZC7",
					savePath:          vaultFile,
					secretProcessUnit: time.Hour,
				}
			},
			vaultPathFunc: func() {},
		},
		{
			inputOptions: &Options{
				SavePath:          vaultFile,
				Key:               "AGE-SECRET-KEY-PQ-1TLVW9YR4P9PDN56CF3S6DS74GVSHP8972J5LD2SGTRCD2K8VYWDSN5GZC7",
				SecretProcessUnit: time.Millisecond,
			},
			expectedVault: func() VaultInterface {
				return nil
			},
			expectedErrorContains: "SecretProcessUnit must be bigger than second",
			vaultPathFunc:         func() {},
		},
		{
			inputOptions: &Options{
				SavePath:          vaultFile,
				Key:               "AGE-SECRET-KEY-PQ-1TLVW9YR4P9PDN56CF3S6DS74GVSHP8972J5LD2SGTRCD2K8VYWDSN5GZC7",
				SecretProcessUnit: time.Second,
			},
			expectedVault: func() VaultInterface {
				return nil
			},
			vaultPathFunc: func() {
				f, err := os.Create(vaultFile)
				require.Nil(t, err)
				defer f.Close()
				_, err = f.WriteString(`{"broken json`)
				require.Nil(t, err)
			},
			expectedErrorContains: "unexpected EOF",
		},
		{
			inputOptions: &Options{
				SavePath:          vaultFile,
				Key:               "AGE-SECRET-KEY-PQ-1TLVW9YR4P9PDN56CF3S6DS74GVSHP8972J5LD2SGTRCD2K8VYWDSN5GZC7",
				SecretProcessUnit: time.Hour,
			},
			expectedVault:         func() VaultInterface { return nil },
			expectedErrorContains: "mockCryptNewAge error",
			mockCryptNewAge: func(string) (crypt.AgeInterface, error) {
				return nil, fmt.Errorf("mockCryptNewAge error")
			},
			vaultPathFunc: func() {
				f, err := os.Create(vaultFile)
				require.Nil(t, err)
				defer f.Close()
				_, err = f.WriteString(`{"testClientUUID":{"last_seen":"2025-03-26T14:55:40.119447+01:00","secrets":{}}}`)
				require.Nil(t, err)
			},
		},
		{
			inputOptions: &Options{
				SavePath:          vaultFile,
				Key:               "AGE-SECRET-KEY-PQ-1TLVW9YR4P9PDN56CF3S6DS74GVSHP8972J5LD2SGTRCD2K8VYWDSN5GZC7",
				SecretProcessUnit: time.Hour,
			},
			expectedVault: func() VaultInterface {
				mockTime, err := time.Parse("2006-01-02T15:04:05.999999-07:00", "2025-03-26T14:55:40.119447+01:00")
				require.Nil(t, err)
				return &Vault{
					data: map[string]*VaultData{
						"testClientUUID": {
							LastSeen: mockTime,
							Secrets: map[string]*Secret{
								"testSecret1": {
									Key:          "test",
									ProcessAfter: 10,
								},
								"testSecret2": {
									Key:          "test2",
									ProcessAfter: 10,
								},
							},
						},
						"testClientUUID2": {
							LastSeen: mockTime,
							Secrets: map[string]*Secret{
								"testSecret3": {
									Key:          "test",
									ProcessAfter: 10,
								},
							},
						},
					},
					key:               "AGE-SECRET-KEY-PQ-1TLVW9YR4P9PDN56CF3S6DS74GVSHP8972J5LD2SGTRCD2K8VYWDSN5GZC7",
					savePath:          vaultFile,
					secretProcessUnit: time.Hour,
				}
			},
			mockCryptNewAge: func(string) (crypt.AgeInterface, error) {
				c := &mockCrypt{}
				c.On("Decrypt", "test").Return("decrypted-test", nil)
				c.On("Decrypt", "test2").Return("decrypted-test2", nil)
				return c, nil
			},
			vaultPathFunc: func() {
				f, err := os.Create(vaultFile)
				require.Nil(t, err)
				defer f.Close()
				_, err = f.WriteString(`{"testClientUUID":{"last_seen":"2025-03-26T14:55:40.119447+01:00","secrets":{"testSecret1":{"key":"test","process_after":10},"testSecret2":{"key":"test2","process_after":10}}},"testClientUUID2":{"last_seen":"2025-03-26T14:55:40.119447+01:00","secrets":{"testSecret3":{"key":"test","process_after":10}}}}`)
				require.Nil(t, err)
			},
		},
		{
			inputOptions: &Options{
				SavePath:          vaultFile,
				Key:               "AGE-SECRET-KEY-PQ-1TLVW9YR4P9PDN56CF3S6DS74GVSHP8972J5LD2SGTRCD2K8VYWDSN5GZC7",
				SecretProcessUnit: time.Hour,
			},
			expectedVault:         func() VaultInterface { return nil },
			expectedErrorContains: "vault.json contains a nil client entry for testClientUUID",
			vaultPathFunc: func() {
				f, err := os.Create(vaultFile)
				require.Nil(t, err)
				defer f.Close()
				_, err = f.WriteString(`{"testClientUUID":null}`)
				require.Nil(t, err)
			},
		},
		{
			inputOptions: &Options{
				SavePath:          vaultFile,
				Key:               "AGE-SECRET-KEY-PQ-1TLVW9YR4P9PDN56CF3S6DS74GVSHP8972J5LD2SGTRCD2K8VYWDSN5GZC7",
				SecretProcessUnit: time.Hour,
			},
			expectedVault:         func() VaultInterface { return nil },
			expectedErrorContains: "vault.json contains a nil secrets map for client testClientUUID",
			vaultPathFunc: func() {
				f, err := os.Create(vaultFile)
				require.Nil(t, err)
				defer f.Close()
				_, err = f.WriteString(`{"testClientUUID":{"last_seen":"2025-03-26T14:55:40.119447+01:00","secrets":null}}`)
				require.Nil(t, err)
			},
		},
		{
			inputOptions: &Options{
				SavePath:          vaultFile,
				Key:               "AGE-SECRET-KEY-PQ-1TLVW9YR4P9PDN56CF3S6DS74GVSHP8972J5LD2SGTRCD2K8VYWDSN5GZC7",
				SecretProcessUnit: time.Hour,
			},
			expectedVault:         func() VaultInterface { return nil },
			expectedErrorContains: "client testClientUUID has last_seen 2099-01-01 00:00:00 +0000 UTC in the future",
			vaultPathFunc: func() {
				f, err := os.Create(vaultFile)
				require.Nil(t, err)
				defer f.Close()
				_, err = f.WriteString(`{"testClientUUID":{"last_seen":"2099-01-01T00:00:00Z","secrets":{}}}`)
				require.Nil(t, err)
			},
		},
		{
			inputOptions: &Options{
				SavePath:          vaultFile,
				Key:               "AGE-SECRET-KEY-PQ-1TLVW9YR4P9PDN56CF3S6DS74GVSHP8972J5LD2SGTRCD2K8VYWDSN5GZC7",
				SecretProcessUnit: time.Hour,
			},
			expectedVault:         func() VaultInterface { return nil },
			expectedErrorContains: "vault.json contains a nil secret testClientUUID/testSecret1",
			vaultPathFunc: func() {
				f, err := os.Create(vaultFile)
				require.Nil(t, err)
				defer f.Close()
				_, err = f.WriteString(`{"testClientUUID":{"last_seen":"2025-03-26T14:55:40.119447+01:00","secrets":{"testSecret1":null}}}`)
				require.Nil(t, err)
			},
		},
		{
			inputOptions: &Options{
				SavePath:          vaultFile,
				Key:               "AGE-SECRET-KEY-PQ-1TLVW9YR4P9PDN56CF3S6DS74GVSHP8972J5LD2SGTRCD2K8VYWDSN5GZC7",
				SecretProcessUnit: time.Hour,
			},
			expectedVault:         func() VaultInterface { return nil },
			expectedErrorContains: "secret testClientUUID/testSecret1 failed validation: key is required",
			vaultPathFunc: func() {
				f, err := os.Create(vaultFile)
				require.Nil(t, err)
				defer f.Close()
				_, err = f.WriteString(`{"testClientUUID":{"last_seen":"2025-03-26T14:55:40.119447+01:00","secrets":{"testSecret1":{"key":"","process_after":10}}}}`)
				require.Nil(t, err)
			},
		},
		{
			inputOptions: &Options{
				SavePath:          vaultFile,
				Key:               "AGE-SECRET-KEY-PQ-1TLVW9YR4P9PDN56CF3S6DS74GVSHP8972J5LD2SGTRCD2K8VYWDSN5GZC7",
				SecretProcessUnit: time.Hour,
			},
			expectedVault:         func() VaultInterface { return nil },
			expectedErrorContains: "secret testClientUUID/testSecret1 failed validation: process_after should be greater than 0",
			vaultPathFunc: func() {
				f, err := os.Create(vaultFile)
				require.Nil(t, err)
				defer f.Close()
				_, err = f.WriteString(`{"testClientUUID":{"last_seen":"2025-03-26T14:55:40.119447+01:00","secrets":{"testSecret1":{"key":"test","process_after":0}}}}`)
				require.Nil(t, err)
			},
		},
		{
			inputOptions: &Options{
				SavePath:          vaultFile,
				Key:               "AGE-SECRET-KEY-PQ-1TLVW9YR4P9PDN56CF3S6DS74GVSHP8972J5LD2SGTRCD2K8VYWDSN5GZC7",
				SecretProcessUnit: time.Hour,
			},
			expectedVault:         func() VaultInterface { return nil },
			expectedErrorContains: "secret testClientUUID/testSecret1 cannot be decrypted with the configured key",
			mockCryptNewAge: func(string) (crypt.AgeInterface, error) {
				c := &mockCrypt{}
				c.On("Decrypt", "test").Return("", fmt.Errorf("mockCryptNewAge decrypt error"))
				return c, nil
			},
			vaultPathFunc: func() {
				f, err := os.Create(vaultFile)
				require.Nil(t, err)
				defer f.Close()
				_, err = f.WriteString(`{"testClientUUID":{"last_seen":"2025-03-26T14:55:40.119447+01:00","secrets":{"testSecret1":{"key":"test","process_after":10}}}}`)
				require.Nil(t, err)
			},
		},
		{
			inputOptions: &Options{
				Key:               "AGE-SECRET-KEY-PQ-1TLVW9YR4P9PDN56CF3S6DS74GVSHP8972J5LD2SGTRCD2K8VYWDSN5GZC7",
				SavePath:          "test_blocker_vault/vault.json",
				SecretProcessUnit: time.Second,
			},
			expectedVault:         func() VaultInterface { return nil },
			expectedErrorContains: "unable to open vault file",
			vaultPathFunc: func() {
				require.NoError(t, os.WriteFile("test_blocker_vault", []byte("x"), 0600))
			},
		},
	}
	for _, test := range tests {
		os.Remove(vaultFile)
		test.vaultPathFunc()
		defer os.Remove(vaultFile)
		defer os.Remove("test_blocker_vault")

		cryptNewAge = crypt.NewAge
		if test.mockCryptNewAge != nil {
			cryptNewAge = test.mockCryptNewAge
			defer func() {
				cryptNewAge = crypt.NewAge
			}()
		}

		v, err := New(test.inputOptions)
		if test.expectedErrorContains == "" {
			require.NoError(t, err)
		} else {
			require.ErrorContains(t, err, test.expectedErrorContains)
		}
		require.Equal(t, test.expectedVault(), v)
	}
}

func TestUpdateLastSeen(t *testing.T) {
	vaultFile := "test_vault.json"
	os.Remove(vaultFile)
	defer os.Remove(vaultFile)
	mockTime, err := time.Parse("2006-01-02T15:04:05.999999-07:00", "2025-03-26T14:55:40.119447+01:00")
	require.Nil(t, err)

	v := &Vault{
		data: map[string]*VaultData{
			"testClientUUID": {
				LastSeen: mockTime,
				Secrets:  map[string]*Secret{},
			},
		},
		savePath: vaultFile,
	}

	for _, clientUUID := range []string{"testClientUUID", "newClientUUID"} {
		v.UpdateLastSeen(clientUUID)

		vaultData, ok := v.data[clientUUID]
		require.True(t, ok, "expected key %s to exist in the map", clientUUID)

		require.GreaterOrEqual(t, float64(1), time.Since(vaultData.LastSeen).Seconds())
	}

}

func TestGetSecret(t *testing.T) {
	tests := []struct {
		inputVault      func() *Vault
		inputClientUUID string
		inputSecretUUID string
		expectedSecret  *Secret
		mockCryptNewAge func(string) (crypt.AgeInterface, error)
		expectedError   error
	}{
		{
			inputVault: func() *Vault {
				v := &Vault{
					data: map[string]*VaultData{
						"testClientUUID": {
							LastSeen: time.Now(),
							Secrets: map[string]*Secret{
								"testSecretUUID": {
									Key:          "YWdlLWVuY3J5cHRpb24ub3JnL3YxCi0+IG1sa2VtNzY4eDI1NTE5IHlrdXYxNHc1RFRoQlNKTUxiUE1WL05XQ2RQcHdKVnkxV01ENnRYVEJyNmszOXFnNGFFVXBxbjdEVzFkVGlUcHpOUitWbUlKOEc4M1VsYUxoQkxmcGZnUkVIdExtTkpJaUlBV2F4eENBLzdvQXBrbGN3eWlPaURPdWpROHZucVNBQldEUEpuaDByWEdMWkpvUXhid09UWU5zUCs4angxaVRjaHFBUnM5OSt3K2oxY21XN3p1M09WS25yQ1N4RU02Zi94eldHcUxqRks5c0ZiNkQ4ZzdmL0xmdXIyRmtRZmZDVFFCMmJLK01FRHhhK2gwN0Z6Z0gyK1l3cnZPbmdLdjE0SzcwaEI4byt3WlJ4anU2akhYMUFIN0dQWnp2Rlh1QUd3amgyRXJndWRhcERpdk1WUko1NFNPZS9iekhobVg3dEdwTWM2MHNibmFLREN5NmIxRXlWT0VqNmVkbnFWd0Y5ZEZCaGwrSkc2R1ZYbmZCSUdVbFEvdTJpRFZINGhwbGtMNzNpZTJzcmQwVEtDSWJqOHgyYlpkMnhCTk5vNW04dk9NaFdvdGYyVVc5RWhLdmNDRE5zdHdSTVA1RjM3Y2NJRWNVa3FCWk56SW5rb0RYdVIvV0I4MHg2d1R0N3p3OHQvMzJ0ZTNuZEdtRkdrY21oQUFURFczRjRmeVpmeWd0OTFUTVE1bmpxeXN2TDRLUEEraHNNd25rRFpMRGFmbXFMaHNGbG4vb1JkSi9LbE5LVjhkbDJ2UWdvYkJkbTJoNEU4ZnBBVDlUZ3hqUW54T1I1bDRBQ0RtK013MEpWczBUWDNUbHlMRGhubnhBYWJMQXM0SnFnemhqQ01nOHhCd2FobHVCUkFkSW5PVEM4VlVkS1dJY1N3bElDOStFbVNvd216bmxDeDc4SWxZa2tWNk9xRk9Qc0djNmtOQXlCdVVzWkQ0cTBLaXh4Rmd0a3B6eWFjNm5pQWF5cFdVODAweVowZVA4bnVEMHQrNlJ0YjRjcVVaRzRGdmVubjB0VHdUYW5zZVd5MWVPM0Nla3p1dTJ6amh1V3RSVjdOc1BSeGkvTVczZFl4dVRKVUF6bFpyRGVhVE1LWXhrQzRWSUtKS05UUWJwdzEvTnEvRDAzMHNDMEU0VkpIOHg0V1VuMXJ5VVdsK2dPZTRISjlkTWhxN0FJbHZvcVV1NXpPZVlGRUZHdTNCUm8wNWJvdDluK0o2U0h4TmlvSzd2WUQ2QXgzL25MV1B0eVdPN3ZVeEE0eW5tTHliUENhNG9vWDljK2ZLMjcydHREeWdaYkxJYTFOUnI4djNMRGNCSjVXVkpPVjlPSzUvUVhnaWVteWxOSmZzRC90VHdyWmZSZ3dxWjkwUHVoSWhlNEw4N2NvdEV2dlRpanJKU2FTcnJyWWJUT295YzhCc2JvbTkxbjlSbmdnY0k2UWRHWk1Xb2E3cEdJNUxZa2lua3krcmlsdWN6YmRFYU1sVE94WTZXNU9CeitvVHUyNE1MbytQUDlIUXdZWGtqcXVYSkNSbDBnR3ZpRXRESU93STgvQTNweThkYkY0SWV0U2ZLaDJxVlFpa2RtUzJUMElkVE9hWi8yckZEKzBzMG1vV2lUODJ0T0VhWlNTcUNVVWd5TmRmNzVSSW12aFJYa0V5T2xFdy9EQ3JWVnM1WEorU0E4a3UySS9XL2d3YXc3aHlkVlFIc1ovWWozd2VYd2V0ZGtsTnhNcEpKdHJqNllobXE5WlFvK2kwelpDbzczb1JmN0haa0Q5Q3NwL2JuaW81UDRjb29Va0FIT2wwbVpERFRsVENsWllvRlUwUmI0NDFCS2hRU28xMTZvTEhGZWFxbjFMcDlXZ1FSRG5VTjBQWWFrdkl6RUJXSXZVQ2Z5M0lsMzFYY0pNMWxUWXRtQVVOSnBpcVJOMEpEY1d4OEhKV3Q0a2xydDhBSjY2REh5akc4c0lUVnUvRlJCUVY2b29XbjRqM2ZPS25QMFQ4VmYyakVEUQpERDgxc2kwZ0dMb1Btencya3hpZ0xyYVJYVlQ4M05hVnNnaWVCNGtDUU9vCi0tLSBYdWJDc0dsVFlrY1JBUHJYYUVqWU0xUVZOODR2MlpRKzBmaWlGQnZWcWhnCns6I6U4L2Bjp0D8kLqZfCx1TGf7rzR5KAvnt+aVJtivGJd+ag==",
									ProcessAfter: 10,
								},
							},
						},
						"testClientUUID2": {
							LastSeen: time.Now(),
							Secrets: map[string]*Secret{
								"testSecretUUID2": {
									Key:          "YWdlLWVuY3J5cHRpb24ub3JnL3YxCi0+IG1sa2VtNzY4eDI1NTE5IG9HSFh2NkpYWHBmb1hvdVR1MDdnZ3hmeW5XdGZBN3ZLUmJPRmEvNWtNZDZobHhxekk2a3B1NVQzSTdzVU5PNkJUV0Q0ekJTR1hNN1pLa1lTZzBHRHFtL3BRdHJrelVhZlFOcTk3eXd4Vi8yMFNTcVg0N2I3d2FKQ3E4VkFxd3huWWpadGx6L3o0c3kvelZMbm9zdDJmYWN1dmFuWVh2Y1R5c0lpaWtyOUt5N1grQmJraEtFd1kzVEVyc2VRUFZ3cTI4Vm1mL09hVVZ0OHR3VW9pbUIrOE1JejY5N1V6WXlGT253NlVvb3NleE8wRE9PbklNZFZwLzBxN09lMTFBZks0N2pZVGlVbUN3VTBVYmxONENneHBHZDYwYlJwQ1dGSjFZV21CUmprdWUzbk1yd3lMTlRFNlJzL01qLy9mSHJMaDlvYmVrOGdCa2p4Y1VXa3hCZnVvNDcwZ2FnVmtuRFZzTXFTOXpaa3I4N05WT1VTdnY3a1pBaWUvMXhUZFVKcVZmMjh0aVJ0L0FpN0dSVmNaeWtvTzMxL1NDQ3Byb3dMYmcvNGpZZ254RmVxeFpIYncyYXYrb202WXZQSFVJQkNiRDZsdzlERmhuQnBEbUtPTkI5aE5CS3BmeUd3SmxxamJZT1N3M3JOdkFwY1lyMzdjaElDTXJ4aDJpNCs3bGZ0eDlzSkRlUXZhOGtSaEY3UThuZEY3engzYjVyL0hYbDM3cWtBZGwvWGV3ZCtQTWhQcm1BRVZDaVozVkRRbVRLWGRoeUU5TC9wNXdpOEtEUjQxWFFGdzJvd0h5dG9PcHVzT0FjdElPNWxIcisxdUg1T1lBK1dLM1E3K0dPTHJQSjViZ2dqZi9JOVVGY2RscU5jSHg3cG5TKzJhazJxTklaZTRxdkRzYnpBWVUxYld6Q3IvWXkvWmdEeU9CNlVPU0FYM1llZk9uZXJVWDBjaG54MzdLdVJ1ZUNSWXBPRHRYUFJRaThsdGVvdUNYT21HQWhnNVBZNkdkTjYzUjJTUmJnWTFhSzY0U3gxUWJEVTJ6TlpXaU5ETUU0VWZHNlFMVzd6NTFIM3Z6QUlPUVZXVW9MRmJNbWhUeDlNbUFOWXJXZm9jdDJWQ1dDVzR0WVNBb2NNT1RyVFhWNElwNEpkMVlsT0N4NXBXQUxWSGNmQ0I2OHZTWGN2WXZkeUNoMnMyaDlIdnhkM1gyWEdZaHZ4Q0xDVmx6MkcwaDdwT0ZLNVJTcHhrbWhBdldqMWVOVXdQTTZ0WXhJZmc2bS9FdTdpME9hMjVCY1BDMjVrMjJ2WGE3UjNPYXppb0srVWlYNTRmWVcyWDh6ZmFIMHlGbWVZNTloUDBGakw3bzNzOFdxRnliQTQ2WVh0UmxXdEc1TEE2VnE0Yk1wQlpheEg1Ykdkb2dsYStWb0FUMG5LeCtzVW5wZi9HU2ZkY0ZQeFlLWHB2R0RydEZuUm5hK1dGMjg5eldiV2orb25Pa1RsMldGZG95cEZrTG51aVlpOFJvdU9odTl3dXJvcEFWZmNiWDhhQm5Yc1JPL0F1dUZQdHduaG1Pc0NLbnVYTEUyWFgwZ2x5Nk5VZzM5M1ZDOUo1ckJBWkZVOEtVbXpXeVNhdk44enNWU25UY25aVDJKMWRSZVl5MjN1TjQvTlVYd1Bscm5YUCtQcUNlVmNRcUM0bEhjVENBTFppVW81dUROeGFVMjNXK3pGRWltNkZCNlNiVE9qckxVNWkyUmNzZkhlRUV1N1g4d0o3ZHFYTlY1Wjhod3NnUWdwL2hTOVpkb2Q1U0JjQ0xSQjFpZHhOZU1BdFEzcXkzNnVBL3l3ZFlLdFJFZjJzTDZPbVp2b08yenI4b0dXL3BnaGRPMWJhQXFYWSsyWk1MeXVZUVN1NEx2cnUyM1NrUUF1ZVVDK2UwUE9wenQ4MTJ1MEJpbHR0TjFUVGVIOUYzUDhUSDNYbDRmQ2VyM1hKMHg4b1BUQll5ZTNHandtSDhmZVMxVjZDdwpMT0hFTEhLekRwbjJ4WGVVYUZ5ZGdhdzl0c2J3WURVYzJ0RnBlU2JmOFFrCi0tLSBpcGU5SFpXcjNlZk54aHQyclZ6ajZXczlqUUxnR0o0R25BQ3FGWE5MenRjCljdPaFauFYwvtlkx0Jgac6xAXvCvCBmSeremWtIz+XiLDn7Mpw=",
									ProcessAfter: 10,
								},
							},
						},
					},
					key:               "AGE-SECRET-KEY-PQ-190A4FX5QWG7EZ8RNHL3VHC4V3KEYEEAUDHAZ5G63E27QMPCECCYSTSVX9M",
					secretProcessUnit: time.Hour,
				}
				return v
			},
			inputClientUUID: "testClientUUID3",
			inputSecretUUID: "testSecretUUID",
			expectedError:   fmt.Errorf("secret testClientUUID3/testSecretUUID is missing"),
		},
		{
			inputVault: func() *Vault {
				v := &Vault{
					data: map[string]*VaultData{
						"testClientUUID": {
							LastSeen: time.Now(),
							Secrets: map[string]*Secret{
								"testSecretUUID": {
									Key:          "YWdlLWVuY3J5cHRpb24ub3JnL3YxCi0+IG1sa2VtNzY4eDI1NTE5IHlrdXYxNHc1RFRoQlNKTUxiUE1WL05XQ2RQcHdKVnkxV01ENnRYVEJyNmszOXFnNGFFVXBxbjdEVzFkVGlUcHpOUitWbUlKOEc4M1VsYUxoQkxmcGZnUkVIdExtTkpJaUlBV2F4eENBLzdvQXBrbGN3eWlPaURPdWpROHZucVNBQldEUEpuaDByWEdMWkpvUXhid09UWU5zUCs4angxaVRjaHFBUnM5OSt3K2oxY21XN3p1M09WS25yQ1N4RU02Zi94eldHcUxqRks5c0ZiNkQ4ZzdmL0xmdXIyRmtRZmZDVFFCMmJLK01FRHhhK2gwN0Z6Z0gyK1l3cnZPbmdLdjE0SzcwaEI4byt3WlJ4anU2akhYMUFIN0dQWnp2Rlh1QUd3amgyRXJndWRhcERpdk1WUko1NFNPZS9iekhobVg3dEdwTWM2MHNibmFLREN5NmIxRXlWT0VqNmVkbnFWd0Y5ZEZCaGwrSkc2R1ZYbmZCSUdVbFEvdTJpRFZINGhwbGtMNzNpZTJzcmQwVEtDSWJqOHgyYlpkMnhCTk5vNW04dk9NaFdvdGYyVVc5RWhLdmNDRE5zdHdSTVA1RjM3Y2NJRWNVa3FCWk56SW5rb0RYdVIvV0I4MHg2d1R0N3p3OHQvMzJ0ZTNuZEdtRkdrY21oQUFURFczRjRmeVpmeWd0OTFUTVE1bmpxeXN2TDRLUEEraHNNd25rRFpMRGFmbXFMaHNGbG4vb1JkSi9LbE5LVjhkbDJ2UWdvYkJkbTJoNEU4ZnBBVDlUZ3hqUW54T1I1bDRBQ0RtK013MEpWczBUWDNUbHlMRGhubnhBYWJMQXM0SnFnemhqQ01nOHhCd2FobHVCUkFkSW5PVEM4VlVkS1dJY1N3bElDOStFbVNvd216bmxDeDc4SWxZa2tWNk9xRk9Qc0djNmtOQXlCdVVzWkQ0cTBLaXh4Rmd0a3B6eWFjNm5pQWF5cFdVODAweVowZVA4bnVEMHQrNlJ0YjRjcVVaRzRGdmVubjB0VHdUYW5zZVd5MWVPM0Nla3p1dTJ6amh1V3RSVjdOc1BSeGkvTVczZFl4dVRKVUF6bFpyRGVhVE1LWXhrQzRWSUtKS05UUWJwdzEvTnEvRDAzMHNDMEU0VkpIOHg0V1VuMXJ5VVdsK2dPZTRISjlkTWhxN0FJbHZvcVV1NXpPZVlGRUZHdTNCUm8wNWJvdDluK0o2U0h4TmlvSzd2WUQ2QXgzL25MV1B0eVdPN3ZVeEE0eW5tTHliUENhNG9vWDljK2ZLMjcydHREeWdaYkxJYTFOUnI4djNMRGNCSjVXVkpPVjlPSzUvUVhnaWVteWxOSmZzRC90VHdyWmZSZ3dxWjkwUHVoSWhlNEw4N2NvdEV2dlRpanJKU2FTcnJyWWJUT295YzhCc2JvbTkxbjlSbmdnY0k2UWRHWk1Xb2E3cEdJNUxZa2lua3krcmlsdWN6YmRFYU1sVE94WTZXNU9CeitvVHUyNE1MbytQUDlIUXdZWGtqcXVYSkNSbDBnR3ZpRXRESU93STgvQTNweThkYkY0SWV0U2ZLaDJxVlFpa2RtUzJUMElkVE9hWi8yckZEKzBzMG1vV2lUODJ0T0VhWlNTcUNVVWd5TmRmNzVSSW12aFJYa0V5T2xFdy9EQ3JWVnM1WEorU0E4a3UySS9XL2d3YXc3aHlkVlFIc1ovWWozd2VYd2V0ZGtsTnhNcEpKdHJqNllobXE5WlFvK2kwelpDbzczb1JmN0haa0Q5Q3NwL2JuaW81UDRjb29Va0FIT2wwbVpERFRsVENsWllvRlUwUmI0NDFCS2hRU28xMTZvTEhGZWFxbjFMcDlXZ1FSRG5VTjBQWWFrdkl6RUJXSXZVQ2Z5M0lsMzFYY0pNMWxUWXRtQVVOSnBpcVJOMEpEY1d4OEhKV3Q0a2xydDhBSjY2REh5akc4c0lUVnUvRlJCUVY2b29XbjRqM2ZPS25QMFQ4VmYyakVEUQpERDgxc2kwZ0dMb1Btencya3hpZ0xyYVJYVlQ4M05hVnNnaWVCNGtDUU9vCi0tLSBYdWJDc0dsVFlrY1JBUHJYYUVqWU0xUVZOODR2MlpRKzBmaWlGQnZWcWhnCns6I6U4L2Bjp0D8kLqZfCx1TGf7rzR5KAvnt+aVJtivGJd+ag==",
									ProcessAfter: 10,
								},
							},
						},
						"testClientUUID2": {
							LastSeen: time.Now(),
							Secrets: map[string]*Secret{
								"testSecretUUID2": {
									Key:          "YWdlLWVuY3J5cHRpb24ub3JnL3YxCi0+IG1sa2VtNzY4eDI1NTE5IG9HSFh2NkpYWHBmb1hvdVR1MDdnZ3hmeW5XdGZBN3ZLUmJPRmEvNWtNZDZobHhxekk2a3B1NVQzSTdzVU5PNkJUV0Q0ekJTR1hNN1pLa1lTZzBHRHFtL3BRdHJrelVhZlFOcTk3eXd4Vi8yMFNTcVg0N2I3d2FKQ3E4VkFxd3huWWpadGx6L3o0c3kvelZMbm9zdDJmYWN1dmFuWVh2Y1R5c0lpaWtyOUt5N1grQmJraEtFd1kzVEVyc2VRUFZ3cTI4Vm1mL09hVVZ0OHR3VW9pbUIrOE1JejY5N1V6WXlGT253NlVvb3NleE8wRE9PbklNZFZwLzBxN09lMTFBZks0N2pZVGlVbUN3VTBVYmxONENneHBHZDYwYlJwQ1dGSjFZV21CUmprdWUzbk1yd3lMTlRFNlJzL01qLy9mSHJMaDlvYmVrOGdCa2p4Y1VXa3hCZnVvNDcwZ2FnVmtuRFZzTXFTOXpaa3I4N05WT1VTdnY3a1pBaWUvMXhUZFVKcVZmMjh0aVJ0L0FpN0dSVmNaeWtvTzMxL1NDQ3Byb3dMYmcvNGpZZ254RmVxeFpIYncyYXYrb202WXZQSFVJQkNiRDZsdzlERmhuQnBEbUtPTkI5aE5CS3BmeUd3SmxxamJZT1N3M3JOdkFwY1lyMzdjaElDTXJ4aDJpNCs3bGZ0eDlzSkRlUXZhOGtSaEY3UThuZEY3engzYjVyL0hYbDM3cWtBZGwvWGV3ZCtQTWhQcm1BRVZDaVozVkRRbVRLWGRoeUU5TC9wNXdpOEtEUjQxWFFGdzJvd0h5dG9PcHVzT0FjdElPNWxIcisxdUg1T1lBK1dLM1E3K0dPTHJQSjViZ2dqZi9JOVVGY2RscU5jSHg3cG5TKzJhazJxTklaZTRxdkRzYnpBWVUxYld6Q3IvWXkvWmdEeU9CNlVPU0FYM1llZk9uZXJVWDBjaG54MzdLdVJ1ZUNSWXBPRHRYUFJRaThsdGVvdUNYT21HQWhnNVBZNkdkTjYzUjJTUmJnWTFhSzY0U3gxUWJEVTJ6TlpXaU5ETUU0VWZHNlFMVzd6NTFIM3Z6QUlPUVZXVW9MRmJNbWhUeDlNbUFOWXJXZm9jdDJWQ1dDVzR0WVNBb2NNT1RyVFhWNElwNEpkMVlsT0N4NXBXQUxWSGNmQ0I2OHZTWGN2WXZkeUNoMnMyaDlIdnhkM1gyWEdZaHZ4Q0xDVmx6MkcwaDdwT0ZLNVJTcHhrbWhBdldqMWVOVXdQTTZ0WXhJZmc2bS9FdTdpME9hMjVCY1BDMjVrMjJ2WGE3UjNPYXppb0srVWlYNTRmWVcyWDh6ZmFIMHlGbWVZNTloUDBGakw3bzNzOFdxRnliQTQ2WVh0UmxXdEc1TEE2VnE0Yk1wQlpheEg1Ykdkb2dsYStWb0FUMG5LeCtzVW5wZi9HU2ZkY0ZQeFlLWHB2R0RydEZuUm5hK1dGMjg5eldiV2orb25Pa1RsMldGZG95cEZrTG51aVlpOFJvdU9odTl3dXJvcEFWZmNiWDhhQm5Yc1JPL0F1dUZQdHduaG1Pc0NLbnVYTEUyWFgwZ2x5Nk5VZzM5M1ZDOUo1ckJBWkZVOEtVbXpXeVNhdk44enNWU25UY25aVDJKMWRSZVl5MjN1TjQvTlVYd1Bscm5YUCtQcUNlVmNRcUM0bEhjVENBTFppVW81dUROeGFVMjNXK3pGRWltNkZCNlNiVE9qckxVNWkyUmNzZkhlRUV1N1g4d0o3ZHFYTlY1Wjhod3NnUWdwL2hTOVpkb2Q1U0JjQ0xSQjFpZHhOZU1BdFEzcXkzNnVBL3l3ZFlLdFJFZjJzTDZPbVp2b08yenI4b0dXL3BnaGRPMWJhQXFYWSsyWk1MeXVZUVN1NEx2cnUyM1NrUUF1ZVVDK2UwUE9wenQ4MTJ1MEJpbHR0TjFUVGVIOUYzUDhUSDNYbDRmQ2VyM1hKMHg4b1BUQll5ZTNHandtSDhmZVMxVjZDdwpMT0hFTEhLekRwbjJ4WGVVYUZ5ZGdhdzl0c2J3WURVYzJ0RnBlU2JmOFFrCi0tLSBpcGU5SFpXcjNlZk54aHQyclZ6ajZXczlqUUxnR0o0R25BQ3FGWE5MenRjCljdPaFauFYwvtlkx0Jgac6xAXvCvCBmSeremWtIz+XiLDn7Mpw=",
									ProcessAfter: 10,
								},
							},
						},
					},
					key:               "AGE-SECRET-KEY-PQ-190A4FX5QWG7EZ8RNHL3VHC4V3KEYEEAUDHAZ5G63E27QMPCECCYSTSVX9M",
					secretProcessUnit: time.Hour,
				}
				return v
			},
			inputClientUUID: "testClientUUID",
			inputSecretUUID: "testSecretUUID3",
			expectedError:   fmt.Errorf("secret testClientUUID/testSecretUUID3 is missing"),
		},
		{
			inputVault: func() *Vault {
				v := &Vault{
					data: map[string]*VaultData{
						"testClientUUID": {
							LastSeen: time.Now(),
							Secrets: map[string]*Secret{
								"testSecretUUID": {
									Key:          "YWdlLWVuY3J5cHRpb24ub3JnL3YxCi0+IG1sa2VtNzY4eDI1NTE5IHlrdXYxNHc1RFRoQlNKTUxiUE1WL05XQ2RQcHdKVnkxV01ENnRYVEJyNmszOXFnNGFFVXBxbjdEVzFkVGlUcHpOUitWbUlKOEc4M1VsYUxoQkxmcGZnUkVIdExtTkpJaUlBV2F4eENBLzdvQXBrbGN3eWlPaURPdWpROHZucVNBQldEUEpuaDByWEdMWkpvUXhid09UWU5zUCs4angxaVRjaHFBUnM5OSt3K2oxY21XN3p1M09WS25yQ1N4RU02Zi94eldHcUxqRks5c0ZiNkQ4ZzdmL0xmdXIyRmtRZmZDVFFCMmJLK01FRHhhK2gwN0Z6Z0gyK1l3cnZPbmdLdjE0SzcwaEI4byt3WlJ4anU2akhYMUFIN0dQWnp2Rlh1QUd3amgyRXJndWRhcERpdk1WUko1NFNPZS9iekhobVg3dEdwTWM2MHNibmFLREN5NmIxRXlWT0VqNmVkbnFWd0Y5ZEZCaGwrSkc2R1ZYbmZCSUdVbFEvdTJpRFZINGhwbGtMNzNpZTJzcmQwVEtDSWJqOHgyYlpkMnhCTk5vNW04dk9NaFdvdGYyVVc5RWhLdmNDRE5zdHdSTVA1RjM3Y2NJRWNVa3FCWk56SW5rb0RYdVIvV0I4MHg2d1R0N3p3OHQvMzJ0ZTNuZEdtRkdrY21oQUFURFczRjRmeVpmeWd0OTFUTVE1bmpxeXN2TDRLUEEraHNNd25rRFpMRGFmbXFMaHNGbG4vb1JkSi9LbE5LVjhkbDJ2UWdvYkJkbTJoNEU4ZnBBVDlUZ3hqUW54T1I1bDRBQ0RtK013MEpWczBUWDNUbHlMRGhubnhBYWJMQXM0SnFnemhqQ01nOHhCd2FobHVCUkFkSW5PVEM4VlVkS1dJY1N3bElDOStFbVNvd216bmxDeDc4SWxZa2tWNk9xRk9Qc0djNmtOQXlCdVVzWkQ0cTBLaXh4Rmd0a3B6eWFjNm5pQWF5cFdVODAweVowZVA4bnVEMHQrNlJ0YjRjcVVaRzRGdmVubjB0VHdUYW5zZVd5MWVPM0Nla3p1dTJ6amh1V3RSVjdOc1BSeGkvTVczZFl4dVRKVUF6bFpyRGVhVE1LWXhrQzRWSUtKS05UUWJwdzEvTnEvRDAzMHNDMEU0VkpIOHg0V1VuMXJ5VVdsK2dPZTRISjlkTWhxN0FJbHZvcVV1NXpPZVlGRUZHdTNCUm8wNWJvdDluK0o2U0h4TmlvSzd2WUQ2QXgzL25MV1B0eVdPN3ZVeEE0eW5tTHliUENhNG9vWDljK2ZLMjcydHREeWdaYkxJYTFOUnI4djNMRGNCSjVXVkpPVjlPSzUvUVhnaWVteWxOSmZzRC90VHdyWmZSZ3dxWjkwUHVoSWhlNEw4N2NvdEV2dlRpanJKU2FTcnJyWWJUT295YzhCc2JvbTkxbjlSbmdnY0k2UWRHWk1Xb2E3cEdJNUxZa2lua3krcmlsdWN6YmRFYU1sVE94WTZXNU9CeitvVHUyNE1MbytQUDlIUXdZWGtqcXVYSkNSbDBnR3ZpRXRESU93STgvQTNweThkYkY0SWV0U2ZLaDJxVlFpa2RtUzJUMElkVE9hWi8yckZEKzBzMG1vV2lUODJ0T0VhWlNTcUNVVWd5TmRmNzVSSW12aFJYa0V5T2xFdy9EQ3JWVnM1WEorU0E4a3UySS9XL2d3YXc3aHlkVlFIc1ovWWozd2VYd2V0ZGtsTnhNcEpKdHJqNllobXE5WlFvK2kwelpDbzczb1JmN0haa0Q5Q3NwL2JuaW81UDRjb29Va0FIT2wwbVpERFRsVENsWllvRlUwUmI0NDFCS2hRU28xMTZvTEhGZWFxbjFMcDlXZ1FSRG5VTjBQWWFrdkl6RUJXSXZVQ2Z5M0lsMzFYY0pNMWxUWXRtQVVOSnBpcVJOMEpEY1d4OEhKV3Q0a2xydDhBSjY2REh5akc4c0lUVnUvRlJCUVY2b29XbjRqM2ZPS25QMFQ4VmYyakVEUQpERDgxc2kwZ0dMb1Btencya3hpZ0xyYVJYVlQ4M05hVnNnaWVCNGtDUU9vCi0tLSBYdWJDc0dsVFlrY1JBUHJYYUVqWU0xUVZOODR2MlpRKzBmaWlGQnZWcWhnCns6I6U4L2Bjp0D8kLqZfCx1TGf7rzR5KAvnt+aVJtivGJd+ag==",
									ProcessAfter: 10,
								},
							},
						},
						"testClientUUID2": {
							LastSeen: time.Now(),
							Secrets: map[string]*Secret{
								"testSecretUUID2": {
									Key:          "YWdlLWVuY3J5cHRpb24ub3JnL3YxCi0+IG1sa2VtNzY4eDI1NTE5IG9HSFh2NkpYWHBmb1hvdVR1MDdnZ3hmeW5XdGZBN3ZLUmJPRmEvNWtNZDZobHhxekk2a3B1NVQzSTdzVU5PNkJUV0Q0ekJTR1hNN1pLa1lTZzBHRHFtL3BRdHJrelVhZlFOcTk3eXd4Vi8yMFNTcVg0N2I3d2FKQ3E4VkFxd3huWWpadGx6L3o0c3kvelZMbm9zdDJmYWN1dmFuWVh2Y1R5c0lpaWtyOUt5N1grQmJraEtFd1kzVEVyc2VRUFZ3cTI4Vm1mL09hVVZ0OHR3VW9pbUIrOE1JejY5N1V6WXlGT253NlVvb3NleE8wRE9PbklNZFZwLzBxN09lMTFBZks0N2pZVGlVbUN3VTBVYmxONENneHBHZDYwYlJwQ1dGSjFZV21CUmprdWUzbk1yd3lMTlRFNlJzL01qLy9mSHJMaDlvYmVrOGdCa2p4Y1VXa3hCZnVvNDcwZ2FnVmtuRFZzTXFTOXpaa3I4N05WT1VTdnY3a1pBaWUvMXhUZFVKcVZmMjh0aVJ0L0FpN0dSVmNaeWtvTzMxL1NDQ3Byb3dMYmcvNGpZZ254RmVxeFpIYncyYXYrb202WXZQSFVJQkNiRDZsdzlERmhuQnBEbUtPTkI5aE5CS3BmeUd3SmxxamJZT1N3M3JOdkFwY1lyMzdjaElDTXJ4aDJpNCs3bGZ0eDlzSkRlUXZhOGtSaEY3UThuZEY3engzYjVyL0hYbDM3cWtBZGwvWGV3ZCtQTWhQcm1BRVZDaVozVkRRbVRLWGRoeUU5TC9wNXdpOEtEUjQxWFFGdzJvd0h5dG9PcHVzT0FjdElPNWxIcisxdUg1T1lBK1dLM1E3K0dPTHJQSjViZ2dqZi9JOVVGY2RscU5jSHg3cG5TKzJhazJxTklaZTRxdkRzYnpBWVUxYld6Q3IvWXkvWmdEeU9CNlVPU0FYM1llZk9uZXJVWDBjaG54MzdLdVJ1ZUNSWXBPRHRYUFJRaThsdGVvdUNYT21HQWhnNVBZNkdkTjYzUjJTUmJnWTFhSzY0U3gxUWJEVTJ6TlpXaU5ETUU0VWZHNlFMVzd6NTFIM3Z6QUlPUVZXVW9MRmJNbWhUeDlNbUFOWXJXZm9jdDJWQ1dDVzR0WVNBb2NNT1RyVFhWNElwNEpkMVlsT0N4NXBXQUxWSGNmQ0I2OHZTWGN2WXZkeUNoMnMyaDlIdnhkM1gyWEdZaHZ4Q0xDVmx6MkcwaDdwT0ZLNVJTcHhrbWhBdldqMWVOVXdQTTZ0WXhJZmc2bS9FdTdpME9hMjVCY1BDMjVrMjJ2WGE3UjNPYXppb0srVWlYNTRmWVcyWDh6ZmFIMHlGbWVZNTloUDBGakw3bzNzOFdxRnliQTQ2WVh0UmxXdEc1TEE2VnE0Yk1wQlpheEg1Ykdkb2dsYStWb0FUMG5LeCtzVW5wZi9HU2ZkY0ZQeFlLWHB2R0RydEZuUm5hK1dGMjg5eldiV2orb25Pa1RsMldGZG95cEZrTG51aVlpOFJvdU9odTl3dXJvcEFWZmNiWDhhQm5Yc1JPL0F1dUZQdHduaG1Pc0NLbnVYTEUyWFgwZ2x5Nk5VZzM5M1ZDOUo1ckJBWkZVOEtVbXpXeVNhdk44enNWU25UY25aVDJKMWRSZVl5MjN1TjQvTlVYd1Bscm5YUCtQcUNlVmNRcUM0bEhjVENBTFppVW81dUROeGFVMjNXK3pGRWltNkZCNlNiVE9qckxVNWkyUmNzZkhlRUV1N1g4d0o3ZHFYTlY1Wjhod3NnUWdwL2hTOVpkb2Q1U0JjQ0xSQjFpZHhOZU1BdFEzcXkzNnVBL3l3ZFlLdFJFZjJzTDZPbVp2b08yenI4b0dXL3BnaGRPMWJhQXFYWSsyWk1MeXVZUVN1NEx2cnUyM1NrUUF1ZVVDK2UwUE9wenQ4MTJ1MEJpbHR0TjFUVGVIOUYzUDhUSDNYbDRmQ2VyM1hKMHg4b1BUQll5ZTNHandtSDhmZVMxVjZDdwpMT0hFTEhLekRwbjJ4WGVVYUZ5ZGdhdzl0c2J3WURVYzJ0RnBlU2JmOFFrCi0tLSBpcGU5SFpXcjNlZk54aHQyclZ6ajZXczlqUUxnR0o0R25BQ3FGWE5MenRjCljdPaFauFYwvtlkx0Jgac6xAXvCvCBmSeremWtIz+XiLDn7Mpw=",
									ProcessAfter: 10,
								},
							},
						},
					},
					key:               "AGE-SECRET-KEY-PQ-190A4FX5QWG7EZ8RNHL3VHC4V3KEYEEAUDHAZ5G63E27QMPCECCYSTSVX9M",
					secretProcessUnit: time.Hour,
				}
				return v
			},
			inputClientUUID: "testClientUUID",
			inputSecretUUID: "testSecretUUID",
			expectedError:   fmt.Errorf("secret testClientUUID/testSecretUUID %w", ErrSecretNotReleased),
		},
		{
			inputVault: func() *Vault {
				mockTime, err := time.Parse("2006-01-02T15:04:05.999999-07:00", "2025-03-26T14:55:40.119447+01:00")
				require.Nil(t, err)
				v := &Vault{
					data: map[string]*VaultData{
						"testClientUUID": {
							LastSeen: mockTime,
							Secrets: map[string]*Secret{
								"testSecretUUID": {
									Key:          "YWdlLWVuY3J5cHRpb24ub3JnL3YxCi0+IG1sa2VtNzY4eDI1NTE5IHlrdXYxNHc1RFRoQlNKTUxiUE1WL05XQ2RQcHdKVnkxV01ENnRYVEJyNmszOXFnNGFFVXBxbjdEVzFkVGlUcHpOUitWbUlKOEc4M1VsYUxoQkxmcGZnUkVIdExtTkpJaUlBV2F4eENBLzdvQXBrbGN3eWlPaURPdWpROHZucVNBQldEUEpuaDByWEdMWkpvUXhid09UWU5zUCs4angxaVRjaHFBUnM5OSt3K2oxY21XN3p1M09WS25yQ1N4RU02Zi94eldHcUxqRks5c0ZiNkQ4ZzdmL0xmdXIyRmtRZmZDVFFCMmJLK01FRHhhK2gwN0Z6Z0gyK1l3cnZPbmdLdjE0SzcwaEI4byt3WlJ4anU2akhYMUFIN0dQWnp2Rlh1QUd3amgyRXJndWRhcERpdk1WUko1NFNPZS9iekhobVg3dEdwTWM2MHNibmFLREN5NmIxRXlWT0VqNmVkbnFWd0Y5ZEZCaGwrSkc2R1ZYbmZCSUdVbFEvdTJpRFZINGhwbGtMNzNpZTJzcmQwVEtDSWJqOHgyYlpkMnhCTk5vNW04dk9NaFdvdGYyVVc5RWhLdmNDRE5zdHdSTVA1RjM3Y2NJRWNVa3FCWk56SW5rb0RYdVIvV0I4MHg2d1R0N3p3OHQvMzJ0ZTNuZEdtRkdrY21oQUFURFczRjRmeVpmeWd0OTFUTVE1bmpxeXN2TDRLUEEraHNNd25rRFpMRGFmbXFMaHNGbG4vb1JkSi9LbE5LVjhkbDJ2UWdvYkJkbTJoNEU4ZnBBVDlUZ3hqUW54T1I1bDRBQ0RtK013MEpWczBUWDNUbHlMRGhubnhBYWJMQXM0SnFnemhqQ01nOHhCd2FobHVCUkFkSW5PVEM4VlVkS1dJY1N3bElDOStFbVNvd216bmxDeDc4SWxZa2tWNk9xRk9Qc0djNmtOQXlCdVVzWkQ0cTBLaXh4Rmd0a3B6eWFjNm5pQWF5cFdVODAweVowZVA4bnVEMHQrNlJ0YjRjcVVaRzRGdmVubjB0VHdUYW5zZVd5MWVPM0Nla3p1dTJ6amh1V3RSVjdOc1BSeGkvTVczZFl4dVRKVUF6bFpyRGVhVE1LWXhrQzRWSUtKS05UUWJwdzEvTnEvRDAzMHNDMEU0VkpIOHg0V1VuMXJ5VVdsK2dPZTRISjlkTWhxN0FJbHZvcVV1NXpPZVlGRUZHdTNCUm8wNWJvdDluK0o2U0h4TmlvSzd2WUQ2QXgzL25MV1B0eVdPN3ZVeEE0eW5tTHliUENhNG9vWDljK2ZLMjcydHREeWdaYkxJYTFOUnI4djNMRGNCSjVXVkpPVjlPSzUvUVhnaWVteWxOSmZzRC90VHdyWmZSZ3dxWjkwUHVoSWhlNEw4N2NvdEV2dlRpanJKU2FTcnJyWWJUT295YzhCc2JvbTkxbjlSbmdnY0k2UWRHWk1Xb2E3cEdJNUxZa2lua3krcmlsdWN6YmRFYU1sVE94WTZXNU9CeitvVHUyNE1MbytQUDlIUXdZWGtqcXVYSkNSbDBnR3ZpRXRESU93STgvQTNweThkYkY0SWV0U2ZLaDJxVlFpa2RtUzJUMElkVE9hWi8yckZEKzBzMG1vV2lUODJ0T0VhWlNTcUNVVWd5TmRmNzVSSW12aFJYa0V5T2xFdy9EQ3JWVnM1WEorU0E4a3UySS9XL2d3YXc3aHlkVlFIc1ovWWozd2VYd2V0ZGtsTnhNcEpKdHJqNllobXE5WlFvK2kwelpDbzczb1JmN0haa0Q5Q3NwL2JuaW81UDRjb29Va0FIT2wwbVpERFRsVENsWllvRlUwUmI0NDFCS2hRU28xMTZvTEhGZWFxbjFMcDlXZ1FSRG5VTjBQWWFrdkl6RUJXSXZVQ2Z5M0lsMzFYY0pNMWxUWXRtQVVOSnBpcVJOMEpEY1d4OEhKV3Q0a2xydDhBSjY2REh5akc4c0lUVnUvRlJCUVY2b29XbjRqM2ZPS25QMFQ4VmYyakVEUQpERDgxc2kwZ0dMb1Btencya3hpZ0xyYVJYVlQ4M05hVnNnaWVCNGtDUU9vCi0tLSBYdWJDc0dsVFlrY1JBUHJYYUVqWU0xUVZOODR2MlpRKzBmaWlGQnZWcWhnCns6I6U4L2Bjp0D8kLqZfCx1TGf7rzR5KAvnt+aVJtivGJd+ag==",
									ProcessAfter: 10,
								},
							},
						},
						"testClientUUID2": {
							LastSeen: time.Now(),
							Secrets: map[string]*Secret{
								"testSecretUUID2": {
									Key:          "YWdlLWVuY3J5cHRpb24ub3JnL3YxCi0+IG1sa2VtNzY4eDI1NTE5IG9HSFh2NkpYWHBmb1hvdVR1MDdnZ3hmeW5XdGZBN3ZLUmJPRmEvNWtNZDZobHhxekk2a3B1NVQzSTdzVU5PNkJUV0Q0ekJTR1hNN1pLa1lTZzBHRHFtL3BRdHJrelVhZlFOcTk3eXd4Vi8yMFNTcVg0N2I3d2FKQ3E4VkFxd3huWWpadGx6L3o0c3kvelZMbm9zdDJmYWN1dmFuWVh2Y1R5c0lpaWtyOUt5N1grQmJraEtFd1kzVEVyc2VRUFZ3cTI4Vm1mL09hVVZ0OHR3VW9pbUIrOE1JejY5N1V6WXlGT253NlVvb3NleE8wRE9PbklNZFZwLzBxN09lMTFBZks0N2pZVGlVbUN3VTBVYmxONENneHBHZDYwYlJwQ1dGSjFZV21CUmprdWUzbk1yd3lMTlRFNlJzL01qLy9mSHJMaDlvYmVrOGdCa2p4Y1VXa3hCZnVvNDcwZ2FnVmtuRFZzTXFTOXpaa3I4N05WT1VTdnY3a1pBaWUvMXhUZFVKcVZmMjh0aVJ0L0FpN0dSVmNaeWtvTzMxL1NDQ3Byb3dMYmcvNGpZZ254RmVxeFpIYncyYXYrb202WXZQSFVJQkNiRDZsdzlERmhuQnBEbUtPTkI5aE5CS3BmeUd3SmxxamJZT1N3M3JOdkFwY1lyMzdjaElDTXJ4aDJpNCs3bGZ0eDlzSkRlUXZhOGtSaEY3UThuZEY3engzYjVyL0hYbDM3cWtBZGwvWGV3ZCtQTWhQcm1BRVZDaVozVkRRbVRLWGRoeUU5TC9wNXdpOEtEUjQxWFFGdzJvd0h5dG9PcHVzT0FjdElPNWxIcisxdUg1T1lBK1dLM1E3K0dPTHJQSjViZ2dqZi9JOVVGY2RscU5jSHg3cG5TKzJhazJxTklaZTRxdkRzYnpBWVUxYld6Q3IvWXkvWmdEeU9CNlVPU0FYM1llZk9uZXJVWDBjaG54MzdLdVJ1ZUNSWXBPRHRYUFJRaThsdGVvdUNYT21HQWhnNVBZNkdkTjYzUjJTUmJnWTFhSzY0U3gxUWJEVTJ6TlpXaU5ETUU0VWZHNlFMVzd6NTFIM3Z6QUlPUVZXVW9MRmJNbWhUeDlNbUFOWXJXZm9jdDJWQ1dDVzR0WVNBb2NNT1RyVFhWNElwNEpkMVlsT0N4NXBXQUxWSGNmQ0I2OHZTWGN2WXZkeUNoMnMyaDlIdnhkM1gyWEdZaHZ4Q0xDVmx6MkcwaDdwT0ZLNVJTcHhrbWhBdldqMWVOVXdQTTZ0WXhJZmc2bS9FdTdpME9hMjVCY1BDMjVrMjJ2WGE3UjNPYXppb0srVWlYNTRmWVcyWDh6ZmFIMHlGbWVZNTloUDBGakw3bzNzOFdxRnliQTQ2WVh0UmxXdEc1TEE2VnE0Yk1wQlpheEg1Ykdkb2dsYStWb0FUMG5LeCtzVW5wZi9HU2ZkY0ZQeFlLWHB2R0RydEZuUm5hK1dGMjg5eldiV2orb25Pa1RsMldGZG95cEZrTG51aVlpOFJvdU9odTl3dXJvcEFWZmNiWDhhQm5Yc1JPL0F1dUZQdHduaG1Pc0NLbnVYTEUyWFgwZ2x5Nk5VZzM5M1ZDOUo1ckJBWkZVOEtVbXpXeVNhdk44enNWU25UY25aVDJKMWRSZVl5MjN1TjQvTlVYd1Bscm5YUCtQcUNlVmNRcUM0bEhjVENBTFppVW81dUROeGFVMjNXK3pGRWltNkZCNlNiVE9qckxVNWkyUmNzZkhlRUV1N1g4d0o3ZHFYTlY1Wjhod3NnUWdwL2hTOVpkb2Q1U0JjQ0xSQjFpZHhOZU1BdFEzcXkzNnVBL3l3ZFlLdFJFZjJzTDZPbVp2b08yenI4b0dXL3BnaGRPMWJhQXFYWSsyWk1MeXVZUVN1NEx2cnUyM1NrUUF1ZVVDK2UwUE9wenQ4MTJ1MEJpbHR0TjFUVGVIOUYzUDhUSDNYbDRmQ2VyM1hKMHg4b1BUQll5ZTNHandtSDhmZVMxVjZDdwpMT0hFTEhLekRwbjJ4WGVVYUZ5ZGdhdzl0c2J3WURVYzJ0RnBlU2JmOFFrCi0tLSBpcGU5SFpXcjNlZk54aHQyclZ6ajZXczlqUUxnR0o0R25BQ3FGWE5MenRjCljdPaFauFYwvtlkx0Jgac6xAXvCvCBmSeremWtIz+XiLDn7Mpw=",
									ProcessAfter: 10,
								},
							},
						},
					},
					key:               "AGE-SECRET-KEY-PQ-190A4FX5QWG7EZ8RNHL3VHC4V3KEYEEAUDHAZ5G63E27QMPCECCYSTSVX9M",
					secretProcessUnit: time.Hour,
				}
				return v
			},
			inputClientUUID: "testClientUUID2",
			inputSecretUUID: "testSecretUUID2",
			expectedError:   fmt.Errorf("secret testClientUUID2/testSecretUUID2 %w", ErrSecretNotReleased),
		},
		{
			inputVault: func() *Vault {
				now := time.Now()
				nowMinus9 := now.Add(-9 * time.Hour)
				v := &Vault{
					data: map[string]*VaultData{
						"testClientUUID": {
							LastSeen: nowMinus9,
							Secrets: map[string]*Secret{
								"testSecretUUID": {
									Key:          "YWdlLWVuY3J5cHRpb24ub3JnL3YxCi0+IG1sa2VtNzY4eDI1NTE5IHlrdXYxNHc1RFRoQlNKTUxiUE1WL05XQ2RQcHdKVnkxV01ENnRYVEJyNmszOXFnNGFFVXBxbjdEVzFkVGlUcHpOUitWbUlKOEc4M1VsYUxoQkxmcGZnUkVIdExtTkpJaUlBV2F4eENBLzdvQXBrbGN3eWlPaURPdWpROHZucVNBQldEUEpuaDByWEdMWkpvUXhid09UWU5zUCs4angxaVRjaHFBUnM5OSt3K2oxY21XN3p1M09WS25yQ1N4RU02Zi94eldHcUxqRks5c0ZiNkQ4ZzdmL0xmdXIyRmtRZmZDVFFCMmJLK01FRHhhK2gwN0Z6Z0gyK1l3cnZPbmdLdjE0SzcwaEI4byt3WlJ4anU2akhYMUFIN0dQWnp2Rlh1QUd3amgyRXJndWRhcERpdk1WUko1NFNPZS9iekhobVg3dEdwTWM2MHNibmFLREN5NmIxRXlWT0VqNmVkbnFWd0Y5ZEZCaGwrSkc2R1ZYbmZCSUdVbFEvdTJpRFZINGhwbGtMNzNpZTJzcmQwVEtDSWJqOHgyYlpkMnhCTk5vNW04dk9NaFdvdGYyVVc5RWhLdmNDRE5zdHdSTVA1RjM3Y2NJRWNVa3FCWk56SW5rb0RYdVIvV0I4MHg2d1R0N3p3OHQvMzJ0ZTNuZEdtRkdrY21oQUFURFczRjRmeVpmeWd0OTFUTVE1bmpxeXN2TDRLUEEraHNNd25rRFpMRGFmbXFMaHNGbG4vb1JkSi9LbE5LVjhkbDJ2UWdvYkJkbTJoNEU4ZnBBVDlUZ3hqUW54T1I1bDRBQ0RtK013MEpWczBUWDNUbHlMRGhubnhBYWJMQXM0SnFnemhqQ01nOHhCd2FobHVCUkFkSW5PVEM4VlVkS1dJY1N3bElDOStFbVNvd216bmxDeDc4SWxZa2tWNk9xRk9Qc0djNmtOQXlCdVVzWkQ0cTBLaXh4Rmd0a3B6eWFjNm5pQWF5cFdVODAweVowZVA4bnVEMHQrNlJ0YjRjcVVaRzRGdmVubjB0VHdUYW5zZVd5MWVPM0Nla3p1dTJ6amh1V3RSVjdOc1BSeGkvTVczZFl4dVRKVUF6bFpyRGVhVE1LWXhrQzRWSUtKS05UUWJwdzEvTnEvRDAzMHNDMEU0VkpIOHg0V1VuMXJ5VVdsK2dPZTRISjlkTWhxN0FJbHZvcVV1NXpPZVlGRUZHdTNCUm8wNWJvdDluK0o2U0h4TmlvSzd2WUQ2QXgzL25MV1B0eVdPN3ZVeEE0eW5tTHliUENhNG9vWDljK2ZLMjcydHREeWdaYkxJYTFOUnI4djNMRGNCSjVXVkpPVjlPSzUvUVhnaWVteWxOSmZzRC90VHdyWmZSZ3dxWjkwUHVoSWhlNEw4N2NvdEV2dlRpanJKU2FTcnJyWWJUT295YzhCc2JvbTkxbjlSbmdnY0k2UWRHWk1Xb2E3cEdJNUxZa2lua3krcmlsdWN6YmRFYU1sVE94WTZXNU9CeitvVHUyNE1MbytQUDlIUXdZWGtqcXVYSkNSbDBnR3ZpRXRESU93STgvQTNweThkYkY0SWV0U2ZLaDJxVlFpa2RtUzJUMElkVE9hWi8yckZEKzBzMG1vV2lUODJ0T0VhWlNTcUNVVWd5TmRmNzVSSW12aFJYa0V5T2xFdy9EQ3JWVnM1WEorU0E4a3UySS9XL2d3YXc3aHlkVlFIc1ovWWozd2VYd2V0ZGtsTnhNcEpKdHJqNllobXE5WlFvK2kwelpDbzczb1JmN0haa0Q5Q3NwL2JuaW81UDRjb29Va0FIT2wwbVpERFRsVENsWllvRlUwUmI0NDFCS2hRU28xMTZvTEhGZWFxbjFMcDlXZ1FSRG5VTjBQWWFrdkl6RUJXSXZVQ2Z5M0lsMzFYY0pNMWxUWXRtQVVOSnBpcVJOMEpEY1d4OEhKV3Q0a2xydDhBSjY2REh5akc4c0lUVnUvRlJCUVY2b29XbjRqM2ZPS25QMFQ4VmYyakVEUQpERDgxc2kwZ0dMb1Btencya3hpZ0xyYVJYVlQ4M05hVnNnaWVCNGtDUU9vCi0tLSBYdWJDc0dsVFlrY1JBUHJYYUVqWU0xUVZOODR2MlpRKzBmaWlGQnZWcWhnCns6I6U4L2Bjp0D8kLqZfCx1TGf7rzR5KAvnt+aVJtivGJd+ag==",
									ProcessAfter: 10,
								},
							},
						},
						"testClientUUID2": {
							LastSeen: time.Now(),
							Secrets: map[string]*Secret{
								"testSecretUUID2": {
									Key:          "YWdlLWVuY3J5cHRpb24ub3JnL3YxCi0+IG1sa2VtNzY4eDI1NTE5IG9HSFh2NkpYWHBmb1hvdVR1MDdnZ3hmeW5XdGZBN3ZLUmJPRmEvNWtNZDZobHhxekk2a3B1NVQzSTdzVU5PNkJUV0Q0ekJTR1hNN1pLa1lTZzBHRHFtL3BRdHJrelVhZlFOcTk3eXd4Vi8yMFNTcVg0N2I3d2FKQ3E4VkFxd3huWWpadGx6L3o0c3kvelZMbm9zdDJmYWN1dmFuWVh2Y1R5c0lpaWtyOUt5N1grQmJraEtFd1kzVEVyc2VRUFZ3cTI4Vm1mL09hVVZ0OHR3VW9pbUIrOE1JejY5N1V6WXlGT253NlVvb3NleE8wRE9PbklNZFZwLzBxN09lMTFBZks0N2pZVGlVbUN3VTBVYmxONENneHBHZDYwYlJwQ1dGSjFZV21CUmprdWUzbk1yd3lMTlRFNlJzL01qLy9mSHJMaDlvYmVrOGdCa2p4Y1VXa3hCZnVvNDcwZ2FnVmtuRFZzTXFTOXpaa3I4N05WT1VTdnY3a1pBaWUvMXhUZFVKcVZmMjh0aVJ0L0FpN0dSVmNaeWtvTzMxL1NDQ3Byb3dMYmcvNGpZZ254RmVxeFpIYncyYXYrb202WXZQSFVJQkNiRDZsdzlERmhuQnBEbUtPTkI5aE5CS3BmeUd3SmxxamJZT1N3M3JOdkFwY1lyMzdjaElDTXJ4aDJpNCs3bGZ0eDlzSkRlUXZhOGtSaEY3UThuZEY3engzYjVyL0hYbDM3cWtBZGwvWGV3ZCtQTWhQcm1BRVZDaVozVkRRbVRLWGRoeUU5TC9wNXdpOEtEUjQxWFFGdzJvd0h5dG9PcHVzT0FjdElPNWxIcisxdUg1T1lBK1dLM1E3K0dPTHJQSjViZ2dqZi9JOVVGY2RscU5jSHg3cG5TKzJhazJxTklaZTRxdkRzYnpBWVUxYld6Q3IvWXkvWmdEeU9CNlVPU0FYM1llZk9uZXJVWDBjaG54MzdLdVJ1ZUNSWXBPRHRYUFJRaThsdGVvdUNYT21HQWhnNVBZNkdkTjYzUjJTUmJnWTFhSzY0U3gxUWJEVTJ6TlpXaU5ETUU0VWZHNlFMVzd6NTFIM3Z6QUlPUVZXVW9MRmJNbWhUeDlNbUFOWXJXZm9jdDJWQ1dDVzR0WVNBb2NNT1RyVFhWNElwNEpkMVlsT0N4NXBXQUxWSGNmQ0I2OHZTWGN2WXZkeUNoMnMyaDlIdnhkM1gyWEdZaHZ4Q0xDVmx6MkcwaDdwT0ZLNVJTcHhrbWhBdldqMWVOVXdQTTZ0WXhJZmc2bS9FdTdpME9hMjVCY1BDMjVrMjJ2WGE3UjNPYXppb0srVWlYNTRmWVcyWDh6ZmFIMHlGbWVZNTloUDBGakw3bzNzOFdxRnliQTQ2WVh0UmxXdEc1TEE2VnE0Yk1wQlpheEg1Ykdkb2dsYStWb0FUMG5LeCtzVW5wZi9HU2ZkY0ZQeFlLWHB2R0RydEZuUm5hK1dGMjg5eldiV2orb25Pa1RsMldGZG95cEZrTG51aVlpOFJvdU9odTl3dXJvcEFWZmNiWDhhQm5Yc1JPL0F1dUZQdHduaG1Pc0NLbnVYTEUyWFgwZ2x5Nk5VZzM5M1ZDOUo1ckJBWkZVOEtVbXpXeVNhdk44enNWU25UY25aVDJKMWRSZVl5MjN1TjQvTlVYd1Bscm5YUCtQcUNlVmNRcUM0bEhjVENBTFppVW81dUROeGFVMjNXK3pGRWltNkZCNlNiVE9qckxVNWkyUmNzZkhlRUV1N1g4d0o3ZHFYTlY1Wjhod3NnUWdwL2hTOVpkb2Q1U0JjQ0xSQjFpZHhOZU1BdFEzcXkzNnVBL3l3ZFlLdFJFZjJzTDZPbVp2b08yenI4b0dXL3BnaGRPMWJhQXFYWSsyWk1MeXVZUVN1NEx2cnUyM1NrUUF1ZVVDK2UwUE9wenQ4MTJ1MEJpbHR0TjFUVGVIOUYzUDhUSDNYbDRmQ2VyM1hKMHg4b1BUQll5ZTNHandtSDhmZVMxVjZDdwpMT0hFTEhLekRwbjJ4WGVVYUZ5ZGdhdzl0c2J3WURVYzJ0RnBlU2JmOFFrCi0tLSBpcGU5SFpXcjNlZk54aHQyclZ6ajZXczlqUUxnR0o0R25BQ3FGWE5MenRjCljdPaFauFYwvtlkx0Jgac6xAXvCvCBmSeremWtIz+XiLDn7Mpw=",
									ProcessAfter: 10,
								},
							},
						},
					},
					key:               "AGE-SECRET-KEY-PQ-190A4FX5QWG7EZ8RNHL3VHC4V3KEYEEAUDHAZ5G63E27QMPCECCYSTSVX9M",
					secretProcessUnit: time.Hour,
				}
				return v
			},
			inputClientUUID: "testClientUUID",
			inputSecretUUID: "testSecretUUID",
			expectedError:   fmt.Errorf("secret testClientUUID/testSecretUUID %w", ErrSecretNotReleased),
		},
		{
			inputVault: func() *Vault {
				mockTime, err := time.Parse("2006-01-02T15:04:05.999999-07:00", "2025-03-26T14:55:40.119447+01:00")
				require.Nil(t, err)
				v := &Vault{
					data: map[string]*VaultData{
						"testClientUUID": {
							LastSeen: mockTime,
							Secrets: map[string]*Secret{
								"testSecretUUID": {
									Key:          "YWdlLWVuY3J5cHRpb24ub3JnL3YxCi0+IG1sa2VtNzY4eDI1NTE5IHlrdXYxNHc1RFRoQlNKTUxiUE1WL05XQ2RQcHdKVnkxV01ENnRYVEJyNmszOXFnNGFFVXBxbjdEVzFkVGlUcHpOUitWbUlKOEc4M1VsYUxoQkxmcGZnUkVIdExtTkpJaUlBV2F4eENBLzdvQXBrbGN3eWlPaURPdWpROHZucVNBQldEUEpuaDByWEdMWkpvUXhid09UWU5zUCs4angxaVRjaHFBUnM5OSt3K2oxY21XN3p1M09WS25yQ1N4RU02Zi94eldHcUxqRks5c0ZiNkQ4ZzdmL0xmdXIyRmtRZmZDVFFCMmJLK01FRHhhK2gwN0Z6Z0gyK1l3cnZPbmdLdjE0SzcwaEI4byt3WlJ4anU2akhYMUFIN0dQWnp2Rlh1QUd3amgyRXJndWRhcERpdk1WUko1NFNPZS9iekhobVg3dEdwTWM2MHNibmFLREN5NmIxRXlWT0VqNmVkbnFWd0Y5ZEZCaGwrSkc2R1ZYbmZCSUdVbFEvdTJpRFZINGhwbGtMNzNpZTJzcmQwVEtDSWJqOHgyYlpkMnhCTk5vNW04dk9NaFdvdGYyVVc5RWhLdmNDRE5zdHdSTVA1RjM3Y2NJRWNVa3FCWk56SW5rb0RYdVIvV0I4MHg2d1R0N3p3OHQvMzJ0ZTNuZEdtRkdrY21oQUFURFczRjRmeVpmeWd0OTFUTVE1bmpxeXN2TDRLUEEraHNNd25rRFpMRGFmbXFMaHNGbG4vb1JkSi9LbE5LVjhkbDJ2UWdvYkJkbTJoNEU4ZnBBVDlUZ3hqUW54T1I1bDRBQ0RtK013MEpWczBUWDNUbHlMRGhubnhBYWJMQXM0SnFnemhqQ01nOHhCd2FobHVCUkFkSW5PVEM4VlVkS1dJY1N3bElDOStFbVNvd216bmxDeDc4SWxZa2tWNk9xRk9Qc0djNmtOQXlCdVVzWkQ0cTBLaXh4Rmd0a3B6eWFjNm5pQWF5cFdVODAweVowZVA4bnVEMHQrNlJ0YjRjcVVaRzRGdmVubjB0VHdUYW5zZVd5MWVPM0Nla3p1dTJ6amh1V3RSVjdOc1BSeGkvTVczZFl4dVRKVUF6bFpyRGVhVE1LWXhrQzRWSUtKS05UUWJwdzEvTnEvRDAzMHNDMEU0VkpIOHg0V1VuMXJ5VVdsK2dPZTRISjlkTWhxN0FJbHZvcVV1NXpPZVlGRUZHdTNCUm8wNWJvdDluK0o2U0h4TmlvSzd2WUQ2QXgzL25MV1B0eVdPN3ZVeEE0eW5tTHliUENhNG9vWDljK2ZLMjcydHREeWdaYkxJYTFOUnI4djNMRGNCSjVXVkpPVjlPSzUvUVhnaWVteWxOSmZzRC90VHdyWmZSZ3dxWjkwUHVoSWhlNEw4N2NvdEV2dlRpanJKU2FTcnJyWWJUT295YzhCc2JvbTkxbjlSbmdnY0k2UWRHWk1Xb2E3cEdJNUxZa2lua3krcmlsdWN6YmRFYU1sVE94WTZXNU9CeitvVHUyNE1MbytQUDlIUXdZWGtqcXVYSkNSbDBnR3ZpRXRESU93STgvQTNweThkYkY0SWV0U2ZLaDJxVlFpa2RtUzJUMElkVE9hWi8yckZEKzBzMG1vV2lUODJ0T0VhWlNTcUNVVWd5TmRmNzVSSW12aFJYa0V5T2xFdy9EQ3JWVnM1WEorU0E4a3UySS9XL2d3YXc3aHlkVlFIc1ovWWozd2VYd2V0ZGtsTnhNcEpKdHJqNllobXE5WlFvK2kwelpDbzczb1JmN0haa0Q5Q3NwL2JuaW81UDRjb29Va0FIT2wwbVpERFRsVENsWllvRlUwUmI0NDFCS2hRU28xMTZvTEhGZWFxbjFMcDlXZ1FSRG5VTjBQWWFrdkl6RUJXSXZVQ2Z5M0lsMzFYY0pNMWxUWXRtQVVOSnBpcVJOMEpEY1d4OEhKV3Q0a2xydDhBSjY2REh5akc4c0lUVnUvRlJCUVY2b29XbjRqM2ZPS25QMFQ4VmYyakVEUQpERDgxc2kwZ0dMb1Btencya3hpZ0xyYVJYVlQ4M05hVnNnaWVCNGtDUU9vCi0tLSBYdWJDc0dsVFlrY1JBUHJYYUVqWU0xUVZOODR2MlpRKzBmaWlGQnZWcWhnCns6I6U4L2Bjp0D8kLqZfCx1TGf7rzR5KAvnt+aVJtivGJd+ag==",
									ProcessAfter: 10,
								},
							},
						},
						"testClientUUID2": {
							LastSeen: time.Now(),
							Secrets: map[string]*Secret{
								"testSecretUUID2": {
									Key:          "YWdlLWVuY3J5cHRpb24ub3JnL3YxCi0+IG1sa2VtNzY4eDI1NTE5IG9HSFh2NkpYWHBmb1hvdVR1MDdnZ3hmeW5XdGZBN3ZLUmJPRmEvNWtNZDZobHhxekk2a3B1NVQzSTdzVU5PNkJUV0Q0ekJTR1hNN1pLa1lTZzBHRHFtL3BRdHJrelVhZlFOcTk3eXd4Vi8yMFNTcVg0N2I3d2FKQ3E4VkFxd3huWWpadGx6L3o0c3kvelZMbm9zdDJmYWN1dmFuWVh2Y1R5c0lpaWtyOUt5N1grQmJraEtFd1kzVEVyc2VRUFZ3cTI4Vm1mL09hVVZ0OHR3VW9pbUIrOE1JejY5N1V6WXlGT253NlVvb3NleE8wRE9PbklNZFZwLzBxN09lMTFBZks0N2pZVGlVbUN3VTBVYmxONENneHBHZDYwYlJwQ1dGSjFZV21CUmprdWUzbk1yd3lMTlRFNlJzL01qLy9mSHJMaDlvYmVrOGdCa2p4Y1VXa3hCZnVvNDcwZ2FnVmtuRFZzTXFTOXpaa3I4N05WT1VTdnY3a1pBaWUvMXhUZFVKcVZmMjh0aVJ0L0FpN0dSVmNaeWtvTzMxL1NDQ3Byb3dMYmcvNGpZZ254RmVxeFpIYncyYXYrb202WXZQSFVJQkNiRDZsdzlERmhuQnBEbUtPTkI5aE5CS3BmeUd3SmxxamJZT1N3M3JOdkFwY1lyMzdjaElDTXJ4aDJpNCs3bGZ0eDlzSkRlUXZhOGtSaEY3UThuZEY3engzYjVyL0hYbDM3cWtBZGwvWGV3ZCtQTWhQcm1BRVZDaVozVkRRbVRLWGRoeUU5TC9wNXdpOEtEUjQxWFFGdzJvd0h5dG9PcHVzT0FjdElPNWxIcisxdUg1T1lBK1dLM1E3K0dPTHJQSjViZ2dqZi9JOVVGY2RscU5jSHg3cG5TKzJhazJxTklaZTRxdkRzYnpBWVUxYld6Q3IvWXkvWmdEeU9CNlVPU0FYM1llZk9uZXJVWDBjaG54MzdLdVJ1ZUNSWXBPRHRYUFJRaThsdGVvdUNYT21HQWhnNVBZNkdkTjYzUjJTUmJnWTFhSzY0U3gxUWJEVTJ6TlpXaU5ETUU0VWZHNlFMVzd6NTFIM3Z6QUlPUVZXVW9MRmJNbWhUeDlNbUFOWXJXZm9jdDJWQ1dDVzR0WVNBb2NNT1RyVFhWNElwNEpkMVlsT0N4NXBXQUxWSGNmQ0I2OHZTWGN2WXZkeUNoMnMyaDlIdnhkM1gyWEdZaHZ4Q0xDVmx6MkcwaDdwT0ZLNVJTcHhrbWhBdldqMWVOVXdQTTZ0WXhJZmc2bS9FdTdpME9hMjVCY1BDMjVrMjJ2WGE3UjNPYXppb0srVWlYNTRmWVcyWDh6ZmFIMHlGbWVZNTloUDBGakw3bzNzOFdxRnliQTQ2WVh0UmxXdEc1TEE2VnE0Yk1wQlpheEg1Ykdkb2dsYStWb0FUMG5LeCtzVW5wZi9HU2ZkY0ZQeFlLWHB2R0RydEZuUm5hK1dGMjg5eldiV2orb25Pa1RsMldGZG95cEZrTG51aVlpOFJvdU9odTl3dXJvcEFWZmNiWDhhQm5Yc1JPL0F1dUZQdHduaG1Pc0NLbnVYTEUyWFgwZ2x5Nk5VZzM5M1ZDOUo1ckJBWkZVOEtVbXpXeVNhdk44enNWU25UY25aVDJKMWRSZVl5MjN1TjQvTlVYd1Bscm5YUCtQcUNlVmNRcUM0bEhjVENBTFppVW81dUROeGFVMjNXK3pGRWltNkZCNlNiVE9qckxVNWkyUmNzZkhlRUV1N1g4d0o3ZHFYTlY1Wjhod3NnUWdwL2hTOVpkb2Q1U0JjQ0xSQjFpZHhOZU1BdFEzcXkzNnVBL3l3ZFlLdFJFZjJzTDZPbVp2b08yenI4b0dXL3BnaGRPMWJhQXFYWSsyWk1MeXVZUVN1NEx2cnUyM1NrUUF1ZVVDK2UwUE9wenQ4MTJ1MEJpbHR0TjFUVGVIOUYzUDhUSDNYbDRmQ2VyM1hKMHg4b1BUQll5ZTNHandtSDhmZVMxVjZDdwpMT0hFTEhLekRwbjJ4WGVVYUZ5ZGdhdzl0c2J3WURVYzJ0RnBlU2JmOFFrCi0tLSBpcGU5SFpXcjNlZk54aHQyclZ6ajZXczlqUUxnR0o0R25BQ3FGWE5MenRjCljdPaFauFYwvtlkx0Jgac6xAXvCvCBmSeremWtIz+XiLDn7Mpw=",
									ProcessAfter: 10,
								},
							},
						},
					},
					key:               "AGE-SECRET-KEY-PQ-190A4FX5QWG7EZ8RNHL3VHC4V3KEYEEAUDHAZ5G63E27QMPCECCYSTSVX9M",
					secretProcessUnit: time.Hour,
				}
				return v
			},
			inputClientUUID: "testClientUUID",
			inputSecretUUID: "testSecretUUID",
			mockCryptNewAge: func(string) (crypt.AgeInterface, error) {
				return nil, fmt.Errorf("mockCryptNewAge error")
			},
			expectedError: fmt.Errorf("mockCryptNewAge error"),
		},
		{
			inputVault: func() *Vault {
				mockTime, err := time.Parse("2006-01-02T15:04:05.999999-07:00", "2025-03-26T14:55:40.119447+01:00")
				require.Nil(t, err)
				v := &Vault{
					data: map[string]*VaultData{
						"testClientUUID": {
							LastSeen: mockTime,
							Secrets: map[string]*Secret{
								"testSecretUUID": {
									Key:          "YWdlLWVuY3J5cHRpb24ub3JnL3YxCi0+IG1sa2VtNzY4eDI1NTE5IHlrdXYxNHc1RFRoQlNKTUxiUE1WL05XQ2RQcHdKVnkxV01ENnRYVEJyNmszOXFnNGFFVXBxbjdEVzFkVGlUcHpOUitWbUlKOEc4M1VsYUxoQkxmcGZnUkVIdExtTkpJaUlBV2F4eENBLzdvQXBrbGN3eWlPaURPdWpROHZucVNBQldEUEpuaDByWEdMWkpvUXhid09UWU5zUCs4angxaVRjaHFBUnM5OSt3K2oxY21XN3p1M09WS25yQ1N4RU02Zi94eldHcUxqRks5c0ZiNkQ4ZzdmL0xmdXIyRmtRZmZDVFFCMmJLK01FRHhhK2gwN0Z6Z0gyK1l3cnZPbmdLdjE0SzcwaEI4byt3WlJ4anU2akhYMUFIN0dQWnp2Rlh1QUd3amgyRXJndWRhcERpdk1WUko1NFNPZS9iekhobVg3dEdwTWM2MHNibmFLREN5NmIxRXlWT0VqNmVkbnFWd0Y5ZEZCaGwrSkc2R1ZYbmZCSUdVbFEvdTJpRFZINGhwbGtMNzNpZTJzcmQwVEtDSWJqOHgyYlpkMnhCTk5vNW04dk9NaFdvdGYyVVc5RWhLdmNDRE5zdHdSTVA1RjM3Y2NJRWNVa3FCWk56SW5rb0RYdVIvV0I4MHg2d1R0N3p3OHQvMzJ0ZTNuZEdtRkdrY21oQUFURFczRjRmeVpmeWd0OTFUTVE1bmpxeXN2TDRLUEEraHNNd25rRFpMRGFmbXFMaHNGbG4vb1JkSi9LbE5LVjhkbDJ2UWdvYkJkbTJoNEU4ZnBBVDlUZ3hqUW54T1I1bDRBQ0RtK013MEpWczBUWDNUbHlMRGhubnhBYWJMQXM0SnFnemhqQ01nOHhCd2FobHVCUkFkSW5PVEM4VlVkS1dJY1N3bElDOStFbVNvd216bmxDeDc4SWxZa2tWNk9xRk9Qc0djNmtOQXlCdVVzWkQ0cTBLaXh4Rmd0a3B6eWFjNm5pQWF5cFdVODAweVowZVA4bnVEMHQrNlJ0YjRjcVVaRzRGdmVubjB0VHdUYW5zZVd5MWVPM0Nla3p1dTJ6amh1V3RSVjdOc1BSeGkvTVczZFl4dVRKVUF6bFpyRGVhVE1LWXhrQzRWSUtKS05UUWJwdzEvTnEvRDAzMHNDMEU0VkpIOHg0V1VuMXJ5VVdsK2dPZTRISjlkTWhxN0FJbHZvcVV1NXpPZVlGRUZHdTNCUm8wNWJvdDluK0o2U0h4TmlvSzd2WUQ2QXgzL25MV1B0eVdPN3ZVeEE0eW5tTHliUENhNG9vWDljK2ZLMjcydHREeWdaYkxJYTFOUnI4djNMRGNCSjVXVkpPVjlPSzUvUVhnaWVteWxOSmZzRC90VHdyWmZSZ3dxWjkwUHVoSWhlNEw4N2NvdEV2dlRpanJKU2FTcnJyWWJUT295YzhCc2JvbTkxbjlSbmdnY0k2UWRHWk1Xb2E3cEdJNUxZa2lua3krcmlsdWN6YmRFYU1sVE94WTZXNU9CeitvVHUyNE1MbytQUDlIUXdZWGtqcXVYSkNSbDBnR3ZpRXRESU93STgvQTNweThkYkY0SWV0U2ZLaDJxVlFpa2RtUzJUMElkVE9hWi8yckZEKzBzMG1vV2lUODJ0T0VhWlNTcUNVVWd5TmRmNzVSSW12aFJYa0V5T2xFdy9EQ3JWVnM1WEorU0E4a3UySS9XL2d3YXc3aHlkVlFIc1ovWWozd2VYd2V0ZGtsTnhNcEpKdHJqNllobXE5WlFvK2kwelpDbzczb1JmN0haa0Q5Q3NwL2JuaW81UDRjb29Va0FIT2wwbVpERFRsVENsWllvRlUwUmI0NDFCS2hRU28xMTZvTEhGZWFxbjFMcDlXZ1FSRG5VTjBQWWFrdkl6RUJXSXZVQ2Z5M0lsMzFYY0pNMWxUWXRtQVVOSnBpcVJOMEpEY1d4OEhKV3Q0a2xydDhBSjY2REh5akc4c0lUVnUvRlJCUVY2b29XbjRqM2ZPS25QMFQ4VmYyakVEUQpERDgxc2kwZ0dMb1Btencya3hpZ0xyYVJYVlQ4M05hVnNnaWVCNGtDUU9vCi0tLSBYdWJDc0dsVFlrY1JBUHJYYUVqWU0xUVZOODR2MlpRKzBmaWlGQnZWcWhnCns6I6U4L2Bjp0D8kLqZfCx1TGf7rzR5KAvnt+aVJtivGJd+ag==",
									ProcessAfter: 10,
								},
							},
						},
						"testClientUUID2": {
							LastSeen: time.Now(),
							Secrets: map[string]*Secret{
								"testSecretUUID2": {
									Key:          "YWdlLWVuY3J5cHRpb24ub3JnL3YxCi0+IG1sa2VtNzY4eDI1NTE5IG9HSFh2NkpYWHBmb1hvdVR1MDdnZ3hmeW5XdGZBN3ZLUmJPRmEvNWtNZDZobHhxekk2a3B1NVQzSTdzVU5PNkJUV0Q0ekJTR1hNN1pLa1lTZzBHRHFtL3BRdHJrelVhZlFOcTk3eXd4Vi8yMFNTcVg0N2I3d2FKQ3E4VkFxd3huWWpadGx6L3o0c3kvelZMbm9zdDJmYWN1dmFuWVh2Y1R5c0lpaWtyOUt5N1grQmJraEtFd1kzVEVyc2VRUFZ3cTI4Vm1mL09hVVZ0OHR3VW9pbUIrOE1JejY5N1V6WXlGT253NlVvb3NleE8wRE9PbklNZFZwLzBxN09lMTFBZks0N2pZVGlVbUN3VTBVYmxONENneHBHZDYwYlJwQ1dGSjFZV21CUmprdWUzbk1yd3lMTlRFNlJzL01qLy9mSHJMaDlvYmVrOGdCa2p4Y1VXa3hCZnVvNDcwZ2FnVmtuRFZzTXFTOXpaa3I4N05WT1VTdnY3a1pBaWUvMXhUZFVKcVZmMjh0aVJ0L0FpN0dSVmNaeWtvTzMxL1NDQ3Byb3dMYmcvNGpZZ254RmVxeFpIYncyYXYrb202WXZQSFVJQkNiRDZsdzlERmhuQnBEbUtPTkI5aE5CS3BmeUd3SmxxamJZT1N3M3JOdkFwY1lyMzdjaElDTXJ4aDJpNCs3bGZ0eDlzSkRlUXZhOGtSaEY3UThuZEY3engzYjVyL0hYbDM3cWtBZGwvWGV3ZCtQTWhQcm1BRVZDaVozVkRRbVRLWGRoeUU5TC9wNXdpOEtEUjQxWFFGdzJvd0h5dG9PcHVzT0FjdElPNWxIcisxdUg1T1lBK1dLM1E3K0dPTHJQSjViZ2dqZi9JOVVGY2RscU5jSHg3cG5TKzJhazJxTklaZTRxdkRzYnpBWVUxYld6Q3IvWXkvWmdEeU9CNlVPU0FYM1llZk9uZXJVWDBjaG54MzdLdVJ1ZUNSWXBPRHRYUFJRaThsdGVvdUNYT21HQWhnNVBZNkdkTjYzUjJTUmJnWTFhSzY0U3gxUWJEVTJ6TlpXaU5ETUU0VWZHNlFMVzd6NTFIM3Z6QUlPUVZXVW9MRmJNbWhUeDlNbUFOWXJXZm9jdDJWQ1dDVzR0WVNBb2NNT1RyVFhWNElwNEpkMVlsT0N4NXBXQUxWSGNmQ0I2OHZTWGN2WXZkeUNoMnMyaDlIdnhkM1gyWEdZaHZ4Q0xDVmx6MkcwaDdwT0ZLNVJTcHhrbWhBdldqMWVOVXdQTTZ0WXhJZmc2bS9FdTdpME9hMjVCY1BDMjVrMjJ2WGE3UjNPYXppb0srVWlYNTRmWVcyWDh6ZmFIMHlGbWVZNTloUDBGakw3bzNzOFdxRnliQTQ2WVh0UmxXdEc1TEE2VnE0Yk1wQlpheEg1Ykdkb2dsYStWb0FUMG5LeCtzVW5wZi9HU2ZkY0ZQeFlLWHB2R0RydEZuUm5hK1dGMjg5eldiV2orb25Pa1RsMldGZG95cEZrTG51aVlpOFJvdU9odTl3dXJvcEFWZmNiWDhhQm5Yc1JPL0F1dUZQdHduaG1Pc0NLbnVYTEUyWFgwZ2x5Nk5VZzM5M1ZDOUo1ckJBWkZVOEtVbXpXeVNhdk44enNWU25UY25aVDJKMWRSZVl5MjN1TjQvTlVYd1Bscm5YUCtQcUNlVmNRcUM0bEhjVENBTFppVW81dUROeGFVMjNXK3pGRWltNkZCNlNiVE9qckxVNWkyUmNzZkhlRUV1N1g4d0o3ZHFYTlY1Wjhod3NnUWdwL2hTOVpkb2Q1U0JjQ0xSQjFpZHhOZU1BdFEzcXkzNnVBL3l3ZFlLdFJFZjJzTDZPbVp2b08yenI4b0dXL3BnaGRPMWJhQXFYWSsyWk1MeXVZUVN1NEx2cnUyM1NrUUF1ZVVDK2UwUE9wenQ4MTJ1MEJpbHR0TjFUVGVIOUYzUDhUSDNYbDRmQ2VyM1hKMHg4b1BUQll5ZTNHandtSDhmZVMxVjZDdwpMT0hFTEhLekRwbjJ4WGVVYUZ5ZGdhdzl0c2J3WURVYzJ0RnBlU2JmOFFrCi0tLSBpcGU5SFpXcjNlZk54aHQyclZ6ajZXczlqUUxnR0o0R25BQ3FGWE5MenRjCljdPaFauFYwvtlkx0Jgac6xAXvCvCBmSeremWtIz+XiLDn7Mpw=",
									ProcessAfter: 10,
								},
							},
						},
					},
					key:               "AGE-SECRET-KEY-PQ-190A4FX5QWG7EZ8RNHL3VHC4V3KEYEEAUDHAZ5G63E27QMPCECCYSTSVX9M",
					secretProcessUnit: time.Hour,
				}
				return v
			},
			inputClientUUID: "testClientUUID",
			inputSecretUUID: "testSecretUUID",
			mockCryptNewAge: func(string) (crypt.AgeInterface, error) {
				c := new(mockCrypt)
				c.On("Decrypt", "YWdlLWVuY3J5cHRpb24ub3JnL3YxCi0+IG1sa2VtNzY4eDI1NTE5IHlrdXYxNHc1RFRoQlNKTUxiUE1WL05XQ2RQcHdKVnkxV01ENnRYVEJyNmszOXFnNGFFVXBxbjdEVzFkVGlUcHpOUitWbUlKOEc4M1VsYUxoQkxmcGZnUkVIdExtTkpJaUlBV2F4eENBLzdvQXBrbGN3eWlPaURPdWpROHZucVNBQldEUEpuaDByWEdMWkpvUXhid09UWU5zUCs4angxaVRjaHFBUnM5OSt3K2oxY21XN3p1M09WS25yQ1N4RU02Zi94eldHcUxqRks5c0ZiNkQ4ZzdmL0xmdXIyRmtRZmZDVFFCMmJLK01FRHhhK2gwN0Z6Z0gyK1l3cnZPbmdLdjE0SzcwaEI4byt3WlJ4anU2akhYMUFIN0dQWnp2Rlh1QUd3amgyRXJndWRhcERpdk1WUko1NFNPZS9iekhobVg3dEdwTWM2MHNibmFLREN5NmIxRXlWT0VqNmVkbnFWd0Y5ZEZCaGwrSkc2R1ZYbmZCSUdVbFEvdTJpRFZINGhwbGtMNzNpZTJzcmQwVEtDSWJqOHgyYlpkMnhCTk5vNW04dk9NaFdvdGYyVVc5RWhLdmNDRE5zdHdSTVA1RjM3Y2NJRWNVa3FCWk56SW5rb0RYdVIvV0I4MHg2d1R0N3p3OHQvMzJ0ZTNuZEdtRkdrY21oQUFURFczRjRmeVpmeWd0OTFUTVE1bmpxeXN2TDRLUEEraHNNd25rRFpMRGFmbXFMaHNGbG4vb1JkSi9LbE5LVjhkbDJ2UWdvYkJkbTJoNEU4ZnBBVDlUZ3hqUW54T1I1bDRBQ0RtK013MEpWczBUWDNUbHlMRGhubnhBYWJMQXM0SnFnemhqQ01nOHhCd2FobHVCUkFkSW5PVEM4VlVkS1dJY1N3bElDOStFbVNvd216bmxDeDc4SWxZa2tWNk9xRk9Qc0djNmtOQXlCdVVzWkQ0cTBLaXh4Rmd0a3B6eWFjNm5pQWF5cFdVODAweVowZVA4bnVEMHQrNlJ0YjRjcVVaRzRGdmVubjB0VHdUYW5zZVd5MWVPM0Nla3p1dTJ6amh1V3RSVjdOc1BSeGkvTVczZFl4dVRKVUF6bFpyRGVhVE1LWXhrQzRWSUtKS05UUWJwdzEvTnEvRDAzMHNDMEU0VkpIOHg0V1VuMXJ5VVdsK2dPZTRISjlkTWhxN0FJbHZvcVV1NXpPZVlGRUZHdTNCUm8wNWJvdDluK0o2U0h4TmlvSzd2WUQ2QXgzL25MV1B0eVdPN3ZVeEE0eW5tTHliUENhNG9vWDljK2ZLMjcydHREeWdaYkxJYTFOUnI4djNMRGNCSjVXVkpPVjlPSzUvUVhnaWVteWxOSmZzRC90VHdyWmZSZ3dxWjkwUHVoSWhlNEw4N2NvdEV2dlRpanJKU2FTcnJyWWJUT295YzhCc2JvbTkxbjlSbmdnY0k2UWRHWk1Xb2E3cEdJNUxZa2lua3krcmlsdWN6YmRFYU1sVE94WTZXNU9CeitvVHUyNE1MbytQUDlIUXdZWGtqcXVYSkNSbDBnR3ZpRXRESU93STgvQTNweThkYkY0SWV0U2ZLaDJxVlFpa2RtUzJUMElkVE9hWi8yckZEKzBzMG1vV2lUODJ0T0VhWlNTcUNVVWd5TmRmNzVSSW12aFJYa0V5T2xFdy9EQ3JWVnM1WEorU0E4a3UySS9XL2d3YXc3aHlkVlFIc1ovWWozd2VYd2V0ZGtsTnhNcEpKdHJqNllobXE5WlFvK2kwelpDbzczb1JmN0haa0Q5Q3NwL2JuaW81UDRjb29Va0FIT2wwbVpERFRsVENsWllvRlUwUmI0NDFCS2hRU28xMTZvTEhGZWFxbjFMcDlXZ1FSRG5VTjBQWWFrdkl6RUJXSXZVQ2Z5M0lsMzFYY0pNMWxUWXRtQVVOSnBpcVJOMEpEY1d4OEhKV3Q0a2xydDhBSjY2REh5akc4c0lUVnUvRlJCUVY2b29XbjRqM2ZPS25QMFQ4VmYyakVEUQpERDgxc2kwZ0dMb1Btencya3hpZ0xyYVJYVlQ4M05hVnNnaWVCNGtDUU9vCi0tLSBYdWJDc0dsVFlrY1JBUHJYYUVqWU0xUVZOODR2MlpRKzBmaWlGQnZWcWhnCns6I6U4L2Bjp0D8kLqZfCx1TGf7rzR5KAvnt+aVJtivGJd+ag==").Return("", fmt.Errorf("mockCryptNewAge error"))
				return c, nil
			},
			expectedError: fmt.Errorf("mockCryptNewAge error"),
		},
		{
			inputVault: func() *Vault {
				now := time.Now()
				nowMinus11 := now.Add(-11 * time.Hour)
				v := &Vault{
					data: map[string]*VaultData{
						"testClientUUID": {
							LastSeen: nowMinus11,
							Secrets: map[string]*Secret{
								"testSecretUUID": {
									Key:            "YWdlLWVuY3J5cHRpb24ub3JnL3YxCi0+IG1sa2VtNzY4eDI1NTE5IHlrdXYxNHc1RFRoQlNKTUxiUE1WL05XQ2RQcHdKVnkxV01ENnRYVEJyNmszOXFnNGFFVXBxbjdEVzFkVGlUcHpOUitWbUlKOEc4M1VsYUxoQkxmcGZnUkVIdExtTkpJaUlBV2F4eENBLzdvQXBrbGN3eWlPaURPdWpROHZucVNBQldEUEpuaDByWEdMWkpvUXhid09UWU5zUCs4angxaVRjaHFBUnM5OSt3K2oxY21XN3p1M09WS25yQ1N4RU02Zi94eldHcUxqRks5c0ZiNkQ4ZzdmL0xmdXIyRmtRZmZDVFFCMmJLK01FRHhhK2gwN0Z6Z0gyK1l3cnZPbmdLdjE0SzcwaEI4byt3WlJ4anU2akhYMUFIN0dQWnp2Rlh1QUd3amgyRXJndWRhcERpdk1WUko1NFNPZS9iekhobVg3dEdwTWM2MHNibmFLREN5NmIxRXlWT0VqNmVkbnFWd0Y5ZEZCaGwrSkc2R1ZYbmZCSUdVbFEvdTJpRFZINGhwbGtMNzNpZTJzcmQwVEtDSWJqOHgyYlpkMnhCTk5vNW04dk9NaFdvdGYyVVc5RWhLdmNDRE5zdHdSTVA1RjM3Y2NJRWNVa3FCWk56SW5rb0RYdVIvV0I4MHg2d1R0N3p3OHQvMzJ0ZTNuZEdtRkdrY21oQUFURFczRjRmeVpmeWd0OTFUTVE1bmpxeXN2TDRLUEEraHNNd25rRFpMRGFmbXFMaHNGbG4vb1JkSi9LbE5LVjhkbDJ2UWdvYkJkbTJoNEU4ZnBBVDlUZ3hqUW54T1I1bDRBQ0RtK013MEpWczBUWDNUbHlMRGhubnhBYWJMQXM0SnFnemhqQ01nOHhCd2FobHVCUkFkSW5PVEM4VlVkS1dJY1N3bElDOStFbVNvd216bmxDeDc4SWxZa2tWNk9xRk9Qc0djNmtOQXlCdVVzWkQ0cTBLaXh4Rmd0a3B6eWFjNm5pQWF5cFdVODAweVowZVA4bnVEMHQrNlJ0YjRjcVVaRzRGdmVubjB0VHdUYW5zZVd5MWVPM0Nla3p1dTJ6amh1V3RSVjdOc1BSeGkvTVczZFl4dVRKVUF6bFpyRGVhVE1LWXhrQzRWSUtKS05UUWJwdzEvTnEvRDAzMHNDMEU0VkpIOHg0V1VuMXJ5VVdsK2dPZTRISjlkTWhxN0FJbHZvcVV1NXpPZVlGRUZHdTNCUm8wNWJvdDluK0o2U0h4TmlvSzd2WUQ2QXgzL25MV1B0eVdPN3ZVeEE0eW5tTHliUENhNG9vWDljK2ZLMjcydHREeWdaYkxJYTFOUnI4djNMRGNCSjVXVkpPVjlPSzUvUVhnaWVteWxOSmZzRC90VHdyWmZSZ3dxWjkwUHVoSWhlNEw4N2NvdEV2dlRpanJKU2FTcnJyWWJUT295YzhCc2JvbTkxbjlSbmdnY0k2UWRHWk1Xb2E3cEdJNUxZa2lua3krcmlsdWN6YmRFYU1sVE94WTZXNU9CeitvVHUyNE1MbytQUDlIUXdZWGtqcXVYSkNSbDBnR3ZpRXRESU93STgvQTNweThkYkY0SWV0U2ZLaDJxVlFpa2RtUzJUMElkVE9hWi8yckZEKzBzMG1vV2lUODJ0T0VhWlNTcUNVVWd5TmRmNzVSSW12aFJYa0V5T2xFdy9EQ3JWVnM1WEorU0E4a3UySS9XL2d3YXc3aHlkVlFIc1ovWWozd2VYd2V0ZGtsTnhNcEpKdHJqNllobXE5WlFvK2kwelpDbzczb1JmN0haa0Q5Q3NwL2JuaW81UDRjb29Va0FIT2wwbVpERFRsVENsWllvRlUwUmI0NDFCS2hRU28xMTZvTEhGZWFxbjFMcDlXZ1FSRG5VTjBQWWFrdkl6RUJXSXZVQ2Z5M0lsMzFYY0pNMWxUWXRtQVVOSnBpcVJOMEpEY1d4OEhKV3Q0a2xydDhBSjY2REh5akc4c0lUVnUvRlJCUVY2b29XbjRqM2ZPS25QMFQ4VmYyakVEUQpERDgxc2kwZ0dMb1Btencya3hpZ0xyYVJYVlQ4M05hVnNnaWVCNGtDUU9vCi0tLSBYdWJDc0dsVFlrY1JBUHJYYUVqWU0xUVZOODR2MlpRKzBmaWlGQnZWcWhnCns6I6U4L2Bjp0D8kLqZfCx1TGf7rzR5KAvnt+aVJtivGJd+ag==",
									ProcessAfter:   10,
									EncryptionMeta: EncryptionMeta{Kind: "mlkem768x25519"},
								},
							},
						},
						"testClientUUID2": {
							LastSeen: time.Now(),
							Secrets: map[string]*Secret{
								"testSecretUUID2": {
									Key:            "YWdlLWVuY3J5cHRpb24ub3JnL3YxCi0+IG1sa2VtNzY4eDI1NTE5IG9HSFh2NkpYWHBmb1hvdVR1MDdnZ3hmeW5XdGZBN3ZLUmJPRmEvNWtNZDZobHhxekk2a3B1NVQzSTdzVU5PNkJUV0Q0ekJTR1hNN1pLa1lTZzBHRHFtL3BRdHJrelVhZlFOcTk3eXd4Vi8yMFNTcVg0N2I3d2FKQ3E4VkFxd3huWWpadGx6L3o0c3kvelZMbm9zdDJmYWN1dmFuWVh2Y1R5c0lpaWtyOUt5N1grQmJraEtFd1kzVEVyc2VRUFZ3cTI4Vm1mL09hVVZ0OHR3VW9pbUIrOE1JejY5N1V6WXlGT253NlVvb3NleE8wRE9PbklNZFZwLzBxN09lMTFBZks0N2pZVGlVbUN3VTBVYmxONENneHBHZDYwYlJwQ1dGSjFZV21CUmprdWUzbk1yd3lMTlRFNlJzL01qLy9mSHJMaDlvYmVrOGdCa2p4Y1VXa3hCZnVvNDcwZ2FnVmtuRFZzTXFTOXpaa3I4N05WT1VTdnY3a1pBaWUvMXhUZFVKcVZmMjh0aVJ0L0FpN0dSVmNaeWtvTzMxL1NDQ3Byb3dMYmcvNGpZZ254RmVxeFpIYncyYXYrb202WXZQSFVJQkNiRDZsdzlERmhuQnBEbUtPTkI5aE5CS3BmeUd3SmxxamJZT1N3M3JOdkFwY1lyMzdjaElDTXJ4aDJpNCs3bGZ0eDlzSkRlUXZhOGtSaEY3UThuZEY3engzYjVyL0hYbDM3cWtBZGwvWGV3ZCtQTWhQcm1BRVZDaVozVkRRbVRLWGRoeUU5TC9wNXdpOEtEUjQxWFFGdzJvd0h5dG9PcHVzT0FjdElPNWxIcisxdUg1T1lBK1dLM1E3K0dPTHJQSjViZ2dqZi9JOVVGY2RscU5jSHg3cG5TKzJhazJxTklaZTRxdkRzYnpBWVUxYld6Q3IvWXkvWmdEeU9CNlVPU0FYM1llZk9uZXJVWDBjaG54MzdLdVJ1ZUNSWXBPRHRYUFJRaThsdGVvdUNYT21HQWhnNVBZNkdkTjYzUjJTUmJnWTFhSzY0U3gxUWJEVTJ6TlpXaU5ETUU0VWZHNlFMVzd6NTFIM3Z6QUlPUVZXVW9MRmJNbWhUeDlNbUFOWXJXZm9jdDJWQ1dDVzR0WVNBb2NNT1RyVFhWNElwNEpkMVlsT0N4NXBXQUxWSGNmQ0I2OHZTWGN2WXZkeUNoMnMyaDlIdnhkM1gyWEdZaHZ4Q0xDVmx6MkcwaDdwT0ZLNVJTcHhrbWhBdldqMWVOVXdQTTZ0WXhJZmc2bS9FdTdpME9hMjVCY1BDMjVrMjJ2WGE3UjNPYXppb0srVWlYNTRmWVcyWDh6ZmFIMHlGbWVZNTloUDBGakw3bzNzOFdxRnliQTQ2WVh0UmxXdEc1TEE2VnE0Yk1wQlpheEg1Ykdkb2dsYStWb0FUMG5LeCtzVW5wZi9HU2ZkY0ZQeFlLWHB2R0RydEZuUm5hK1dGMjg5eldiV2orb25Pa1RsMldGZG95cEZrTG51aVlpOFJvdU9odTl3dXJvcEFWZmNiWDhhQm5Yc1JPL0F1dUZQdHduaG1Pc0NLbnVYTEUyWFgwZ2x5Nk5VZzM5M1ZDOUo1ckJBWkZVOEtVbXpXeVNhdk44enNWU25UY25aVDJKMWRSZVl5MjN1TjQvTlVYd1Bscm5YUCtQcUNlVmNRcUM0bEhjVENBTFppVW81dUROeGFVMjNXK3pGRWltNkZCNlNiVE9qckxVNWkyUmNzZkhlRUV1N1g4d0o3ZHFYTlY1Wjhod3NnUWdwL2hTOVpkb2Q1U0JjQ0xSQjFpZHhOZU1BdFEzcXkzNnVBL3l3ZFlLdFJFZjJzTDZPbVp2b08yenI4b0dXL3BnaGRPMWJhQXFYWSsyWk1MeXVZUVN1NEx2cnUyM1NrUUF1ZVVDK2UwUE9wenQ4MTJ1MEJpbHR0TjFUVGVIOUYzUDhUSDNYbDRmQ2VyM1hKMHg4b1BUQll5ZTNHandtSDhmZVMxVjZDdwpMT0hFTEhLekRwbjJ4WGVVYUZ5ZGdhdzl0c2J3WURVYzJ0RnBlU2JmOFFrCi0tLSBpcGU5SFpXcjNlZk54aHQyclZ6ajZXczlqUUxnR0o0R25BQ3FGWE5MenRjCljdPaFauFYwvtlkx0Jgac6xAXvCvCBmSeremWtIz+XiLDn7Mpw=",
									ProcessAfter:   10,
									EncryptionMeta: EncryptionMeta{Kind: "mlkem768x25519"},
								},
							},
						},
					},
					key:               "AGE-SECRET-KEY-PQ-190A4FX5QWG7EZ8RNHL3VHC4V3KEYEEAUDHAZ5G63E27QMPCECCYSTSVX9M",
					secretProcessUnit: time.Hour,
				}
				return v
			},
			inputClientUUID: "testClientUUID",
			inputSecretUUID: "testSecretUUID",
			expectedSecret: &Secret{
				Key:            "test",
				ProcessAfter:   10,
				EncryptionMeta: EncryptionMeta{Kind: "mlkem768x25519"},
			},
		},
		{
			inputVault: func() *Vault {
				mockTime, err := time.Parse("2006-01-02T15:04:05.999999-07:00", "2025-03-26T14:55:40.119447+01:00")
				require.Nil(t, err)
				v := &Vault{
					data: map[string]*VaultData{
						"testClientUUID": {
							LastSeen: mockTime,
							Secrets: map[string]*Secret{
								"testSecretUUID": {
									Key:            "YWdlLWVuY3J5cHRpb24ub3JnL3YxCi0+IG1sa2VtNzY4eDI1NTE5IHlrdXYxNHc1RFRoQlNKTUxiUE1WL05XQ2RQcHdKVnkxV01ENnRYVEJyNmszOXFnNGFFVXBxbjdEVzFkVGlUcHpOUitWbUlKOEc4M1VsYUxoQkxmcGZnUkVIdExtTkpJaUlBV2F4eENBLzdvQXBrbGN3eWlPaURPdWpROHZucVNBQldEUEpuaDByWEdMWkpvUXhid09UWU5zUCs4angxaVRjaHFBUnM5OSt3K2oxY21XN3p1M09WS25yQ1N4RU02Zi94eldHcUxqRks5c0ZiNkQ4ZzdmL0xmdXIyRmtRZmZDVFFCMmJLK01FRHhhK2gwN0Z6Z0gyK1l3cnZPbmdLdjE0SzcwaEI4byt3WlJ4anU2akhYMUFIN0dQWnp2Rlh1QUd3amgyRXJndWRhcERpdk1WUko1NFNPZS9iekhobVg3dEdwTWM2MHNibmFLREN5NmIxRXlWT0VqNmVkbnFWd0Y5ZEZCaGwrSkc2R1ZYbmZCSUdVbFEvdTJpRFZINGhwbGtMNzNpZTJzcmQwVEtDSWJqOHgyYlpkMnhCTk5vNW04dk9NaFdvdGYyVVc5RWhLdmNDRE5zdHdSTVA1RjM3Y2NJRWNVa3FCWk56SW5rb0RYdVIvV0I4MHg2d1R0N3p3OHQvMzJ0ZTNuZEdtRkdrY21oQUFURFczRjRmeVpmeWd0OTFUTVE1bmpxeXN2TDRLUEEraHNNd25rRFpMRGFmbXFMaHNGbG4vb1JkSi9LbE5LVjhkbDJ2UWdvYkJkbTJoNEU4ZnBBVDlUZ3hqUW54T1I1bDRBQ0RtK013MEpWczBUWDNUbHlMRGhubnhBYWJMQXM0SnFnemhqQ01nOHhCd2FobHVCUkFkSW5PVEM4VlVkS1dJY1N3bElDOStFbVNvd216bmxDeDc4SWxZa2tWNk9xRk9Qc0djNmtOQXlCdVVzWkQ0cTBLaXh4Rmd0a3B6eWFjNm5pQWF5cFdVODAweVowZVA4bnVEMHQrNlJ0YjRjcVVaRzRGdmVubjB0VHdUYW5zZVd5MWVPM0Nla3p1dTJ6amh1V3RSVjdOc1BSeGkvTVczZFl4dVRKVUF6bFpyRGVhVE1LWXhrQzRWSUtKS05UUWJwdzEvTnEvRDAzMHNDMEU0VkpIOHg0V1VuMXJ5VVdsK2dPZTRISjlkTWhxN0FJbHZvcVV1NXpPZVlGRUZHdTNCUm8wNWJvdDluK0o2U0h4TmlvSzd2WUQ2QXgzL25MV1B0eVdPN3ZVeEE0eW5tTHliUENhNG9vWDljK2ZLMjcydHREeWdaYkxJYTFOUnI4djNMRGNCSjVXVkpPVjlPSzUvUVhnaWVteWxOSmZzRC90VHdyWmZSZ3dxWjkwUHVoSWhlNEw4N2NvdEV2dlRpanJKU2FTcnJyWWJUT295YzhCc2JvbTkxbjlSbmdnY0k2UWRHWk1Xb2E3cEdJNUxZa2lua3krcmlsdWN6YmRFYU1sVE94WTZXNU9CeitvVHUyNE1MbytQUDlIUXdZWGtqcXVYSkNSbDBnR3ZpRXRESU93STgvQTNweThkYkY0SWV0U2ZLaDJxVlFpa2RtUzJUMElkVE9hWi8yckZEKzBzMG1vV2lUODJ0T0VhWlNTcUNVVWd5TmRmNzVSSW12aFJYa0V5T2xFdy9EQ3JWVnM1WEorU0E4a3UySS9XL2d3YXc3aHlkVlFIc1ovWWozd2VYd2V0ZGtsTnhNcEpKdHJqNllobXE5WlFvK2kwelpDbzczb1JmN0haa0Q5Q3NwL2JuaW81UDRjb29Va0FIT2wwbVpERFRsVENsWllvRlUwUmI0NDFCS2hRU28xMTZvTEhGZWFxbjFMcDlXZ1FSRG5VTjBQWWFrdkl6RUJXSXZVQ2Z5M0lsMzFYY0pNMWxUWXRtQVVOSnBpcVJOMEpEY1d4OEhKV3Q0a2xydDhBSjY2REh5akc4c0lUVnUvRlJCUVY2b29XbjRqM2ZPS25QMFQ4VmYyakVEUQpERDgxc2kwZ0dMb1Btencya3hpZ0xyYVJYVlQ4M05hVnNnaWVCNGtDUU9vCi0tLSBYdWJDc0dsVFlrY1JBUHJYYUVqWU0xUVZOODR2MlpRKzBmaWlGQnZWcWhnCns6I6U4L2Bjp0D8kLqZfCx1TGf7rzR5KAvnt+aVJtivGJd+ag==",
									ProcessAfter:   10,
									EncryptionMeta: EncryptionMeta{Kind: "mlkem768x25519"},
								},
							},
						},
						"testClientUUID2": {
							LastSeen: time.Now(),
							Secrets: map[string]*Secret{
								"testSecretUUID2": {
									Key:            "YWdlLWVuY3J5cHRpb24ub3JnL3YxCi0+IG1sa2VtNzY4eDI1NTE5IG9HSFh2NkpYWHBmb1hvdVR1MDdnZ3hmeW5XdGZBN3ZLUmJPRmEvNWtNZDZobHhxekk2a3B1NVQzSTdzVU5PNkJUV0Q0ekJTR1hNN1pLa1lTZzBHRHFtL3BRdHJrelVhZlFOcTk3eXd4Vi8yMFNTcVg0N2I3d2FKQ3E4VkFxd3huWWpadGx6L3o0c3kvelZMbm9zdDJmYWN1dmFuWVh2Y1R5c0lpaWtyOUt5N1grQmJraEtFd1kzVEVyc2VRUFZ3cTI4Vm1mL09hVVZ0OHR3VW9pbUIrOE1JejY5N1V6WXlGT253NlVvb3NleE8wRE9PbklNZFZwLzBxN09lMTFBZks0N2pZVGlVbUN3VTBVYmxONENneHBHZDYwYlJwQ1dGSjFZV21CUmprdWUzbk1yd3lMTlRFNlJzL01qLy9mSHJMaDlvYmVrOGdCa2p4Y1VXa3hCZnVvNDcwZ2FnVmtuRFZzTXFTOXpaa3I4N05WT1VTdnY3a1pBaWUvMXhUZFVKcVZmMjh0aVJ0L0FpN0dSVmNaeWtvTzMxL1NDQ3Byb3dMYmcvNGpZZ254RmVxeFpIYncyYXYrb202WXZQSFVJQkNiRDZsdzlERmhuQnBEbUtPTkI5aE5CS3BmeUd3SmxxamJZT1N3M3JOdkFwY1lyMzdjaElDTXJ4aDJpNCs3bGZ0eDlzSkRlUXZhOGtSaEY3UThuZEY3engzYjVyL0hYbDM3cWtBZGwvWGV3ZCtQTWhQcm1BRVZDaVozVkRRbVRLWGRoeUU5TC9wNXdpOEtEUjQxWFFGdzJvd0h5dG9PcHVzT0FjdElPNWxIcisxdUg1T1lBK1dLM1E3K0dPTHJQSjViZ2dqZi9JOVVGY2RscU5jSHg3cG5TKzJhazJxTklaZTRxdkRzYnpBWVUxYld6Q3IvWXkvWmdEeU9CNlVPU0FYM1llZk9uZXJVWDBjaG54MzdLdVJ1ZUNSWXBPRHRYUFJRaThsdGVvdUNYT21HQWhnNVBZNkdkTjYzUjJTUmJnWTFhSzY0U3gxUWJEVTJ6TlpXaU5ETUU0VWZHNlFMVzd6NTFIM3Z6QUlPUVZXVW9MRmJNbWhUeDlNbUFOWXJXZm9jdDJWQ1dDVzR0WVNBb2NNT1RyVFhWNElwNEpkMVlsT0N4NXBXQUxWSGNmQ0I2OHZTWGN2WXZkeUNoMnMyaDlIdnhkM1gyWEdZaHZ4Q0xDVmx6MkcwaDdwT0ZLNVJTcHhrbWhBdldqMWVOVXdQTTZ0WXhJZmc2bS9FdTdpME9hMjVCY1BDMjVrMjJ2WGE3UjNPYXppb0srVWlYNTRmWVcyWDh6ZmFIMHlGbWVZNTloUDBGakw3bzNzOFdxRnliQTQ2WVh0UmxXdEc1TEE2VnE0Yk1wQlpheEg1Ykdkb2dsYStWb0FUMG5LeCtzVW5wZi9HU2ZkY0ZQeFlLWHB2R0RydEZuUm5hK1dGMjg5eldiV2orb25Pa1RsMldGZG95cEZrTG51aVlpOFJvdU9odTl3dXJvcEFWZmNiWDhhQm5Yc1JPL0F1dUZQdHduaG1Pc0NLbnVYTEUyWFgwZ2x5Nk5VZzM5M1ZDOUo1ckJBWkZVOEtVbXpXeVNhdk44enNWU25UY25aVDJKMWRSZVl5MjN1TjQvTlVYd1Bscm5YUCtQcUNlVmNRcUM0bEhjVENBTFppVW81dUROeGFVMjNXK3pGRWltNkZCNlNiVE9qckxVNWkyUmNzZkhlRUV1N1g4d0o3ZHFYTlY1Wjhod3NnUWdwL2hTOVpkb2Q1U0JjQ0xSQjFpZHhOZU1BdFEzcXkzNnVBL3l3ZFlLdFJFZjJzTDZPbVp2b08yenI4b0dXL3BnaGRPMWJhQXFYWSsyWk1MeXVZUVN1NEx2cnUyM1NrUUF1ZVVDK2UwUE9wenQ4MTJ1MEJpbHR0TjFUVGVIOUYzUDhUSDNYbDRmQ2VyM1hKMHg4b1BUQll5ZTNHandtSDhmZVMxVjZDdwpMT0hFTEhLekRwbjJ4WGVVYUZ5ZGdhdzl0c2J3WURVYzJ0RnBlU2JmOFFrCi0tLSBpcGU5SFpXcjNlZk54aHQyclZ6ajZXczlqUUxnR0o0R25BQ3FGWE5MenRjCljdPaFauFYwvtlkx0Jgac6xAXvCvCBmSeremWtIz+XiLDn7Mpw=",
									ProcessAfter:   10,
									EncryptionMeta: EncryptionMeta{Kind: "mlkem768x25519"},
								},
							},
						},
					},
					key:               "AGE-SECRET-KEY-PQ-190A4FX5QWG7EZ8RNHL3VHC4V3KEYEEAUDHAZ5G63E27QMPCECCYSTSVX9M",
					secretProcessUnit: time.Hour,
				}
				return v
			},
			inputClientUUID: "testClientUUID",
			inputSecretUUID: "testSecretUUID",
			expectedSecret: &Secret{
				Key:            "test",
				ProcessAfter:   10,
				EncryptionMeta: EncryptionMeta{Kind: "mlkem768x25519"},
			},
		},
	}

	for _, test := range tests {
		cryptNewAge = crypt.NewAge
		if test.mockCryptNewAge != nil {
			cryptNewAge = test.mockCryptNewAge
			defer func() {
				cryptNewAge = crypt.NewAge
			}()
		}
		v := test.inputVault()
		secret, err := v.GetSecret(test.inputClientUUID, test.inputSecretUUID)
		require.Equal(t, test.expectedError, err)
		require.Equal(t, test.expectedSecret, secret)
	}
}

func TestAddSecret(t *testing.T) {
	tests := []struct {
		inputVault      func() *Vault
		inputClientUUID string
		inputSecretUUID string
		inputSecret     *Secret
		expectedSecret  *Secret
		mockCryptNewAge func(string) (crypt.AgeInterface, error)
		expectedError   error
	}{
		{
			inputVault: func() *Vault {
				mockTime, err := time.Parse("2006-01-02T15:04:05.999999-07:00", "2025-03-26T14:55:40.119447+01:00")
				require.Nil(t, err)
				v := &Vault{
					savePath: "test_vault.json",
					data: map[string]*VaultData{
						"testClientUUID": {
							LastSeen: mockTime,
							Secrets: map[string]*Secret{
								"testSecretUUID": {
									Key:          "YWdlLWVuY3J5cHRpb24ub3JnL3YxCi0+IG1sa2VtNzY4eDI1NTE5IHlrdXYxNHc1RFRoQlNKTUxiUE1WL05XQ2RQcHdKVnkxV01ENnRYVEJyNmszOXFnNGFFVXBxbjdEVzFkVGlUcHpOUitWbUlKOEc4M1VsYUxoQkxmcGZnUkVIdExtTkpJaUlBV2F4eENBLzdvQXBrbGN3eWlPaURPdWpROHZucVNBQldEUEpuaDByWEdMWkpvUXhid09UWU5zUCs4angxaVRjaHFBUnM5OSt3K2oxY21XN3p1M09WS25yQ1N4RU02Zi94eldHcUxqRks5c0ZiNkQ4ZzdmL0xmdXIyRmtRZmZDVFFCMmJLK01FRHhhK2gwN0Z6Z0gyK1l3cnZPbmdLdjE0SzcwaEI4byt3WlJ4anU2akhYMUFIN0dQWnp2Rlh1QUd3amgyRXJndWRhcERpdk1WUko1NFNPZS9iekhobVg3dEdwTWM2MHNibmFLREN5NmIxRXlWT0VqNmVkbnFWd0Y5ZEZCaGwrSkc2R1ZYbmZCSUdVbFEvdTJpRFZINGhwbGtMNzNpZTJzcmQwVEtDSWJqOHgyYlpkMnhCTk5vNW04dk9NaFdvdGYyVVc5RWhLdmNDRE5zdHdSTVA1RjM3Y2NJRWNVa3FCWk56SW5rb0RYdVIvV0I4MHg2d1R0N3p3OHQvMzJ0ZTNuZEdtRkdrY21oQUFURFczRjRmeVpmeWd0OTFUTVE1bmpxeXN2TDRLUEEraHNNd25rRFpMRGFmbXFMaHNGbG4vb1JkSi9LbE5LVjhkbDJ2UWdvYkJkbTJoNEU4ZnBBVDlUZ3hqUW54T1I1bDRBQ0RtK013MEpWczBUWDNUbHlMRGhubnhBYWJMQXM0SnFnemhqQ01nOHhCd2FobHVCUkFkSW5PVEM4VlVkS1dJY1N3bElDOStFbVNvd216bmxDeDc4SWxZa2tWNk9xRk9Qc0djNmtOQXlCdVVzWkQ0cTBLaXh4Rmd0a3B6eWFjNm5pQWF5cFdVODAweVowZVA4bnVEMHQrNlJ0YjRjcVVaRzRGdmVubjB0VHdUYW5zZVd5MWVPM0Nla3p1dTJ6amh1V3RSVjdOc1BSeGkvTVczZFl4dVRKVUF6bFpyRGVhVE1LWXhrQzRWSUtKS05UUWJwdzEvTnEvRDAzMHNDMEU0VkpIOHg0V1VuMXJ5VVdsK2dPZTRISjlkTWhxN0FJbHZvcVV1NXpPZVlGRUZHdTNCUm8wNWJvdDluK0o2U0h4TmlvSzd2WUQ2QXgzL25MV1B0eVdPN3ZVeEE0eW5tTHliUENhNG9vWDljK2ZLMjcydHREeWdaYkxJYTFOUnI4djNMRGNCSjVXVkpPVjlPSzUvUVhnaWVteWxOSmZzRC90VHdyWmZSZ3dxWjkwUHVoSWhlNEw4N2NvdEV2dlRpanJKU2FTcnJyWWJUT295YzhCc2JvbTkxbjlSbmdnY0k2UWRHWk1Xb2E3cEdJNUxZa2lua3krcmlsdWN6YmRFYU1sVE94WTZXNU9CeitvVHUyNE1MbytQUDlIUXdZWGtqcXVYSkNSbDBnR3ZpRXRESU93STgvQTNweThkYkY0SWV0U2ZLaDJxVlFpa2RtUzJUMElkVE9hWi8yckZEKzBzMG1vV2lUODJ0T0VhWlNTcUNVVWd5TmRmNzVSSW12aFJYa0V5T2xFdy9EQ3JWVnM1WEorU0E4a3UySS9XL2d3YXc3aHlkVlFIc1ovWWozd2VYd2V0ZGtsTnhNcEpKdHJqNllobXE5WlFvK2kwelpDbzczb1JmN0haa0Q5Q3NwL2JuaW81UDRjb29Va0FIT2wwbVpERFRsVENsWllvRlUwUmI0NDFCS2hRU28xMTZvTEhGZWFxbjFMcDlXZ1FSRG5VTjBQWWFrdkl6RUJXSXZVQ2Z5M0lsMzFYY0pNMWxUWXRtQVVOSnBpcVJOMEpEY1d4OEhKV3Q0a2xydDhBSjY2REh5akc4c0lUVnUvRlJCUVY2b29XbjRqM2ZPS25QMFQ4VmYyakVEUQpERDgxc2kwZ0dMb1Btencya3hpZ0xyYVJYVlQ4M05hVnNnaWVCNGtDUU9vCi0tLSBYdWJDc0dsVFlrY1JBUHJYYUVqWU0xUVZOODR2MlpRKzBmaWlGQnZWcWhnCns6I6U4L2Bjp0D8kLqZfCx1TGf7rzR5KAvnt+aVJtivGJd+ag==",
									ProcessAfter: 10,
								},
							},
						},
						"testClientUUID2": {
							LastSeen: time.Now(),
							Secrets: map[string]*Secret{
								"testSecretUUID2": {
									Key:          "YWdlLWVuY3J5cHRpb24ub3JnL3YxCi0+IG1sa2VtNzY4eDI1NTE5IG9HSFh2NkpYWHBmb1hvdVR1MDdnZ3hmeW5XdGZBN3ZLUmJPRmEvNWtNZDZobHhxekk2a3B1NVQzSTdzVU5PNkJUV0Q0ekJTR1hNN1pLa1lTZzBHRHFtL3BRdHJrelVhZlFOcTk3eXd4Vi8yMFNTcVg0N2I3d2FKQ3E4VkFxd3huWWpadGx6L3o0c3kvelZMbm9zdDJmYWN1dmFuWVh2Y1R5c0lpaWtyOUt5N1grQmJraEtFd1kzVEVyc2VRUFZ3cTI4Vm1mL09hVVZ0OHR3VW9pbUIrOE1JejY5N1V6WXlGT253NlVvb3NleE8wRE9PbklNZFZwLzBxN09lMTFBZks0N2pZVGlVbUN3VTBVYmxONENneHBHZDYwYlJwQ1dGSjFZV21CUmprdWUzbk1yd3lMTlRFNlJzL01qLy9mSHJMaDlvYmVrOGdCa2p4Y1VXa3hCZnVvNDcwZ2FnVmtuRFZzTXFTOXpaa3I4N05WT1VTdnY3a1pBaWUvMXhUZFVKcVZmMjh0aVJ0L0FpN0dSVmNaeWtvTzMxL1NDQ3Byb3dMYmcvNGpZZ254RmVxeFpIYncyYXYrb202WXZQSFVJQkNiRDZsdzlERmhuQnBEbUtPTkI5aE5CS3BmeUd3SmxxamJZT1N3M3JOdkFwY1lyMzdjaElDTXJ4aDJpNCs3bGZ0eDlzSkRlUXZhOGtSaEY3UThuZEY3engzYjVyL0hYbDM3cWtBZGwvWGV3ZCtQTWhQcm1BRVZDaVozVkRRbVRLWGRoeUU5TC9wNXdpOEtEUjQxWFFGdzJvd0h5dG9PcHVzT0FjdElPNWxIcisxdUg1T1lBK1dLM1E3K0dPTHJQSjViZ2dqZi9JOVVGY2RscU5jSHg3cG5TKzJhazJxTklaZTRxdkRzYnpBWVUxYld6Q3IvWXkvWmdEeU9CNlVPU0FYM1llZk9uZXJVWDBjaG54MzdLdVJ1ZUNSWXBPRHRYUFJRaThsdGVvdUNYT21HQWhnNVBZNkdkTjYzUjJTUmJnWTFhSzY0U3gxUWJEVTJ6TlpXaU5ETUU0VWZHNlFMVzd6NTFIM3Z6QUlPUVZXVW9MRmJNbWhUeDlNbUFOWXJXZm9jdDJWQ1dDVzR0WVNBb2NNT1RyVFhWNElwNEpkMVlsT0N4NXBXQUxWSGNmQ0I2OHZTWGN2WXZkeUNoMnMyaDlIdnhkM1gyWEdZaHZ4Q0xDVmx6MkcwaDdwT0ZLNVJTcHhrbWhBdldqMWVOVXdQTTZ0WXhJZmc2bS9FdTdpME9hMjVCY1BDMjVrMjJ2WGE3UjNPYXppb0srVWlYNTRmWVcyWDh6ZmFIMHlGbWVZNTloUDBGakw3bzNzOFdxRnliQTQ2WVh0UmxXdEc1TEE2VnE0Yk1wQlpheEg1Ykdkb2dsYStWb0FUMG5LeCtzVW5wZi9HU2ZkY0ZQeFlLWHB2R0RydEZuUm5hK1dGMjg5eldiV2orb25Pa1RsMldGZG95cEZrTG51aVlpOFJvdU9odTl3dXJvcEFWZmNiWDhhQm5Yc1JPL0F1dUZQdHduaG1Pc0NLbnVYTEUyWFgwZ2x5Nk5VZzM5M1ZDOUo1ckJBWkZVOEtVbXpXeVNhdk44enNWU25UY25aVDJKMWRSZVl5MjN1TjQvTlVYd1Bscm5YUCtQcUNlVmNRcUM0bEhjVENBTFppVW81dUROeGFVMjNXK3pGRWltNkZCNlNiVE9qckxVNWkyUmNzZkhlRUV1N1g4d0o3ZHFYTlY1Wjhod3NnUWdwL2hTOVpkb2Q1U0JjQ0xSQjFpZHhOZU1BdFEzcXkzNnVBL3l3ZFlLdFJFZjJzTDZPbVp2b08yenI4b0dXL3BnaGRPMWJhQXFYWSsyWk1MeXVZUVN1NEx2cnUyM1NrUUF1ZVVDK2UwUE9wenQ4MTJ1MEJpbHR0TjFUVGVIOUYzUDhUSDNYbDRmQ2VyM1hKMHg4b1BUQll5ZTNHandtSDhmZVMxVjZDdwpMT0hFTEhLekRwbjJ4WGVVYUZ5ZGdhdzl0c2J3WURVYzJ0RnBlU2JmOFFrCi0tLSBpcGU5SFpXcjNlZk54aHQyclZ6ajZXczlqUUxnR0o0R25BQ3FGWE5MenRjCljdPaFauFYwvtlkx0Jgac6xAXvCvCBmSeremWtIz+XiLDn7Mpw=",
									ProcessAfter: 10,
								},
							},
						},
					},
					key:               "AGE-SECRET-KEY-PQ-190A4FX5QWG7EZ8RNHL3VHC4V3KEYEEAUDHAZ5G63E27QMPCECCYSTSVX9M",
					secretProcessUnit: time.Hour,
				}
				return v
			},
			inputClientUUID: "testClientUUID",
			inputSecretUUID: "testSecretUUID",
			inputSecret: &Secret{
				Key:          "test2",
				ProcessAfter: 10,
			},
			expectedError: fmt.Errorf("secret testClientUUID/testSecretUUID already exists"),
		},
		{
			inputVault: func() *Vault {
				mockTime, err := time.Parse("2006-01-02T15:04:05.999999-07:00", "2025-03-26T14:55:40.119447+01:00")
				require.Nil(t, err)
				v := &Vault{
					savePath: "test_vault.json",
					data: map[string]*VaultData{
						"testClientUUID": {
							LastSeen: mockTime,
							Secrets: map[string]*Secret{
								"testSecretUUID": {
									Key:          "YWdlLWVuY3J5cHRpb24ub3JnL3YxCi0+IG1sa2VtNzY4eDI1NTE5IHlrdXYxNHc1RFRoQlNKTUxiUE1WL05XQ2RQcHdKVnkxV01ENnRYVEJyNmszOXFnNGFFVXBxbjdEVzFkVGlUcHpOUitWbUlKOEc4M1VsYUxoQkxmcGZnUkVIdExtTkpJaUlBV2F4eENBLzdvQXBrbGN3eWlPaURPdWpROHZucVNBQldEUEpuaDByWEdMWkpvUXhid09UWU5zUCs4angxaVRjaHFBUnM5OSt3K2oxY21XN3p1M09WS25yQ1N4RU02Zi94eldHcUxqRks5c0ZiNkQ4ZzdmL0xmdXIyRmtRZmZDVFFCMmJLK01FRHhhK2gwN0Z6Z0gyK1l3cnZPbmdLdjE0SzcwaEI4byt3WlJ4anU2akhYMUFIN0dQWnp2Rlh1QUd3amgyRXJndWRhcERpdk1WUko1NFNPZS9iekhobVg3dEdwTWM2MHNibmFLREN5NmIxRXlWT0VqNmVkbnFWd0Y5ZEZCaGwrSkc2R1ZYbmZCSUdVbFEvdTJpRFZINGhwbGtMNzNpZTJzcmQwVEtDSWJqOHgyYlpkMnhCTk5vNW04dk9NaFdvdGYyVVc5RWhLdmNDRE5zdHdSTVA1RjM3Y2NJRWNVa3FCWk56SW5rb0RYdVIvV0I4MHg2d1R0N3p3OHQvMzJ0ZTNuZEdtRkdrY21oQUFURFczRjRmeVpmeWd0OTFUTVE1bmpxeXN2TDRLUEEraHNNd25rRFpMRGFmbXFMaHNGbG4vb1JkSi9LbE5LVjhkbDJ2UWdvYkJkbTJoNEU4ZnBBVDlUZ3hqUW54T1I1bDRBQ0RtK013MEpWczBUWDNUbHlMRGhubnhBYWJMQXM0SnFnemhqQ01nOHhCd2FobHVCUkFkSW5PVEM4VlVkS1dJY1N3bElDOStFbVNvd216bmxDeDc4SWxZa2tWNk9xRk9Qc0djNmtOQXlCdVVzWkQ0cTBLaXh4Rmd0a3B6eWFjNm5pQWF5cFdVODAweVowZVA4bnVEMHQrNlJ0YjRjcVVaRzRGdmVubjB0VHdUYW5zZVd5MWVPM0Nla3p1dTJ6amh1V3RSVjdOc1BSeGkvTVczZFl4dVRKVUF6bFpyRGVhVE1LWXhrQzRWSUtKS05UUWJwdzEvTnEvRDAzMHNDMEU0VkpIOHg0V1VuMXJ5VVdsK2dPZTRISjlkTWhxN0FJbHZvcVV1NXpPZVlGRUZHdTNCUm8wNWJvdDluK0o2U0h4TmlvSzd2WUQ2QXgzL25MV1B0eVdPN3ZVeEE0eW5tTHliUENhNG9vWDljK2ZLMjcydHREeWdaYkxJYTFOUnI4djNMRGNCSjVXVkpPVjlPSzUvUVhnaWVteWxOSmZzRC90VHdyWmZSZ3dxWjkwUHVoSWhlNEw4N2NvdEV2dlRpanJKU2FTcnJyWWJUT295YzhCc2JvbTkxbjlSbmdnY0k2UWRHWk1Xb2E3cEdJNUxZa2lua3krcmlsdWN6YmRFYU1sVE94WTZXNU9CeitvVHUyNE1MbytQUDlIUXdZWGtqcXVYSkNSbDBnR3ZpRXRESU93STgvQTNweThkYkY0SWV0U2ZLaDJxVlFpa2RtUzJUMElkVE9hWi8yckZEKzBzMG1vV2lUODJ0T0VhWlNTcUNVVWd5TmRmNzVSSW12aFJYa0V5T2xFdy9EQ3JWVnM1WEorU0E4a3UySS9XL2d3YXc3aHlkVlFIc1ovWWozd2VYd2V0ZGtsTnhNcEpKdHJqNllobXE5WlFvK2kwelpDbzczb1JmN0haa0Q5Q3NwL2JuaW81UDRjb29Va0FIT2wwbVpERFRsVENsWllvRlUwUmI0NDFCS2hRU28xMTZvTEhGZWFxbjFMcDlXZ1FSRG5VTjBQWWFrdkl6RUJXSXZVQ2Z5M0lsMzFYY0pNMWxUWXRtQVVOSnBpcVJOMEpEY1d4OEhKV3Q0a2xydDhBSjY2REh5akc4c0lUVnUvRlJCUVY2b29XbjRqM2ZPS25QMFQ4VmYyakVEUQpERDgxc2kwZ0dMb1Btencya3hpZ0xyYVJYVlQ4M05hVnNnaWVCNGtDUU9vCi0tLSBYdWJDc0dsVFlrY1JBUHJYYUVqWU0xUVZOODR2MlpRKzBmaWlGQnZWcWhnCns6I6U4L2Bjp0D8kLqZfCx1TGf7rzR5KAvnt+aVJtivGJd+ag==",
									ProcessAfter: 10,
								},
							},
						},
						"testClientUUID2": {
							LastSeen: time.Now(),
							Secrets: map[string]*Secret{
								"testSecretUUID2": {
									Key:          "YWdlLWVuY3J5cHRpb24ub3JnL3YxCi0+IG1sa2VtNzY4eDI1NTE5IG9HSFh2NkpYWHBmb1hvdVR1MDdnZ3hmeW5XdGZBN3ZLUmJPRmEvNWtNZDZobHhxekk2a3B1NVQzSTdzVU5PNkJUV0Q0ekJTR1hNN1pLa1lTZzBHRHFtL3BRdHJrelVhZlFOcTk3eXd4Vi8yMFNTcVg0N2I3d2FKQ3E4VkFxd3huWWpadGx6L3o0c3kvelZMbm9zdDJmYWN1dmFuWVh2Y1R5c0lpaWtyOUt5N1grQmJraEtFd1kzVEVyc2VRUFZ3cTI4Vm1mL09hVVZ0OHR3VW9pbUIrOE1JejY5N1V6WXlGT253NlVvb3NleE8wRE9PbklNZFZwLzBxN09lMTFBZks0N2pZVGlVbUN3VTBVYmxONENneHBHZDYwYlJwQ1dGSjFZV21CUmprdWUzbk1yd3lMTlRFNlJzL01qLy9mSHJMaDlvYmVrOGdCa2p4Y1VXa3hCZnVvNDcwZ2FnVmtuRFZzTXFTOXpaa3I4N05WT1VTdnY3a1pBaWUvMXhUZFVKcVZmMjh0aVJ0L0FpN0dSVmNaeWtvTzMxL1NDQ3Byb3dMYmcvNGpZZ254RmVxeFpIYncyYXYrb202WXZQSFVJQkNiRDZsdzlERmhuQnBEbUtPTkI5aE5CS3BmeUd3SmxxamJZT1N3M3JOdkFwY1lyMzdjaElDTXJ4aDJpNCs3bGZ0eDlzSkRlUXZhOGtSaEY3UThuZEY3engzYjVyL0hYbDM3cWtBZGwvWGV3ZCtQTWhQcm1BRVZDaVozVkRRbVRLWGRoeUU5TC9wNXdpOEtEUjQxWFFGdzJvd0h5dG9PcHVzT0FjdElPNWxIcisxdUg1T1lBK1dLM1E3K0dPTHJQSjViZ2dqZi9JOVVGY2RscU5jSHg3cG5TKzJhazJxTklaZTRxdkRzYnpBWVUxYld6Q3IvWXkvWmdEeU9CNlVPU0FYM1llZk9uZXJVWDBjaG54MzdLdVJ1ZUNSWXBPRHRYUFJRaThsdGVvdUNYT21HQWhnNVBZNkdkTjYzUjJTUmJnWTFhSzY0U3gxUWJEVTJ6TlpXaU5ETUU0VWZHNlFMVzd6NTFIM3Z6QUlPUVZXVW9MRmJNbWhUeDlNbUFOWXJXZm9jdDJWQ1dDVzR0WVNBb2NNT1RyVFhWNElwNEpkMVlsT0N4NXBXQUxWSGNmQ0I2OHZTWGN2WXZkeUNoMnMyaDlIdnhkM1gyWEdZaHZ4Q0xDVmx6MkcwaDdwT0ZLNVJTcHhrbWhBdldqMWVOVXdQTTZ0WXhJZmc2bS9FdTdpME9hMjVCY1BDMjVrMjJ2WGE3UjNPYXppb0srVWlYNTRmWVcyWDh6ZmFIMHlGbWVZNTloUDBGakw3bzNzOFdxRnliQTQ2WVh0UmxXdEc1TEE2VnE0Yk1wQlpheEg1Ykdkb2dsYStWb0FUMG5LeCtzVW5wZi9HU2ZkY0ZQeFlLWHB2R0RydEZuUm5hK1dGMjg5eldiV2orb25Pa1RsMldGZG95cEZrTG51aVlpOFJvdU9odTl3dXJvcEFWZmNiWDhhQm5Yc1JPL0F1dUZQdHduaG1Pc0NLbnVYTEUyWFgwZ2x5Nk5VZzM5M1ZDOUo1ckJBWkZVOEtVbXpXeVNhdk44enNWU25UY25aVDJKMWRSZVl5MjN1TjQvTlVYd1Bscm5YUCtQcUNlVmNRcUM0bEhjVENBTFppVW81dUROeGFVMjNXK3pGRWltNkZCNlNiVE9qckxVNWkyUmNzZkhlRUV1N1g4d0o3ZHFYTlY1Wjhod3NnUWdwL2hTOVpkb2Q1U0JjQ0xSQjFpZHhOZU1BdFEzcXkzNnVBL3l3ZFlLdFJFZjJzTDZPbVp2b08yenI4b0dXL3BnaGRPMWJhQXFYWSsyWk1MeXVZUVN1NEx2cnUyM1NrUUF1ZVVDK2UwUE9wenQ4MTJ1MEJpbHR0TjFUVGVIOUYzUDhUSDNYbDRmQ2VyM1hKMHg4b1BUQll5ZTNHandtSDhmZVMxVjZDdwpMT0hFTEhLekRwbjJ4WGVVYUZ5ZGdhdzl0c2J3WURVYzJ0RnBlU2JmOFFrCi0tLSBpcGU5SFpXcjNlZk54aHQyclZ6ajZXczlqUUxnR0o0R25BQ3FGWE5MenRjCljdPaFauFYwvtlkx0Jgac6xAXvCvCBmSeremWtIz+XiLDn7Mpw=",
									ProcessAfter: 10,
								},
							},
						},
					},
					key:               "AGE-SECRET-KEY-PQ-190A4FX5QWG7EZ8RNHL3VHC4V3KEYEEAUDHAZ5G63E27QMPCECCYSTSVX9M",
					secretProcessUnit: time.Hour,
				}
				return v
			},
			inputClientUUID: "testClientUUID",
			inputSecretUUID: "testSecretUUID2",
			inputSecret: &Secret{
				Key:          "test2",
				ProcessAfter: 10,
			},
			mockCryptNewAge: func(string) (crypt.AgeInterface, error) {
				return nil, fmt.Errorf("mockCryptNewAge error")
			},
			expectedError: fmt.Errorf("mockCryptNewAge error"),
		},
		{
			inputVault: func() *Vault {
				mockTime, err := time.Parse("2006-01-02T15:04:05.999999-07:00", "2025-03-26T14:55:40.119447+01:00")
				require.Nil(t, err)
				v := &Vault{
					savePath: "test_vault.json",
					data: map[string]*VaultData{
						"testClientUUID": {
							LastSeen: mockTime,
							Secrets: map[string]*Secret{
								"testSecretUUID": {
									Key:          "YWdlLWVuY3J5cHRpb24ub3JnL3YxCi0+IG1sa2VtNzY4eDI1NTE5IHlrdXYxNHc1RFRoQlNKTUxiUE1WL05XQ2RQcHdKVnkxV01ENnRYVEJyNmszOXFnNGFFVXBxbjdEVzFkVGlUcHpOUitWbUlKOEc4M1VsYUxoQkxmcGZnUkVIdExtTkpJaUlBV2F4eENBLzdvQXBrbGN3eWlPaURPdWpROHZucVNBQldEUEpuaDByWEdMWkpvUXhid09UWU5zUCs4angxaVRjaHFBUnM5OSt3K2oxY21XN3p1M09WS25yQ1N4RU02Zi94eldHcUxqRks5c0ZiNkQ4ZzdmL0xmdXIyRmtRZmZDVFFCMmJLK01FRHhhK2gwN0Z6Z0gyK1l3cnZPbmdLdjE0SzcwaEI4byt3WlJ4anU2akhYMUFIN0dQWnp2Rlh1QUd3amgyRXJndWRhcERpdk1WUko1NFNPZS9iekhobVg3dEdwTWM2MHNibmFLREN5NmIxRXlWT0VqNmVkbnFWd0Y5ZEZCaGwrSkc2R1ZYbmZCSUdVbFEvdTJpRFZINGhwbGtMNzNpZTJzcmQwVEtDSWJqOHgyYlpkMnhCTk5vNW04dk9NaFdvdGYyVVc5RWhLdmNDRE5zdHdSTVA1RjM3Y2NJRWNVa3FCWk56SW5rb0RYdVIvV0I4MHg2d1R0N3p3OHQvMzJ0ZTNuZEdtRkdrY21oQUFURFczRjRmeVpmeWd0OTFUTVE1bmpxeXN2TDRLUEEraHNNd25rRFpMRGFmbXFMaHNGbG4vb1JkSi9LbE5LVjhkbDJ2UWdvYkJkbTJoNEU4ZnBBVDlUZ3hqUW54T1I1bDRBQ0RtK013MEpWczBUWDNUbHlMRGhubnhBYWJMQXM0SnFnemhqQ01nOHhCd2FobHVCUkFkSW5PVEM4VlVkS1dJY1N3bElDOStFbVNvd216bmxDeDc4SWxZa2tWNk9xRk9Qc0djNmtOQXlCdVVzWkQ0cTBLaXh4Rmd0a3B6eWFjNm5pQWF5cFdVODAweVowZVA4bnVEMHQrNlJ0YjRjcVVaRzRGdmVubjB0VHdUYW5zZVd5MWVPM0Nla3p1dTJ6amh1V3RSVjdOc1BSeGkvTVczZFl4dVRKVUF6bFpyRGVhVE1LWXhrQzRWSUtKS05UUWJwdzEvTnEvRDAzMHNDMEU0VkpIOHg0V1VuMXJ5VVdsK2dPZTRISjlkTWhxN0FJbHZvcVV1NXpPZVlGRUZHdTNCUm8wNWJvdDluK0o2U0h4TmlvSzd2WUQ2QXgzL25MV1B0eVdPN3ZVeEE0eW5tTHliUENhNG9vWDljK2ZLMjcydHREeWdaYkxJYTFOUnI4djNMRGNCSjVXVkpPVjlPSzUvUVhnaWVteWxOSmZzRC90VHdyWmZSZ3dxWjkwUHVoSWhlNEw4N2NvdEV2dlRpanJKU2FTcnJyWWJUT295YzhCc2JvbTkxbjlSbmdnY0k2UWRHWk1Xb2E3cEdJNUxZa2lua3krcmlsdWN6YmRFYU1sVE94WTZXNU9CeitvVHUyNE1MbytQUDlIUXdZWGtqcXVYSkNSbDBnR3ZpRXRESU93STgvQTNweThkYkY0SWV0U2ZLaDJxVlFpa2RtUzJUMElkVE9hWi8yckZEKzBzMG1vV2lUODJ0T0VhWlNTcUNVVWd5TmRmNzVSSW12aFJYa0V5T2xFdy9EQ3JWVnM1WEorU0E4a3UySS9XL2d3YXc3aHlkVlFIc1ovWWozd2VYd2V0ZGtsTnhNcEpKdHJqNllobXE5WlFvK2kwelpDbzczb1JmN0haa0Q5Q3NwL2JuaW81UDRjb29Va0FIT2wwbVpERFRsVENsWllvRlUwUmI0NDFCS2hRU28xMTZvTEhGZWFxbjFMcDlXZ1FSRG5VTjBQWWFrdkl6RUJXSXZVQ2Z5M0lsMzFYY0pNMWxUWXRtQVVOSnBpcVJOMEpEY1d4OEhKV3Q0a2xydDhBSjY2REh5akc4c0lUVnUvRlJCUVY2b29XbjRqM2ZPS25QMFQ4VmYyakVEUQpERDgxc2kwZ0dMb1Btencya3hpZ0xyYVJYVlQ4M05hVnNnaWVCNGtDUU9vCi0tLSBYdWJDc0dsVFlrY1JBUHJYYUVqWU0xUVZOODR2MlpRKzBmaWlGQnZWcWhnCns6I6U4L2Bjp0D8kLqZfCx1TGf7rzR5KAvnt+aVJtivGJd+ag==",
									ProcessAfter: 10,
								},
							},
						},
						"testClientUUID2": {
							LastSeen: time.Now(),
							Secrets: map[string]*Secret{
								"testSecretUUID2": {
									Key:          "YWdlLWVuY3J5cHRpb24ub3JnL3YxCi0+IG1sa2VtNzY4eDI1NTE5IG9HSFh2NkpYWHBmb1hvdVR1MDdnZ3hmeW5XdGZBN3ZLUmJPRmEvNWtNZDZobHhxekk2a3B1NVQzSTdzVU5PNkJUV0Q0ekJTR1hNN1pLa1lTZzBHRHFtL3BRdHJrelVhZlFOcTk3eXd4Vi8yMFNTcVg0N2I3d2FKQ3E4VkFxd3huWWpadGx6L3o0c3kvelZMbm9zdDJmYWN1dmFuWVh2Y1R5c0lpaWtyOUt5N1grQmJraEtFd1kzVEVyc2VRUFZ3cTI4Vm1mL09hVVZ0OHR3VW9pbUIrOE1JejY5N1V6WXlGT253NlVvb3NleE8wRE9PbklNZFZwLzBxN09lMTFBZks0N2pZVGlVbUN3VTBVYmxONENneHBHZDYwYlJwQ1dGSjFZV21CUmprdWUzbk1yd3lMTlRFNlJzL01qLy9mSHJMaDlvYmVrOGdCa2p4Y1VXa3hCZnVvNDcwZ2FnVmtuRFZzTXFTOXpaa3I4N05WT1VTdnY3a1pBaWUvMXhUZFVKcVZmMjh0aVJ0L0FpN0dSVmNaeWtvTzMxL1NDQ3Byb3dMYmcvNGpZZ254RmVxeFpIYncyYXYrb202WXZQSFVJQkNiRDZsdzlERmhuQnBEbUtPTkI5aE5CS3BmeUd3SmxxamJZT1N3M3JOdkFwY1lyMzdjaElDTXJ4aDJpNCs3bGZ0eDlzSkRlUXZhOGtSaEY3UThuZEY3engzYjVyL0hYbDM3cWtBZGwvWGV3ZCtQTWhQcm1BRVZDaVozVkRRbVRLWGRoeUU5TC9wNXdpOEtEUjQxWFFGdzJvd0h5dG9PcHVzT0FjdElPNWxIcisxdUg1T1lBK1dLM1E3K0dPTHJQSjViZ2dqZi9JOVVGY2RscU5jSHg3cG5TKzJhazJxTklaZTRxdkRzYnpBWVUxYld6Q3IvWXkvWmdEeU9CNlVPU0FYM1llZk9uZXJVWDBjaG54MzdLdVJ1ZUNSWXBPRHRYUFJRaThsdGVvdUNYT21HQWhnNVBZNkdkTjYzUjJTUmJnWTFhSzY0U3gxUWJEVTJ6TlpXaU5ETUU0VWZHNlFMVzd6NTFIM3Z6QUlPUVZXVW9MRmJNbWhUeDlNbUFOWXJXZm9jdDJWQ1dDVzR0WVNBb2NNT1RyVFhWNElwNEpkMVlsT0N4NXBXQUxWSGNmQ0I2OHZTWGN2WXZkeUNoMnMyaDlIdnhkM1gyWEdZaHZ4Q0xDVmx6MkcwaDdwT0ZLNVJTcHhrbWhBdldqMWVOVXdQTTZ0WXhJZmc2bS9FdTdpME9hMjVCY1BDMjVrMjJ2WGE3UjNPYXppb0srVWlYNTRmWVcyWDh6ZmFIMHlGbWVZNTloUDBGakw3bzNzOFdxRnliQTQ2WVh0UmxXdEc1TEE2VnE0Yk1wQlpheEg1Ykdkb2dsYStWb0FUMG5LeCtzVW5wZi9HU2ZkY0ZQeFlLWHB2R0RydEZuUm5hK1dGMjg5eldiV2orb25Pa1RsMldGZG95cEZrTG51aVlpOFJvdU9odTl3dXJvcEFWZmNiWDhhQm5Yc1JPL0F1dUZQdHduaG1Pc0NLbnVYTEUyWFgwZ2x5Nk5VZzM5M1ZDOUo1ckJBWkZVOEtVbXpXeVNhdk44enNWU25UY25aVDJKMWRSZVl5MjN1TjQvTlVYd1Bscm5YUCtQcUNlVmNRcUM0bEhjVENBTFppVW81dUROeGFVMjNXK3pGRWltNkZCNlNiVE9qckxVNWkyUmNzZkhlRUV1N1g4d0o3ZHFYTlY1Wjhod3NnUWdwL2hTOVpkb2Q1U0JjQ0xSQjFpZHhOZU1BdFEzcXkzNnVBL3l3ZFlLdFJFZjJzTDZPbVp2b08yenI4b0dXL3BnaGRPMWJhQXFYWSsyWk1MeXVZUVN1NEx2cnUyM1NrUUF1ZVVDK2UwUE9wenQ4MTJ1MEJpbHR0TjFUVGVIOUYzUDhUSDNYbDRmQ2VyM1hKMHg4b1BUQll5ZTNHandtSDhmZVMxVjZDdwpMT0hFTEhLekRwbjJ4WGVVYUZ5ZGdhdzl0c2J3WURVYzJ0RnBlU2JmOFFrCi0tLSBpcGU5SFpXcjNlZk54aHQyclZ6ajZXczlqUUxnR0o0R25BQ3FGWE5MenRjCljdPaFauFYwvtlkx0Jgac6xAXvCvCBmSeremWtIz+XiLDn7Mpw=",
									ProcessAfter: 10,
								},
							},
						},
					},
					key:               "AGE-SECRET-KEY-PQ-190A4FX5QWG7EZ8RNHL3VHC4V3KEYEEAUDHAZ5G63E27QMPCECCYSTSVX9M",
					secretProcessUnit: time.Hour,
				}
				return v
			},
			inputClientUUID: "testClientUUID",
			inputSecretUUID: "testSecretUUID2",
			inputSecret: &Secret{
				Key:          "test2",
				ProcessAfter: 10,
			},
			mockCryptNewAge: func(string) (crypt.AgeInterface, error) {
				c := new(mockCrypt)
				c.On("Encrypt", "test2").Return("", fmt.Errorf("mockCryptNewAge error"))
				return c, nil
			},
			expectedError: fmt.Errorf("mockCryptNewAge error"),
		},
		{
			inputVault: func() *Vault {
				mockTime, err := time.Parse("2006-01-02T15:04:05.999999-07:00", "2025-03-26T14:55:40.119447+01:00")
				require.Nil(t, err)
				v := &Vault{
					savePath: "test_vault.json",
					data: map[string]*VaultData{
						"testClientUUID": {
							LastSeen: mockTime,
							Secrets: map[string]*Secret{
								"testSecretUUID": {
									Key:          "YWdlLWVuY3J5cHRpb24ub3JnL3YxCi0+IG1sa2VtNzY4eDI1NTE5IHlrdXYxNHc1RFRoQlNKTUxiUE1WL05XQ2RQcHdKVnkxV01ENnRYVEJyNmszOXFnNGFFVXBxbjdEVzFkVGlUcHpOUitWbUlKOEc4M1VsYUxoQkxmcGZnUkVIdExtTkpJaUlBV2F4eENBLzdvQXBrbGN3eWlPaURPdWpROHZucVNBQldEUEpuaDByWEdMWkpvUXhid09UWU5zUCs4angxaVRjaHFBUnM5OSt3K2oxY21XN3p1M09WS25yQ1N4RU02Zi94eldHcUxqRks5c0ZiNkQ4ZzdmL0xmdXIyRmtRZmZDVFFCMmJLK01FRHhhK2gwN0Z6Z0gyK1l3cnZPbmdLdjE0SzcwaEI4byt3WlJ4anU2akhYMUFIN0dQWnp2Rlh1QUd3amgyRXJndWRhcERpdk1WUko1NFNPZS9iekhobVg3dEdwTWM2MHNibmFLREN5NmIxRXlWT0VqNmVkbnFWd0Y5ZEZCaGwrSkc2R1ZYbmZCSUdVbFEvdTJpRFZINGhwbGtMNzNpZTJzcmQwVEtDSWJqOHgyYlpkMnhCTk5vNW04dk9NaFdvdGYyVVc5RWhLdmNDRE5zdHdSTVA1RjM3Y2NJRWNVa3FCWk56SW5rb0RYdVIvV0I4MHg2d1R0N3p3OHQvMzJ0ZTNuZEdtRkdrY21oQUFURFczRjRmeVpmeWd0OTFUTVE1bmpxeXN2TDRLUEEraHNNd25rRFpMRGFmbXFMaHNGbG4vb1JkSi9LbE5LVjhkbDJ2UWdvYkJkbTJoNEU4ZnBBVDlUZ3hqUW54T1I1bDRBQ0RtK013MEpWczBUWDNUbHlMRGhubnhBYWJMQXM0SnFnemhqQ01nOHhCd2FobHVCUkFkSW5PVEM4VlVkS1dJY1N3bElDOStFbVNvd216bmxDeDc4SWxZa2tWNk9xRk9Qc0djNmtOQXlCdVVzWkQ0cTBLaXh4Rmd0a3B6eWFjNm5pQWF5cFdVODAweVowZVA4bnVEMHQrNlJ0YjRjcVVaRzRGdmVubjB0VHdUYW5zZVd5MWVPM0Nla3p1dTJ6amh1V3RSVjdOc1BSeGkvTVczZFl4dVRKVUF6bFpyRGVhVE1LWXhrQzRWSUtKS05UUWJwdzEvTnEvRDAzMHNDMEU0VkpIOHg0V1VuMXJ5VVdsK2dPZTRISjlkTWhxN0FJbHZvcVV1NXpPZVlGRUZHdTNCUm8wNWJvdDluK0o2U0h4TmlvSzd2WUQ2QXgzL25MV1B0eVdPN3ZVeEE0eW5tTHliUENhNG9vWDljK2ZLMjcydHREeWdaYkxJYTFOUnI4djNMRGNCSjVXVkpPVjlPSzUvUVhnaWVteWxOSmZzRC90VHdyWmZSZ3dxWjkwUHVoSWhlNEw4N2NvdEV2dlRpanJKU2FTcnJyWWJUT295YzhCc2JvbTkxbjlSbmdnY0k2UWRHWk1Xb2E3cEdJNUxZa2lua3krcmlsdWN6YmRFYU1sVE94WTZXNU9CeitvVHUyNE1MbytQUDlIUXdZWGtqcXVYSkNSbDBnR3ZpRXRESU93STgvQTNweThkYkY0SWV0U2ZLaDJxVlFpa2RtUzJUMElkVE9hWi8yckZEKzBzMG1vV2lUODJ0T0VhWlNTcUNVVWd5TmRmNzVSSW12aFJYa0V5T2xFdy9EQ3JWVnM1WEorU0E4a3UySS9XL2d3YXc3aHlkVlFIc1ovWWozd2VYd2V0ZGtsTnhNcEpKdHJqNllobXE5WlFvK2kwelpDbzczb1JmN0haa0Q5Q3NwL2JuaW81UDRjb29Va0FIT2wwbVpERFRsVENsWllvRlUwUmI0NDFCS2hRU28xMTZvTEhGZWFxbjFMcDlXZ1FSRG5VTjBQWWFrdkl6RUJXSXZVQ2Z5M0lsMzFYY0pNMWxUWXRtQVVOSnBpcVJOMEpEY1d4OEhKV3Q0a2xydDhBSjY2REh5akc4c0lUVnUvRlJCUVY2b29XbjRqM2ZPS25QMFQ4VmYyakVEUQpERDgxc2kwZ0dMb1Btencya3hpZ0xyYVJYVlQ4M05hVnNnaWVCNGtDUU9vCi0tLSBYdWJDc0dsVFlrY1JBUHJYYUVqWU0xUVZOODR2MlpRKzBmaWlGQnZWcWhnCns6I6U4L2Bjp0D8kLqZfCx1TGf7rzR5KAvnt+aVJtivGJd+ag==",
									ProcessAfter: 10,
								},
							},
						},
						"testClientUUID2": {
							LastSeen: time.Now(),
							Secrets: map[string]*Secret{
								"testSecretUUID2": {
									Key:          "YWdlLWVuY3J5cHRpb24ub3JnL3YxCi0+IG1sa2VtNzY4eDI1NTE5IG9HSFh2NkpYWHBmb1hvdVR1MDdnZ3hmeW5XdGZBN3ZLUmJPRmEvNWtNZDZobHhxekk2a3B1NVQzSTdzVU5PNkJUV0Q0ekJTR1hNN1pLa1lTZzBHRHFtL3BRdHJrelVhZlFOcTk3eXd4Vi8yMFNTcVg0N2I3d2FKQ3E4VkFxd3huWWpadGx6L3o0c3kvelZMbm9zdDJmYWN1dmFuWVh2Y1R5c0lpaWtyOUt5N1grQmJraEtFd1kzVEVyc2VRUFZ3cTI4Vm1mL09hVVZ0OHR3VW9pbUIrOE1JejY5N1V6WXlGT253NlVvb3NleE8wRE9PbklNZFZwLzBxN09lMTFBZks0N2pZVGlVbUN3VTBVYmxONENneHBHZDYwYlJwQ1dGSjFZV21CUmprdWUzbk1yd3lMTlRFNlJzL01qLy9mSHJMaDlvYmVrOGdCa2p4Y1VXa3hCZnVvNDcwZ2FnVmtuRFZzTXFTOXpaa3I4N05WT1VTdnY3a1pBaWUvMXhUZFVKcVZmMjh0aVJ0L0FpN0dSVmNaeWtvTzMxL1NDQ3Byb3dMYmcvNGpZZ254RmVxeFpIYncyYXYrb202WXZQSFVJQkNiRDZsdzlERmhuQnBEbUtPTkI5aE5CS3BmeUd3SmxxamJZT1N3M3JOdkFwY1lyMzdjaElDTXJ4aDJpNCs3bGZ0eDlzSkRlUXZhOGtSaEY3UThuZEY3engzYjVyL0hYbDM3cWtBZGwvWGV3ZCtQTWhQcm1BRVZDaVozVkRRbVRLWGRoeUU5TC9wNXdpOEtEUjQxWFFGdzJvd0h5dG9PcHVzT0FjdElPNWxIcisxdUg1T1lBK1dLM1E3K0dPTHJQSjViZ2dqZi9JOVVGY2RscU5jSHg3cG5TKzJhazJxTklaZTRxdkRzYnpBWVUxYld6Q3IvWXkvWmdEeU9CNlVPU0FYM1llZk9uZXJVWDBjaG54MzdLdVJ1ZUNSWXBPRHRYUFJRaThsdGVvdUNYT21HQWhnNVBZNkdkTjYzUjJTUmJnWTFhSzY0U3gxUWJEVTJ6TlpXaU5ETUU0VWZHNlFMVzd6NTFIM3Z6QUlPUVZXVW9MRmJNbWhUeDlNbUFOWXJXZm9jdDJWQ1dDVzR0WVNBb2NNT1RyVFhWNElwNEpkMVlsT0N4NXBXQUxWSGNmQ0I2OHZTWGN2WXZkeUNoMnMyaDlIdnhkM1gyWEdZaHZ4Q0xDVmx6MkcwaDdwT0ZLNVJTcHhrbWhBdldqMWVOVXdQTTZ0WXhJZmc2bS9FdTdpME9hMjVCY1BDMjVrMjJ2WGE3UjNPYXppb0srVWlYNTRmWVcyWDh6ZmFIMHlGbWVZNTloUDBGakw3bzNzOFdxRnliQTQ2WVh0UmxXdEc1TEE2VnE0Yk1wQlpheEg1Ykdkb2dsYStWb0FUMG5LeCtzVW5wZi9HU2ZkY0ZQeFlLWHB2R0RydEZuUm5hK1dGMjg5eldiV2orb25Pa1RsMldGZG95cEZrTG51aVlpOFJvdU9odTl3dXJvcEFWZmNiWDhhQm5Yc1JPL0F1dUZQdHduaG1Pc0NLbnVYTEUyWFgwZ2x5Nk5VZzM5M1ZDOUo1ckJBWkZVOEtVbXpXeVNhdk44enNWU25UY25aVDJKMWRSZVl5MjN1TjQvTlVYd1Bscm5YUCtQcUNlVmNRcUM0bEhjVENBTFppVW81dUROeGFVMjNXK3pGRWltNkZCNlNiVE9qckxVNWkyUmNzZkhlRUV1N1g4d0o3ZHFYTlY1Wjhod3NnUWdwL2hTOVpkb2Q1U0JjQ0xSQjFpZHhOZU1BdFEzcXkzNnVBL3l3ZFlLdFJFZjJzTDZPbVp2b08yenI4b0dXL3BnaGRPMWJhQXFYWSsyWk1MeXVZUVN1NEx2cnUyM1NrUUF1ZVVDK2UwUE9wenQ4MTJ1MEJpbHR0TjFUVGVIOUYzUDhUSDNYbDRmQ2VyM1hKMHg4b1BUQll5ZTNHandtSDhmZVMxVjZDdwpMT0hFTEhLekRwbjJ4WGVVYUZ5ZGdhdzl0c2J3WURVYzJ0RnBlU2JmOFFrCi0tLSBpcGU5SFpXcjNlZk54aHQyclZ6ajZXczlqUUxnR0o0R25BQ3FGWE5MenRjCljdPaFauFYwvtlkx0Jgac6xAXvCvCBmSeremWtIz+XiLDn7Mpw=",
									ProcessAfter: 10,
								},
							},
						},
					},
					key:               "AGE-SECRET-KEY-PQ-190A4FX5QWG7EZ8RNHL3VHC4V3KEYEEAUDHAZ5G63E27QMPCECCYSTSVX9M",
					secretProcessUnit: time.Hour,
				}
				return v
			},
			inputClientUUID: "testClientUUID",
			inputSecretUUID: "testSecretUUID2",
			inputSecret: &Secret{
				Key:          "test2",
				ProcessAfter: 10,
			},
			expectedSecret: &Secret{
				Key:            "test2",
				ProcessAfter:   10,
				EncryptionMeta: EncryptionMeta{Kind: "mlkem768x25519"},
			},
		},
	}
	vaultFile := "test_vault.json"
	os.Remove(vaultFile)
	defer os.Remove(vaultFile)
	for _, test := range tests {
		cryptNewAge = crypt.NewAge
		if test.mockCryptNewAge != nil {
			cryptNewAge = test.mockCryptNewAge
			defer func() {
				cryptNewAge = crypt.NewAge
			}()
		}
		v := test.inputVault()
		err := v.AddSecret(test.inputClientUUID, test.inputSecretUUID, test.inputSecret)
		require.Equal(t, test.expectedError, err)
		if err == nil {
			secret, err := v.GetSecret(test.inputClientUUID, test.inputSecretUUID)
			require.Nil(t, err)
			require.Equal(t, test.expectedSecret, secret)

			encryptedSecret, ok := v.data[test.inputClientUUID].Secrets[test.inputSecretUUID]
			require.True(t, ok)

			require.NotEqual(t, encryptedSecret.Key, secret.Key)
		}
	}
}

func TestDeleteSecret(t *testing.T) {
	tests := []struct {
		inputVault      func() *Vault
		inputClientUUID string
		inputSecretUUID string
		expectedSecrets map[string]*Secret
		expectedError   error
	}{
		{
			inputVault: func() *Vault {
				v := &Vault{
					savePath: "test_vault.json",
					data: map[string]*VaultData{
						"testClientUUID": {
							LastSeen: time.Now(),
							Secrets: map[string]*Secret{
								"testSecretUUID": {
									Key:          "test",
									ProcessAfter: 10,
								},
								"testSecretUUID2": {
									Key:          "test2",
									ProcessAfter: 10,
								},
							},
						},
						"testClientUUID2": {
							LastSeen: time.Now(),
							Secrets: map[string]*Secret{
								"testSecretUUID2": {
									Key:          "test2",
									ProcessAfter: 10,
								},
							},
						},
					},
					secretProcessUnit: time.Hour,
				}
				return v
			},
			inputClientUUID: "testClientUUID",
			inputSecretUUID: "testSecretUUID3",
			expectedError:   fmt.Errorf("secret testClientUUID/testSecretUUID3 is missing"),
			expectedSecrets: map[string]*Secret{
				"testSecretUUID": {
					Key:          "test",
					ProcessAfter: 10,
				},
				"testSecretUUID2": {
					Key:          "test2",
					ProcessAfter: 10,
				},
			},
		},
		{
			inputVault: func() *Vault {
				v := &Vault{
					savePath: "test_vault.json",
					data: map[string]*VaultData{
						"testClientUUID": {
							LastSeen: time.Now(),
							Secrets: map[string]*Secret{
								"testSecretUUID": {
									Key:          "test",
									ProcessAfter: 10,
								},
								"testSecretUUID2": {
									Key:          "test2",
									ProcessAfter: 10,
								},
							},
						},
						"testClientUUID2": {
							LastSeen: time.Now(),
							Secrets: map[string]*Secret{
								"testSecretUUID2": {
									Key:          "test2",
									ProcessAfter: 10,
								},
							},
						},
					},
					secretProcessUnit: time.Hour,
				}
				return v
			},
			inputClientUUID: "testClientUUID",
			inputSecretUUID: "testSecretUUID",
			expectedError:   fmt.Errorf("secret testClientUUID/testSecretUUID %w", ErrSecretNotReleased),
			expectedSecrets: map[string]*Secret{
				"testSecretUUID": {
					Key:          "test",
					ProcessAfter: 10,
				},
				"testSecretUUID2": {
					Key:          "test2",
					ProcessAfter: 10,
				},
			},
		},
		{
			inputVault: func() *Vault {
				now := time.Now()
				nowMinus9 := now.Add(-9 * time.Hour)
				v := &Vault{
					savePath: "test_vault.json",
					data: map[string]*VaultData{
						"testClientUUID": {
							LastSeen: nowMinus9,
							Secrets: map[string]*Secret{
								"testSecretUUID": {
									Key:          "test",
									ProcessAfter: 10,
								},
								"testSecretUUID2": {
									Key:          "test2",
									ProcessAfter: 10,
								},
							},
						},
						"testClientUUID2": {
							LastSeen: time.Now(),
							Secrets: map[string]*Secret{
								"testSecretUUID2": {
									Key:          "test2",
									ProcessAfter: 10,
								},
							},
						},
					},
					secretProcessUnit: time.Hour,
				}
				return v
			},
			inputClientUUID: "testClientUUID",
			inputSecretUUID: "testSecretUUID",
			expectedError:   fmt.Errorf("secret testClientUUID/testSecretUUID %w", ErrSecretNotReleased),
			expectedSecrets: map[string]*Secret{
				"testSecretUUID": {
					Key:          "test",
					ProcessAfter: 10,
				},
				"testSecretUUID2": {
					Key:          "test2",
					ProcessAfter: 10,
				},
			},
		},
		{
			inputVault: func() *Vault {
				now := time.Now()
				nowMinus11 := now.Add(-11 * time.Hour)
				v := &Vault{
					savePath: "test_vault.json",
					data: map[string]*VaultData{
						"testClientUUID": {
							LastSeen: nowMinus11,
							Secrets: map[string]*Secret{
								"testSecretUUID": {
									Key:          "test",
									ProcessAfter: 10,
								},
								"testSecretUUID2": {
									Key:          "test2",
									ProcessAfter: 10,
								},
							},
						},
						"testClientUUID2": {
							LastSeen: time.Now(),
							Secrets: map[string]*Secret{
								"testSecretUUID2": {
									Key:          "test2",
									ProcessAfter: 10,
								},
							},
						},
					},
					secretProcessUnit: time.Hour,
				}
				return v
			},
			inputClientUUID: "testClientUUID",
			inputSecretUUID: "testSecretUUID",
			expectedSecrets: map[string]*Secret{
				"testSecretUUID2": {
					Key:          "test2",
					ProcessAfter: 10,
				},
			},
		},
		{
			inputVault: func() *Vault {
				now := time.Now()
				nowMinus11 := now.Add(-11 * time.Hour)
				v := &Vault{
					savePath: "test_vault.json",
					data: map[string]*VaultData{
						"testClientUUID": {
							LastSeen: nowMinus11,
							Secrets: map[string]*Secret{
								"testSecretUUID": {
									Key:          "test",
									ProcessAfter: 10,
								},
							},
						},
						"testClientUUID2": {
							LastSeen: time.Now(),
							Secrets: map[string]*Secret{
								"testSecretUUID2": {
									Key:          "test2",
									ProcessAfter: 10,
								},
							},
						},
					},
					secretProcessUnit: time.Hour,
				}
				return v
			},
			inputClientUUID: "testClientUUID",
			inputSecretUUID: "testSecretUUID",
			expectedSecrets: map[string]*Secret{},
		},
		{
			inputVault: func() *Vault {
				return &Vault{
					savePath:          "test_vault.json",
					data:              map[string]*VaultData{},
					secretProcessUnit: time.Hour,
				}
			},
			inputClientUUID: "unknownClientUUID",
			inputSecretUUID: "testSecretUUID",
			expectedError:   fmt.Errorf("secret unknownClientUUID/testSecretUUID is missing"),
		},
	}
	vaultFile := "test_vault.json"
	os.Remove(vaultFile)
	defer os.Remove(vaultFile)
	for _, test := range tests {
		v := test.inputVault()
		err := v.DeleteSecret(test.inputClientUUID, test.inputSecretUUID)
		require.Equal(t, test.expectedError, err)
		if test.expectedSecrets == nil {
			require.NotContains(t, v.data, test.inputClientUUID)
		} else {
			require.Equal(t, test.expectedSecrets, v.data[test.inputClientUUID].Secrets)
		}
	}
}

func TestSave(t *testing.T) {
	tests := []struct {
		inputData       func() map[string]*VaultData
		expectedData    string
		mockAtomicWrite func(string, []byte, os.FileMode) error
		mockJsonMarshal func(any) ([]byte, error)
		shouldPanic     bool
	}{
		{
			inputData: func() map[string]*VaultData {
				return map[string]*VaultData{"fail": {Secrets: map[string]*Secret{}}}
			},
			mockJsonMarshal: func(any) ([]byte, error) { return nil, fmt.Errorf("mockJsonMarshal error") },
			shouldPanic:     true,
		},
		{
			inputData: func() map[string]*VaultData {
				mockTime, err := time.Parse("2006-01-02T15:04:05.999999-07:00", "2025-03-26T14:55:40.119447+01:00")
				require.Nil(t, err)
				d := map[string]*VaultData{
					"testClientUUID": {
						LastSeen: mockTime,
						Secrets: map[string]*Secret{
							"testSecret1": {
								Key:            "encrypted",
								ProcessAfter:   10,
								EncryptionMeta: EncryptionMeta{Kind: "mlkem768x25519"},
							},
							"testSecret2": {
								Key:            "encrypted2",
								ProcessAfter:   10,
								EncryptionMeta: EncryptionMeta{Kind: "mlkem768x25519"},
							},
						},
					},
				}
				return d
			},
			mockAtomicWrite: func(string, []byte, os.FileMode) error { return fmt.Errorf("mockAtomicWrite error") },
			shouldPanic:     true,
		},
		{
			inputData: func() map[string]*VaultData {
				mockTime, err := time.Parse("2006-01-02T15:04:05.999999-07:00", "2025-03-26T14:55:40.119447+01:00")
				require.Nil(t, err)
				d := map[string]*VaultData{
					"testClientUUID": {
						LastSeen: mockTime,
						Secrets: map[string]*Secret{
							"testSecret1": {
								Key:            "encrypted",
								ProcessAfter:   10,
								EncryptionMeta: EncryptionMeta{Kind: "mlkem768x25519"},
							},
							"testSecret2": {
								Key:            "encrypted2",
								ProcessAfter:   10,
								EncryptionMeta: EncryptionMeta{Kind: "mlkem768x25519"},
							},
						},
					},
					"testClientUUID2": {
						LastSeen: mockTime,
						Secrets: map[string]*Secret{
							"testSecret3": {
								Key:            "encrypted3",
								ProcessAfter:   10,
								EncryptionMeta: EncryptionMeta{Kind: "mlkem768x25519"},
							},
						},
					},
				}
				return d
			},
			expectedData: `{"testClientUUID":{"last_seen":"2025-03-26T14:55:40.119447+01:00","secrets":{"testSecret1":{"key":"encrypted","process_after":10,"encryption":{"kind":"mlkem768x25519"}},"testSecret2":{"key":"encrypted2","process_after":10,"encryption":{"kind":"mlkem768x25519"}}}},"testClientUUID2":{"last_seen":"2025-03-26T14:55:40.119447+01:00","secrets":{"testSecret3":{"key":"encrypted3","process_after":10,"encryption":{"kind":"mlkem768x25519"}}}}}`,
		},
		{
			inputData: func() map[string]*VaultData {
				return map[string]*VaultData{"fail": {Secrets: map[string]*Secret{}}}
			},
			mockAtomicWrite: func(string, []byte, os.FileMode) error {
				return fmt.Errorf("mockAtomicWrite write error")
			},
			shouldPanic: true,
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

		os.Remove("test_vault.json")
		defer os.Remove("test_vault.json")

		v := &Vault{
			data:     test.inputData(),
			savePath: "test_vault.json",
		}

		if test.shouldPanic {
			require.Panics(t, v.save)
		} else {
			v.save()
			data, err := os.ReadFile("test_vault.json")
			require.Nil(t, err)
			require.Equal(t, test.expectedData, string(data))
		}
	}
}

func TestAtomicWriteUsesRestrictivePermissions(t *testing.T) {
	path := "test_perms_vault.json"
	os.Remove(path)
	defer os.Remove(path)

	require.NoError(t, atomicWrite(path, []byte("{}"), 0600))

	info, err := os.Stat(path)
	require.NoError(t, err)
	require.Equal(t, os.FileMode(0600), info.Mode().Perm())

	// Open failure (missing directory) must surface as an error.
	require.Error(t, atomicWrite("nonexistent-dir/vault.json", []byte("{}"), 0600))
}

func TestNewTightensExistingFilePermissions(t *testing.T) {
	path := "test_perms_new_vault.json"
	os.Remove(path)
	defer os.Remove(path)

	// World-readable file left by an older version.
	require.NoError(t, os.WriteFile(path, []byte(`{}`), 0644))

	_, err := New(&Options{SavePath: path, SecretProcessUnit: time.Hour})
	require.NoError(t, err)

	info, err := os.Stat(path)
	require.NoError(t, err)
	require.Equal(t, os.FileMode(0600), info.Mode().Perm())
}

func TestNewChmodFailureIsNotFatal(t *testing.T) {
	path := "test_chmod_vault.json"
	os.Remove(path)
	defer os.Remove(path)

	require.NoError(t, os.WriteFile(path, []byte(`{}`), 0644))

	oldOsChmod := osChmod
	defer func() { osChmod = oldOsChmod }()
	osChmod = func(string, os.FileMode) error { return fmt.Errorf("mockOsChmod error") }

	_, err := New(&Options{SavePath: path, SecretProcessUnit: time.Hour})
	require.NoError(t, err)
}

func TestRotateKey(t *testing.T) {
	vaultFile := "test_rotate_vault.json"
	x25519Key := "AGE-SECRET-KEY-1WCXTESPDAL64QQLNE6SEHHSFQVHZ2KV7KR2XCLGQ0UFSUUJXP5AS84HFG0"
	x25519Key2 := "AGE-SECRET-KEY-1GEUMZFAZD42WGZFGATTTJHV4SURK8LU507QVCAKXKJP6UTFMJTCS0E3QJ4"
	hybrid, err := crypt.NewAge("")
	require.NoError(t, err)
	hybridKey := hybrid.GetPrivateKey()
	hybrid2, err := crypt.NewAge("")
	require.NoError(t, err)
	hybridKey2 := hybrid2.GetPrivateKey()
	lastSeen, err := time.Parse(time.RFC3339Nano, "2025-03-26T14:55:40.119447+01:00")
	require.NoError(t, err)

	// encryptVault returns vault file content with secrets (client -> secret -> plaintext) encrypted with key.
	encryptVault := func(key string, secrets map[string]map[string]string) string {
		c, err := crypt.NewAge(key)
		require.NoError(t, err)
		data := map[string]*VaultData{}
		for clientUUID, clientSecrets := range secrets {
			data[clientUUID] = &VaultData{LastSeen: lastSeen, Secrets: map[string]*Secret{}}
			for secretUUID, plaintext := range clientSecrets {
				encrypted, err := c.Encrypt(plaintext)
				require.NoError(t, err)
				data[clientUUID].Secrets[secretUUID] = &Secret{Key: encrypted, ProcessAfter: 10, EncryptionMeta: EncryptionMeta{Kind: c.Kind()}}
			}
		}
		out, err := json.Marshal(data)
		require.NoError(t, err)
		return string(out)
	}
	singleSecret := map[string]map[string]string{"testClientUUID": {"testSecret1": "action-private-key"}}
	multipleSecrets := map[string]map[string]string{
		"testClientUUID":  {"testSecret1": "action-private-key-1", "testSecret2": "action-private-key-2"},
		"testClientUUID2": {"testSecret3": "action-private-key-3"},
	}
	mockVault := `{"testClientUUID":{"last_seen":"2025-03-26T14:55:40.119447+01:00","secrets":{"testSecret1":{"key":"test","process_after":10}}}}`

	tests := []struct {
		vaultData             string
		inputOldKey           string
		inputNewKey           string
		mockCrypt             func() *mockCrypt
		mockJsonMarshal       func(any) ([]byte, error)
		mockAtomicWrite       func(string, []byte, os.FileMode) error
		expectedKind          string
		expectedSecrets       map[string]map[string]string
		expectedErrorContains string
	}{
		{
			vaultData:       encryptVault(x25519Key, singleSecret),
			inputOldKey:     x25519Key,
			inputNewKey:     hybridKey,
			expectedKind:    "mlkem768x25519",
			expectedSecrets: singleSecret,
		},
		{
			vaultData:       encryptVault(x25519Key, singleSecret),
			inputOldKey:     x25519Key,
			inputNewKey:     x25519Key2,
			expectedKind:    "X25519",
			expectedSecrets: singleSecret,
		},
		{
			vaultData:       encryptVault(hybridKey, singleSecret),
			inputOldKey:     hybridKey,
			inputNewKey:     hybridKey2,
			expectedKind:    "mlkem768x25519",
			expectedSecrets: singleSecret,
		},
		{
			vaultData:       encryptVault(hybridKey, multipleSecrets),
			inputOldKey:     hybridKey,
			inputNewKey:     hybridKey2,
			expectedKind:    "mlkem768x25519",
			expectedSecrets: multipleSecrets,
		},
		{
			inputOldKey:           hybridKey,
			inputNewKey:           hybridKey2,
			expectedErrorContains: "unable to open vault file",
		},
		{
			vaultData:             encryptVault(hybridKey, singleSecret),
			inputOldKey:           "invalid",
			inputNewKey:           hybridKey2,
			expectedErrorContains: "old key is invalid: unsupported key format",
		},
		{
			vaultData:             encryptVault(hybridKey, singleSecret),
			inputOldKey:           hybridKey,
			inputNewKey:           "invalid",
			expectedErrorContains: "new key is invalid: unsupported key format",
		},
		{
			vaultData:   mockVault,
			inputOldKey: hybridKey,
			inputNewKey: hybridKey2,
			mockCrypt: func() *mockCrypt {
				c := &mockCrypt{}
				c.On("Decrypt", "test").Return("decrypted", nil).Once()
				c.On("Decrypt", "test").Return("", fmt.Errorf("mockDecrypt error"))
				return c
			},
			expectedErrorContains: "unable to decrypt secret testClientUUID/testSecret1: mockDecrypt error",
		},
		{
			vaultData:   mockVault,
			inputOldKey: hybridKey,
			inputNewKey: hybridKey2,
			mockCrypt: func() *mockCrypt {
				c := &mockCrypt{}
				c.On("Decrypt", "test").Return("decrypted", nil)
				c.On("Encrypt", "decrypted").Return("", fmt.Errorf("mockEncrypt error"))
				return c
			},
			expectedErrorContains: "unable to encrypt secret testClientUUID/testSecret1: mockEncrypt error",
		},
		{
			vaultData:             encryptVault(hybridKey, singleSecret),
			inputOldKey:           hybridKey,
			inputNewKey:           hybridKey2,
			mockJsonMarshal:       func(any) ([]byte, error) { return nil, fmt.Errorf("mockJsonMarshal error") },
			expectedErrorContains: "unable to encode vault: mockJsonMarshal error",
		},
		{
			vaultData:             encryptVault(hybridKey, singleSecret),
			inputOldKey:           hybridKey,
			inputNewKey:           hybridKey2,
			mockAtomicWrite:       func(string, []byte, os.FileMode) error { return fmt.Errorf("mockAtomicWrite error") },
			expectedErrorContains: "unable to save vault: mockAtomicWrite error",
		},
	}
	oldAtomicWrite := atomicWrite
	defer func() {
		atomicWrite = oldAtomicWrite
		jsonMarshal = json.Marshal
		cryptNewAge = crypt.NewAge
	}()
	for _, test := range tests {
		os.Remove(vaultFile)
		defer os.Remove(vaultFile)
		if test.vaultData != "" {
			require.NoError(t, os.WriteFile(vaultFile, []byte(test.vaultData), 0600))
		}

		cryptNewAge = crypt.NewAge
		if test.mockCrypt != nil {
			c := test.mockCrypt()
			cryptNewAge = func(string) (crypt.AgeInterface, error) { return c, nil }
		}
		jsonMarshal = json.Marshal
		if test.mockJsonMarshal != nil {
			jsonMarshal = test.mockJsonMarshal
		}
		atomicWrite = oldAtomicWrite
		if test.mockAtomicWrite != nil {
			atomicWrite = test.mockAtomicWrite
		}

		err := RotateKey(vaultFile, test.inputOldKey, test.inputNewKey)
		cryptNewAge = crypt.NewAge
		jsonMarshal = json.Marshal
		atomicWrite = oldAtomicWrite
		if test.expectedErrorContains != "" {
			require.ErrorContains(t, err, test.expectedErrorContains)
			if test.vaultData != "" {
				data, err := os.ReadFile(vaultFile)
				require.NoError(t, err)
				require.Equal(t, test.vaultData, string(data))
			}
			continue
		}
		require.NoError(t, err)

		_, err = New(&Options{Key: test.inputOldKey, SavePath: vaultFile, SecretProcessUnit: time.Second})
		require.ErrorContains(t, err, "cannot be decrypted with the configured key")

		v, err := New(&Options{Key: test.inputNewKey, SavePath: vaultFile, SecretProcessUnit: time.Second})
		require.NoError(t, err)
		c, err := crypt.NewAge(test.inputNewKey)
		require.NoError(t, err)
		data := v.(*Vault).data
		require.Len(t, data, len(test.expectedSecrets))
		for clientUUID, clientSecrets := range test.expectedSecrets {
			require.True(t, lastSeen.Equal(data[clientUUID].LastSeen))
			require.Len(t, data[clientUUID].Secrets, len(clientSecrets))
			for secretUUID, plaintext := range clientSecrets {
				secret := data[clientUUID].Secrets[secretUUID]
				require.Equal(t, 10, secret.ProcessAfter)
				require.Equal(t, test.expectedKind, secret.EncryptionMeta.Kind)
				decrypted, err := c.Decrypt(secret.Key)
				require.NoError(t, err)
				require.Equal(t, plaintext, decrypted)
			}
		}
	}
}
