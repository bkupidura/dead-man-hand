package vault

import (
	"bytes"
	"log"
	"os"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestOptionsValidate(t *testing.T) {
	tests := []struct {
		inputOptions  *Options
		expectedError string
		expectedLog   string
	}{
		{
			inputOptions: &Options{
				SavePath: "vault.json",
				Key:      "AGE-SECRET-KEY-PQ-190A4FX5QWG7EZ8RNHL3VHC4V3KEYEEAUDHAZ5G63E27QMPCECCYSTSVX9M",
			},
		},
		{
			inputOptions: &Options{
				SavePath: "vault.json",
				Key:      "AGE-SECRET-KEY-1GEUMZFAZD42WGZFGATTTJHV4SURK8LU507QVCAKXKJP6UTFMJTCS0E3QJ4",
			},
			expectedLog: "vault.key is X25519, check https://github.com/bkupidura/dead-man-hand/wiki/Security#use-post-quantum-encryption",
		},
		{
			inputOptions: &Options{
				Key: "AGE-SECRET-KEY-PQ-190A4FX5QWG7EZ8RNHL3VHC4V3KEYEEAUDHAZ5G63E27QMPCECCYSTSVX9M",
			},
			expectedError: "vault.file is required",
		},
		{
			inputOptions: &Options{
				SavePath: "vault.json",
			},
			expectedError: "vault.key is required",
		},
		{
			inputOptions: &Options{
				SavePath: "vault.json",
				Key:      "not-a-valid-age-key",
			},
			expectedError: "vault.key must be a valid age private key",
		},
	}
	for _, test := range tests {
		logBuf := &bytes.Buffer{}
		log.SetOutput(logBuf)
		defer log.SetOutput(os.Stderr)

		err := test.inputOptions.Validate()
		if test.expectedError == "" {
			require.Nil(t, err)
		} else {
			require.NotNil(t, err)
			require.Equal(t, test.expectedError, err.Error())
		}
		if test.expectedLog == "" {
			require.NotContains(t, logBuf.String(), "post-quantum")
		} else {
			require.Contains(t, logBuf.String(), test.expectedLog)
		}
	}
}
