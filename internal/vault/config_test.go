package vault

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestOptionsValidate(t *testing.T) {
	tests := []struct {
		inputOptions  *Options
		expectedError string
	}{
		{
			inputOptions: &Options{
				SavePath: "vault.json",
				Key:      "AGE-SECRET-KEY-PQ-190A4FX5QWG7EZ8RNHL3VHC4V3KEYEEAUDHAZ5G63E27QMPCECCYSTSVX9M",
			},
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
		err := test.inputOptions.Validate()
		if test.expectedError == "" {
			require.Nil(t, err)
		} else {
			require.NotNil(t, err)
			require.Equal(t, test.expectedError, err.Error())
		}
	}
}
