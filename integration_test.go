//go:build integration
// +build integration

package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"dmh/internal/api"
	"dmh/internal/crypt"
	"dmh/internal/metric"
	"dmh/internal/state"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/stretchr/testify/require"
)

// Token hashes are used in test configs.
const (
	userBearerToken    = "example-bearer-token"
	vaultBearerToken   = "test-token"
	sigAuthBearerToken = "sig-auth-test-token"
)

// authRequest sends HTTP request with bearer token.
func authRequest(method string, url string, token string, body []byte) (*http.Response, error) {
	var reader io.Reader
	if body != nil {
		reader = bytes.NewBuffer(body)
	}
	req, err := http.NewRequest(method, url, reader)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	return http.DefaultClient.Do(req)
}

// syncBuffer is goroutine safe bytes.Buffer for capturing logs.
type syncBuffer struct {
	mtx sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mtx.Lock()
	defer b.mtx.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mtx.Lock()
	defer b.mtx.Unlock()
	return b.buf.String()
}

func TestDMH(t *testing.T) {
	stateFile := "integration_test_state.json"
	vaultFile := "integration_test_vault.json"
	configFile := "integration_test_config.yaml"
	clientUUID := "integration-test-client-uuid"
	requiredEnvs := map[string]string{"DMH_CONFIG_FILE": configFile, "DMH_COMPONENTS": "dmh,vault"}

	getActionsInterval = 1
	getActionsIntervalUnit = time.Second

	f, err := os.Create(stateFile)
	defer os.Remove(stateFile)
	require.Nil(t, err)
	defer f.Close()
	_, err = f.WriteString(fmt.Sprintf(`{"last_seen":"2025-03-26T14:55:40.119447+01:00","actions":[{"kind":"json_post","process_after":1,"min_interval":0,"comment":"missing-encryption-key-from-vault","data":"YWdlLWVuY3J5cHRpb24ub3JnL3YxCi0+IG1sa2VtNzY4eDI1NTE5IHd0amNwME0zbUU5bE1udDd2Ylg4Q25rUDR4KzM1aVNjR3VRYkRkSk9Mb3BMTGtnL0RBcWlIRzhNMDF6S3NsOE51c1ErSFExWTRNclMxQ3NIVVYrNjdVU1ZKTnZUSWZTM0JrMmI2cktxdm1yNjNyeVN3Z0NLZ0lONVhobnFUMUt4TEN1YnRKWmFDNGYzK1k2cWE0Vm1MUmgwR0dObWd5YmJLSVRabkkyZG8vWXBtNGUvWVZBSTBHcDFVQ3ZYaXN2dkIrRmJKbHhrNGduNUNCLzJtMjVMZFFXNldjcnY0dkNJc1dORGhJUUFlSmwvVXBJZEdoQ0dYR2xTeGt6TXAyQWRaYXU2QWFPeW1ycWdaVHZ1c3h0WnZydk1CcUI0VjNWUG5rK3E3dWtxM2ZKV1g2VUlDeW1qbGtoWmpJRGRROE55QVlxK2JLVG1jZUhLNHc5S0w4U09EN3l1WFB4K2hVWUJmdEdFOWEvRXdWOGFFSHJMYWVkUXg0b2VKM2d2c0Mva0RwMVBnNmFEWGtRTTlSWXZKWTRJeWwwYUlYT3ZaMktSV0lTdmM0dmt0SHJmUXJoUFlWWXdSMmE0Z3dRelA5U3dsb1NneThwTWJqNEllQS9XU0ZjcStoQVljSDFoSlBybmptYWNFbGwvVDl4Tm5FL0hEYnpxUzNTQ0JxWDY1bEp3azFzblcrMTFxamNHcEwrR21RN011U3ZKOGg5TzNGaEoxY01DTlJaZk9EalZCaWYvcUt0akROa3ZLZ2pob0NnK2FvT3VKMEFYR0YvWlpMdURnMEN5VHNTQWtLNWFCaUZGOGJKUTBZRS9QNDM5b0ozc0FJYVFKN2oyUm42eThOTGM5L1laQkJKb1BQRXZQdy9xWkpqdnMzV3NCS1owL1pzQ2d0THlLRHJhcFpTTzMrNFdmT1ZjbHRCQmhwdi9PaWp4UGZpblNQVTcrYTlMSGdvc3ZiMGhzT3lXS25kaGhGTXpsekErY1dXKzhBdHpON1libjNENFpNNWpscnI3UThCZGx5WXNSc3VKWHNMK3ZyWFVXVmdESDdOYkVpOFhRVDJHcFhWMWRyYU1PaTgwbi9yREVFMHFhS2N0QXZ5VGwvNnVyaWxjR0ROWWlwMHRPVVdvcnZBbGhRS2ZMWFhtdWh6RlVnalpYV29IanFVbkdrM0NkeFZDMUlodEhUTG9HbzB4YXlsVFQvSnpxNFN1MFNLb21RdU9qRjVtTlNqdERtZU1hNU1NSi9wallXVVZOWEw5a0FEVXd1WTE3UDR2S1l3ZnlRVkQySXpRNFpEMnB1bndUVGxJbXRZWHpIN3ZFeERUTGdHVTcxNCt5ZWxVeHhtbWd1Zkh6dUVXektkYy9BaXNVczRNQ2pFeE5FOGtIOTczY0hpdnVnalVNaDU2bTlaK0k2NngyU2dBQXQ3cjd0UVZBbFZOWUFScHJCWUJEK2NXSmdFWlBLNXllZGNYTkt3SjhSK0xKMmhmQjY3WXJtZHlkejV0V2pDTTdnakhtcVF5TkdXZ0pvQ0VRZUhZdjRzZEt2UnlKZ3N0L2lFWE5VKy94QVhaS3ZvSnUzdDQrOXpBdEdMendISVg2a2pVT3V0RUJMWUQ0WW1walVxcVVoSThrMnhHUnQ1REg4cmphRTZWVVI0cnhiMUd5VXpOTEF4bXNIMmdKZlpRTmdqdzlsdGQ0ZFVOLzZUcmtIeVhkNWNGYno0TXdJWmZvODlUcTNnMDBjeklNTzBKQTFSWlBKanZmR2h2R3NjR3RPU0cwWTl4QmxjZFRUcTZIOS9kenBPZmVxd09uMHV1MHdUUmlmMHJLcUxFKzVqMkJHajI1Qk4rSGxvdUorU1dIak16d2NJNzlDcnNRLzB4MXNZdmpkZ25JMHZCTWpFcThVN091SmdpTzk1Z2dSUWZSak5YUmFwN0cvcGUzS3dKbmM5MXVYS1JrYTJtTzhHY05jM2p6THZzelFqRXlhSU41Zm1nc2tXMDBMZ21JZwpNa24zTWgyc2JMWmlXbi9vemNMSENvelNVLzQxR01Jazlnb3dYcXRIRmNFCi0tLSArTlJPTVhZTDlaTFREQ2ZPeE9hNGc1MTFIRHNpUXErVFJqR2EvSXg3Y2dJChKnh0U+eACoqpODqbjYAj7u4i9EqqV0tXRcFsQ/hsLBjYDITyKCmfjzu9/b5iF9Q0A8kACN+8YIv9k0RQnPJfa5zw89ulZ+Db1DKn7UV6VBTal4AIrfdbHAjKFtdHxsGnHBZQb6bYH7SDebmxiZwVVhLKY=","uuid":"bf577b9d-26f4-4168-b8e4-0e1d692559ed","processed":0,"last_run":"0001-01-01T00:00:00Z","encryption":{"kind":"mlkem768x25519","vault_url":"http://127.0.0.1:8080/api/vault/store/%s/bf577b9d-26f4-4168-b8e4-0e1d692559ed"}},{"uuid":"9acc344e-a65b-4675-9723-5664c0e73c76","kind":"json_post","data":"YWdlLWVuY3J5cHRpb24ub3JnL3YxCi0+IG1sa2VtNzY4eDI1NTE5IGdLTGcxQmloUEpWaUhuUVdsV2hhR1BaWHRXbjFHd0Jybkp6S2tVVUlOV3ZLU21CbFdpblF3RVVtcnVRYkFqYklZaUNUMWdiSzhSTVo3YVRtMlRwejBrOU1nQk1pQ25UTVoxbnliZ0dzRHVPSXJBeXBsUlN5eW5CRTBUV3RBZFgwOVp2V2UxSEhKTmcyR0gyOWxwQmplRGd3WkFabFdUakNPaUx6MkhmSmJGZ1lCNE8rZk01cXFpZnlHMm1GZFZiNFN5ZmNiWkxPR2ZVd01HcE5IdUhia3VkbTZoM0ZyK0xob28va21lWjZYM0FJT0RtZVdvT1orL3RzVkhWMld6UlZhUWxKZlZYT0pnNURibEMra25CejR3RHRFQjFNM0VLV0hKZ0dZT25VQ1BVaVZHTGdweUUyNzUwNWRmazZxdU5pODVuQzUxd3pUcGZBeC8wMVc5WmFNdUpLc3p0TURRR1lFbGxieTFjWnJZcWw3anR5WE83MHM3YlQ1czNTRE5KVGdLaUduckFOdVlvYUc0R0NEeHY4OTJwRGs4d0Q3eVBvTkYxamVlYVJTL1lvOTJRTkNKR1F6WkRyWkJQUWFWbG10QzN0WkJBcEYwZzllaXMxKzMzUmtpUUQzM3phblplOVYrb002TzM2c09wNlRZL0wwL3BZd2VPYzBlVmZCQTdoZG14dHQvZUlHNllqZG1pK2pNRmdVUDdBaTUydWhVSWRGeXl0VFBET0dWNVJGSGhQZUpYcUFaVVFqSGQ3dGdUQ3ZFZE5HMFlVZTJkZkkzai9ib0RoTGZNRmpBVHV5YXYxaHRTaU9jSFh0QzM5Z1V2cGRGb2RlMnpHN1ZKTjZyUlpjN1c1N1R2cWhqeDRlZFdNQ1JsUzRRcWJsV3R6TXlqc1JNYjM0VFNUVWdkeXp3SFRqcWNMSnRqbHBNeWZ0UXFrTzU5Q05WVlNsdG1qNHg3SERiSHY5WGxKeVh3Z0VMMmxGU3B1V1owZlpNTVFpL09UOGVMNmxTMmlWQ0N4QVhBaDY0a3p3MXRKUm9RekJHS29wd3ptNzd6MkVpamp0dDVpS1owYzJmL0xUekFuYzZyc3BQRzdCNWpyVmhia1NkcVo2R1hRaU9HcVppMjFsK08vdVMrZVFyYXNZMzlCSmpkbUNFQ0lnaFZVNVNMamFwWnd2VEV4RW1IVmFHZDFZUVhNR3NkbkgrSDNSdHU2cExKM3VKYjJXZnZtNnBMeTBrbzJmaXNCNGNINnY2dXllR1k2RzNJQzBhSFA5RnZJak0xLytOaEZHeW0yRjRLSkgzVW5HNDUybGh2UktwT0RibldQT3FFQStFdlRNSkNRTG1MaDhCTUt6OWRxRDVTS3lKa1YvcTFHOEIrSUNEZGNDTllEZGY1KzlKNUZmV0NpKzFaVkExeXY2NEdhZmtibGFLVFZnUVlvZGxUR0N5NzNzVXB6VHdEMDl1MTZNdGlxQlV6c3ZxQ0Y5bSs4QWpPQ21Bdk83WXNKZkVhZDhjYWtHTWR1b0t0RVpSSEtrQ3VZeGh3NWViN0YwYnhISllZWXp5SlFOVldReGpGM0NNeU5CYjFLU2xqa0NLbFJoVTl0OUJUWWtJZjlOZzFCOWtib2I0WkprTU4zVTFGdWVHR0pwUjFaS3o0VnBjTTVmOEplV1ROVi8rYmRIQ0pmNXhKTHk1Q25ueDM5WVdwSy92c0dtYnh2dFBvM1hsM3RiT2JqR01jWlRPeTduY2V0WnBEVEhCMUNEdm1YREszOFI0RVRuTXJQNmZEdElGLzQ1dWZuMTN6SDB5Z2MxYVg4SzZsKzJZdUZZU2hZb3l1V0N0cVI5eS9wTzc0UU1VbHYrSW9jUys1eURZV2JjNnd3bitnQ0F5SVNhZmI5WnVkazV1NlhuUWkwekxuMUdPa3FmSlIvMitLbzRXamZZQ21IV2p0eTJWT0QvRFVxZGh5L0M3dWRwZzk0M0JPc2hzcUxvbnFEa2NKdjFIbEJGdwpBYTlhNTRkOEY5czE0MXhRTWxwME81eGhta0wxeFVGeVBTRlJGT291Nk1nCi0tLSBTNTRGaG1JWmtTUEwzdTBRb0NiT1lRVnZON1FQOTBkSlJNdUVZaXpuRmU4Ctn8YKrToZgfLMnvYMh3szRCUyfPcs82uGT962xPvBprdsyDP0cxOyDO4lp4ZrG3Ra4RNcmCXt+ZBBHEuh7jyOsUy/xnaNUBl9cWQ/qMHJaKsbPzWfXjoWIinOaglvrtfqBcls75FRrQEotL0KvKh/Ykr4kGzq/9+Osn9eOOq9+lbR9fVsY87uHvQj9m610NYV3fpPNUClxardX19AvTfGLWfhXgjOICjgL6r5LOhVTJNS46FJ7Cg+1ytQ==","process_after":1,"comment":"","processed":0, "encryption": {"kind":"mlkem768x25519","vault_url":"http://127.0.0.1:8080/api/vault/store/%s/9acc344e-a65b-4675-9723-5664c0e73c76"}},{"uuid":"7df7c024-d0a8-4183-83fa-373ea4a7735a","kind":"json_post","data":"YWdlLWVuY3J5cHRpb24ub3JnL3YxCi0+IG1sa2VtNzY4eDI1NTE5IFpoK0E5N1FhYWxLN3VDMisvWXFCUHFkU3o0WmtWOE5yMUNXR2VJZjR3WEwwRjF0YUdEWUpXM1RxWEVnUVlaS1huMmFMcXBhUzRVOEgwME1YK01oSFpPZDlHb1lmK0FnUGxVMEZuS2xLVUprdkNOb0tPbFZwdVBQRkQzOUc3bk40SldzWHRyNE96RVR2YjVnWGRRemJ5ZkZFb3hVTEZlS3l2MEZDdGp4K05WcXhucEUwMFZZZHRKb0EwYXNpTE5iZ2N4N3Z3R1ZFOGkyVU5pYVlTYitmRnhmS3BMeXpiZFhudUo5UnQ1Q2djUm9TcG5GTlpENEhxOHpnRkZjVmcza2ZXcHBOTnJrUkxSNEQ5ZkdyejliS0E0RHVWb3RlcFFTYzlmT2tRMjNkOU90dFN6dS9YYlEyWVJiTWZYTm8yelJLdStIL2hkbzZYdlAzSXUwbDdMWTZmS0RLRjh5c20vTytkUFd0dVRsSk1JU2EzY1BTTkFITTNsUzBCNDhZV2ZkUTBGaUx1WVJqYVhpcUQrdTM2RDRLRGNMR2VncnNWMkc1blpmVlhZYVFGR0trYVZnSDZQeWxFV25xeWF5VzZsdTA4WEpHTUFPNkVDZ3FYUzZkWWhYa0RuajVleVNST1hDa1EzYldYKy8zbnk4OTZIWllPY2ozMXBRM3YxcGVLZ0xCMjVTRk1zeUxGNWwveHZmcHcxY2lVOUdOc1QrK01WUFpBSW9JMFVDRmVieXJMMTZSUzBsQWRscDJtL1BFRlU2L1hObUNxTjA2ZVl5dHV5azlRVXhQanVhK3VzWFVXQ3YwdDl2VnhVOThXYWJwNGR4dXF5TjJiN2E2NVFmZmNBRDB6SzNoc0hNOGIwT25CODk5cGlPZVdFQUIwZG1rbFdDdC9KYVJwWGFVbE8wVktFdTFyK1hKRHRYNVR6M2JRQ1g2N09jTnljQ1pXMi9iS2pEVmVIZ0Qya3BnMThuU2xuLzVCOEV5WkxJeW4xZWFxdjRaQnVEaC9HU3hkbHE4OHlTeE5CUzh1b1Jpa1hDekcvamJJMDYwTTFjZXUrdU43ZGgzRGFFc2gzMCtlQnlWL2N5azA5eVF4K2FVUHM4TjQ5UnE4dXFVbVU4blF6dGFZRWRlYkVlTDBLaVB6MFNKYmlpakdyWlhRQ1ZHZkpIaGlKMWYvVnFUaDFQcEZBR1FMQ3BHUk4yZHN0eE4zaEdWVDFJbWU3SzFsTHJkK0ZFT0h0VVF2dXViWGNKSFZxLzBQYmtFaGtDTnNMMmNqaWJTTms0TnJad05lakRGZmFhdnFCR2xSMEkydlliR2E1RzdpTkpNZWlaQ1Znd1Zjd3M4cVZvYXZUd3NrcDU3U0VaODdtQWxFK1pma0tMVEh5WWxMSVdHOUZYalI4eWhCcFJwZnNqd2hwSjRvMVYwa1I1ODVkTW5Vb0ozbndjbXNlYytrS3NuQTBYKzZUTnhSV2JOa01XU3RCV1gwR0xNSWlOSWIrdGFSMittMStqV2NrbGJlNVY2dVp0bmgzZUU3cElSSnJEODIvNGZ3Ull6QmdrcElBc2xYdWs1dU1mRGlFY0Q0TWZLNHRPUk9KR2c4ZXpJV05WTHpFTG9HWWlQOVBNTWsvcXhPWTdQNXZ1a1lJaTZpcnhQMUFOUmFZMjBXWmNVaGIzK3hmYVo1M2sxTldYbE4xcEJwVkxybmNmbDRiWTlhc21aZkJsY2VsQ05NQVFyWVJNL2V6cjhHOVd5M25zMEgvRGVUVi9udzJRL0dTREZHTk5NbnJxejNFK1Y5SmxIUUVHcTRsYnRnUktnUzcxa0NuQTV1cnJlbkJCOTBVdjIyTE4wdzVmbzA0SC83QmJtOCthV1hLZzM2RngwM3g5TjdCNFJERTNYN2Y3RHJHa2pYL3dBR2F4Y2x1c3c3MHVvVThkYzkrL1kvRGRWRzJxbDAzdnFBTCtSRWxROXZHcUtjWGQwaE4rdlY4a0VDL1FjcHFUclRXTUZCZwo4MHNybC9hdFFkZnU4STFvL0ZQNkViQjVkbzZKRmxuakNKNndVR2crTHVJCi0tLSBkekJ4OFJmYWwwNmtRQVViWEVWV0YrQWhRbFZrWkhYckVvcHJZVG93WUpNCtgE7DLCwqGUveo+825HgoxxPIH2+nCJXijgAnUxK41MXUyLUD5wTYNhL+Kz/8iRhbiqtRvvciYOuMrpnnXVBT3t0Y6ZOMyuFd03XoA+HdP+ZqfiI0Zh89DhyHfLqvB7NlhMdiZeD+7ZpZyOUrZDnJq/jOmFSql1AXFZjX77Ff6wJ7ptcGqHpILMv0JY70PKcR/A97kKtO2jNFOvgGz5isol2cU=","process_after":10,"comment":"test","processed":2, "encryption": {"kind":"mlkem768x25519","vault_url":"http://127.0.0.1:8080/api/vault/store/%s/7df7c024-d0a8-4183-83fa-373ea4a7735a"}}]}`, clientUUID, clientUUID, clientUUID))
	require.Nil(t, err)

	f, err = os.Create(vaultFile)
	defer os.Remove(vaultFile)
	require.Nil(t, err)
	defer f.Close()
	_, err = f.WriteString(fmt.Sprintf(`{"%s":{"last_seen": "2025-03-26T14:55:40.119447+01:00", "secrets": {"9acc344e-a65b-4675-9723-5664c0e73c76": {"key": "YWdlLWVuY3J5cHRpb24ub3JnL3YxCi0+IG1sa2VtNzY4eDI1NTE5IGc2TlVvaDIzZE9VUHZEWWdiMUN1c1VuWHBJREZFaERYNVJHekwzTklyTkJCMkV6RE0zYVFrRFNkNlMrc3JaMVRSN3k3dk91V21FN0dZckVQcGpHMUg5M2dPWThBeUdpcW9aUHArbUZBVENyWnc1V3ArQnA3UVZvM3NqNzVsNE1ueVBZMDR3VG1xNkdVdm8zKy80RVFpRFhueUtjdmloMXE0MVBrSkV0ZUhJTEdkUDY0OFVVY3AvaFBLSTNkK25XMXBrMGJ0YlF3Y0pWVjROTE1SR3JzMmU5NDlYQk5LcUg0QVo2RCtuckhQMkUxS3BIdUxJMURNL2NBLzc5M2JCOG10V2xTc2xFSGswVmxpSG5yTGNQRFg1T3h3VGg5ZnlwSlZ0bXlrbTZ2SFZ4RUNtWXhFTGozVEpveFpaVEZkd2JURE9WQ0dNQ1pibFE0OEVHSnZMVlZhdkxGVDFmMmgwT0RGdEtXR0h4TUgrb1BXK290VTdQVlRUVFB0dFVseGtyYjFYVHBoZi9LNkZlbC9SeDA2VnduQTl3V3lrSVVVUmJiRVRGeklmVXNBbHNCSXBiVDBzd3dpTWhXN1ZPSjJxYzZCWW9Rc25rVHg2QU1lUlpPRDFBSDBkSEg4ZmdKODNaZ0o0M2Z3M3AzZVZ5OStPeDBxU0xmYnZveUd6V1R1WDV2WXdRMCtoMDZHVWNyTG9WbURheTF0R2tsTW04V252RVdWaldHTXk3SW9HdFprWkFpMHcweWRyejI3U3lYbHNseVBpeHB4d1NYbXF2R3N4M0JyMEhCMjQ3YXpIbVhTaHdWckgxVlNSeUYvdlcwZ0FlV0dnUldMZ283eEZUa1VOcS9YT0VJekxkWGxxSFRBYTdPVmU3L1h5Z3hzZmNIWFFwRnlpbGV4RklkZktCZlRmV3dKckJHL29pd3hjT3ZrblBTdnl4VFlXOUVaalhDNk95dzZEWHpGRVArZ1lXWnBnQXNGV2VybUQwWExRZGQvM2Yra3VmdDI2MDV4MnFIK2RqaUh1VDE0K2tZZkJQMzBLQnY2SHhqblVOMmgybDk3TlpNbE5VL1FUNjNzOC85eGt0QzV5UzA0c3RvMzE2R2RCd1ZlU2VNNm5YK0Q3eGM5R1lrUzZ3QnVMaUcwUDlBR0dhZ09PWlp4ZmlzT1A5WEVuajUzUVoyYkNEZlpHOEFSdHhxK1VYV28vUjB0SHRBWVNWOVNvYkt6SGRHZEdwc21obndBaUY4Y0tBWStVYVZqYk1uTGZ1aUY4QTFoYjlEbW1aSjUydnhBNmdYNU16dkFsUW9RWmdJZGdkTEs2czBDQ2Vrb0E0S2xVRUhxSWV6RzZBNUFiKzNjT01jTitTTmwvZkJWTkRwcXIzeFB2ZUkrdGs1TnJneWFQRWdTUVNFUnRSY3RTWWhtY2JwazU0cDR2VzZCZGE5KzY5aGhLM3E2OGdLQmlFWXZSY3ladDZRMHhzRVB6VmlZQW9OaER2YlY3a3l4YkdoTUxWRDIwc1djYkZvemhYSThSeHloVlZtN2YwenFEZTdCbnZvTmlZaFZ5Rkp4UjA3L3pnSXhWQW4yeStBNEF0Nkp1eXhsSjJTNks5SlRPN25LajE4MXpJR1RwY1ROM1htL3VzdGpJVUNoQ1dFMDlMYTI5TW53L25uTGx6L0hiSTI5Mm82NXhiNzhPN2tOU08vOUg1c1ZpMThhTm1HTGYxSHczRDMwRDZGcDU3bWhSV1czdmhsRm9hcXhOMzZBMWF5Qm5Ib2FUU1ZZSGRZanpXcWVFK3N5eS81Wi82TDlrZXNtbEl2cG1wWjYyWjRzOXlIT0tRMkV1aEdMcUFKWmQ4UEE1NTVXb25UN3A2SFVqZ3FlT1ZDSXFxaFBEWjVQTHM1TEo0ZFZ6TW8zSzBtTHBqQWxhM0tCVmw1Z1BIR1FXVGhwaXI4TlRXM1pVV1FGT0lkOTFCWWxaQ1pqNFA1U0hQN2ptWGNCbkFuYWhPM003bzdOZwpNaTBMaGZ2TXZtN0o3d3pFZE9na3hOSDJZTGd3WmcwVE4ySDhCa0RFTitZCi0tLSBjbG9tMXpZUEduZTRTL0dyKzhVcDU1VDRwNWJOVjdvUnJvQ1phUHFJaWxRCrV1aYw0JYJhRDFR92RC/1ZwWxoLi0Syrsp2GxjX9v9I0+2Iyy9GGe9sVcU8xONPRdgSx8GlCSO7X0C/S8Ffl5tehN2nrNyT1a8LhP8zlpFH409IfZyWURAggryYk7b/V/Y5TYqIi592dRY+h+8=", "process_after": 1, "encryption": {"kind": "mlkem768x25519"}}}}}`, clientUUID))
	require.Nil(t, err)

	f, err = os.Create(configFile)
	defer os.Remove(configFile)
	require.Nil(t, err)
	defer f.Close()
	_, err = f.WriteString(fmt.Sprintf(`
    components:
      - dmh
      - vault
    auth:
      anonymous_scope:
        - metrics
      bearer:
        token:
          - name: user
            hash: 6e529315274fd842da9323d9af0805bbef21bd90d2cb30b3cab8fab882d20067
            scope:
              - api:action
              - api:alive
          - name: vault-client
            hash: 4c5dc9b7708905f77f5e5d16316b5dfb425e68cb326dcd55a860e90a7707031e
            scope:
              - api:vault
          - name: sig-auth-test
            hash: 91d8f5e25c6eca5e85822c8860e886773162fb982946b59f0400e8a26e66e7a2
            scope:
              - api:action
              - alive
      signed_url:
        secret: integration-test-signed-url-secret
    vault:
      key: AGE-SECRET-KEY-PQ-190A4FX5QWG7EZ8RNHL3VHC4V3KEYEEAUDHAZ5G63E27QMPCECCYSTSVX9M
      file: %s
    state:
      file: %s
    action:
      process_unit: second
    remote_vault:
      url: http://127.0.0.1:8080
      client_uuid: %s
      token: test-token
    execute:
      plugin:
        bulksms:
          routing_group: standard
          token:
            id: test-id
            secret: test-secret
        mail:
          server: 127.0.0.1
          from: dmh@example.com
    `, vaultFile, stateFile, clientUUID))
	require.Nil(t, err)

	for k, v := range requiredEnvs {
		err := os.Setenv(k, v)
		require.Nil(t, err)
		defer os.Unsetenv(k)
	}

	hitEndpoint := map[string]*atomic.Int32{
		"/alive":                 new(atomic.Int32),
		"/test":                  new(atomic.Int32),
		"/action/once":           new(atomic.Int32),
		"/action/test":           new(atomic.Int32),
		"/action/min_interval":   new(atomic.Int32),
		"/action/fail":           new(atomic.Int32),
		"/action/never_executed": new(atomic.Int32),
		"/action/missing_key":    new(atomic.Int32),
		"/action/sig_auth":       new(atomic.Int32),
	}
	// Lets start fake server which can be used by Actions.
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		require.Nil(t, err)

		if counter, ok := hitEndpoint[r.URL.RequestURI()]; ok {
			counter.Add(1)
		}

		if r.URL.RequestURI() == "/alive" {
			require.Equal(t, `{"field1":"alive-test"}`, string(body))
			require.Equal(t, "alive", r.Header.Get("type"))
		} else if r.URL.RequestURI() == "/test" {
			require.Equal(t, `{"key1": "value1", "key2": true}`, string(body))
			require.Equal(t, "test", r.Header.Get("header1"))
			require.Equal(t, "test2", r.Header.Get("header2"))
		} else if r.URL.RequestURI() == "/action/once" {
			require.Equal(t, `{"key1":"value1"}`, string(body))
		} else if r.URL.RequestURI() == "/action/test" {
			require.Equal(t, `{"key1":"value1", "key2": "action/test"}`, string(body))
			require.Equal(t, "test1", r.Header.Get("header3"))
			require.Equal(t, "test2", r.Header.Get("header4"))
		} else if r.URL.RequestURI() == "/action/min_interval" {
			require.Equal(t, `{"key1":"value1","key2":"action/min_interval"}`, string(body))
			require.Equal(t, "test1", r.Header.Get("header3"))
			require.Equal(t, "test2", r.Header.Get("header4"))
		} else if r.URL.RequestURI() == "/action/sig_auth" {
			require.Regexp(t, `^\{"link":"https://dmh\.example\.com/alive\?e=[0-9a-z]+&s=[A-Za-z0-9_-]+"\}$`, string(body))
		} else if r.URL.RequestURI() == "/action/fail" {
			require.Equal(t, `{"key1":"fail"}`, string(body))
			w.WriteHeader(http.StatusInternalServerError)
			return
		} else {
			require.FailNow(t, fmt.Sprintf("unexpected request to %s", r.URL))
		}
		w.WriteHeader(http.StatusOK)
	})
	s := httptest.NewUnstartedServer(handler)
	l, err := net.Listen("tcp", "127.0.0.1:9090")
	require.Nil(t, err)
	s.Listener = l
	s.Start()
	defer s.Close()

	go main()
	time.Sleep(1 * time.Second)

	// Lets add new alive Action
	action := &state.Action{
		Kind:         "json_post",
		ProcessAfter: 1,
		MinInterval:  4,
		Comment:      "alive",
		Data:         `{"url":"http://127.0.0.1:9090/alive","data":{"field1":"alive-test"},"headers":{"type":"alive"},"success_code":[200]}`,
	}

	actionJson, err := json.Marshal(action)
	require.Nil(t, err)

	resp, err := authRequest("POST", "http://127.0.0.1:8080/api/action/store", userBearerToken, actionJson)
	require.Nil(t, err)
	defer resp.Body.Close()
	require.Equal(t, http.StatusCreated, resp.StatusCode)

	// Lets give alive probe some time to run
	time.Sleep(3 * time.Second)

	// Lets check that request without token is rejected
	resp, err = http.Get("http://127.0.0.1:8080/api/action/store")
	require.Nil(t, err)
	defer resp.Body.Close()
	require.Equal(t, http.StatusUnauthorized, resp.StatusCode)

	// Lets check that request with unknown token is rejected
	resp, err = authRequest("GET", "http://127.0.0.1:8080/api/action/store", "unknown-token", nil)
	require.Nil(t, err)
	defer resp.Body.Close()
	require.Equal(t, http.StatusUnauthorized, resp.StatusCode)

	// Lets check that request with valid token but without covering scope is rejected
	resp, err = authRequest("GET", "http://127.0.0.1:8080/api/action/store", vaultBearerToken, nil)
	require.Nil(t, err)
	defer resp.Body.Close()
	require.Equal(t, http.StatusUnauthorized, resp.StatusCode)

	// Fetch secrets uuids we know
	for _, test := range []struct {
		inputSecretUUID string
		expectedCode    int
	}{
		{
			inputSecretUUID: "9acc344e-a65b-4675-9723-5664c0e73c76",
			expectedCode:    http.StatusNotFound,
		},
		{
			inputSecretUUID: "7df7c024-d0a8-4183-83fa-373ea4a7735a",
			expectedCode:    http.StatusNotFound,
		},
	} {
		resp, err := authRequest("GET", fmt.Sprintf("http://127.0.0.1:8080/api/vault/store/%s/%s", clientUUID, test.inputSecretUUID), vaultBearerToken, nil)
		require.Nil(t, err)
		defer resp.Body.Close()
		require.Equal(t, test.expectedCode, resp.StatusCode)

	}

	// Lets test /api/action/test
	action = &state.Action{
		Kind:         "json_post",
		ProcessAfter: 10,
		Data:         `{"url":"http://127.0.0.1:9090/action/test","data":{"key1":"value1", "key2": "action/test"}, "headers": {"header3": "test1", "header4": "test2"}, "success_code":[200]}`,
	}

	actionJson, err = json.Marshal(action)
	require.Nil(t, err)

	resp, err = authRequest("POST", "http://127.0.0.1:8080/api/action/test", userBearerToken, actionJson)
	require.Nil(t, err)
	defer resp.Body.Close()
	require.Equal(t, http.StatusOK, resp.StatusCode)

	// Lets test /api/action/test with a dummy action.
	action = &state.Action{
		Kind:         "dummy",
		ProcessAfter: 10,
		Data:         `{"message":"integration test dummy action"}`,
	}

	actionJson, err = json.Marshal(action)
	require.Nil(t, err)

	resp, err = authRequest("POST", "http://127.0.0.1:8080/api/action/test", userBearerToken, actionJson)
	require.Nil(t, err)
	defer resp.Body.Close()
	require.Equal(t, http.StatusOK, resp.StatusCode)

	// Lets test that {sig_auth:alive} is rendered into a real signed link when the
	// creating token scope covers /alive.
	action = &state.Action{
		Kind:         "json_post",
		ProcessAfter: 10,
		Data:         `{"url":"http://127.0.0.1:9090/action/sig_auth","data":{"link":"https://dmh.example.com/{sig_auth:alive}"},"success_code":[200]}`,
	}

	actionJson, err = json.Marshal(action)
	require.Nil(t, err)

	resp, err = authRequest("POST", "http://127.0.0.1:8080/api/action/test", sigAuthBearerToken, actionJson)
	require.Nil(t, err)
	defer resp.Body.Close()
	require.Equal(t, http.StatusOK, resp.StatusCode)

	// Lets test that {sig_auth:metrics} is rejected, sig-auth-test token does not cover /metrics.
	action = &state.Action{
		Kind:         "json_post",
		ProcessAfter: 10,
		Data:         `{"url":"http://127.0.0.1:9090/action/sig_auth","data":{"link":"https://dmh.example.com/{sig_auth:metrics}"},"success_code":[200]}`,
	}

	actionJson, err = json.Marshal(action)
	require.Nil(t, err)

	resp, err = authRequest("POST", "http://127.0.0.1:8080/api/action/test", sigAuthBearerToken, actionJson)
	require.Nil(t, err)
	defer resp.Body.Close()
	require.Equal(t, http.StatusForbidden, resp.StatusCode)

	// Lets add new Action
	action = &state.Action{
		Kind:         "json_post",
		ProcessAfter: 10,
		Comment:      "comment",
		Data:         `{"url":"http://127.0.0.1:9090/action/once","data":{"key1":"value1"},"success_code":[200]}`,
	}

	actionJson, err = json.Marshal(action)
	require.Nil(t, err)

	resp, err = authRequest("POST", "http://127.0.0.1:8080/api/action/store", userBearerToken, actionJson)
	require.Nil(t, err)
	defer resp.Body.Close()
	require.Equal(t, http.StatusCreated, resp.StatusCode)

	// Lets add new Action with min_interval
	action = &state.Action{
		Kind:         "json_post",
		ProcessAfter: 1,
		MinInterval:  4,
		Comment:      "min_interval",
		Data:         `{"url":"http://127.0.0.1:9090/action/min_interval","data":{"key1":"value1","key2":"action/min_interval"},"headers":{"header3":"test1","header4":"test2"},"success_code":[200]}`,
	}

	actionJson, err = json.Marshal(action)
	require.Nil(t, err)

	resp, err = authRequest("POST", "http://127.0.0.1:8080/api/action/store", userBearerToken, actionJson)
	require.Nil(t, err)
	defer resp.Body.Close()
	require.Equal(t, http.StatusCreated, resp.StatusCode)

	// Lets add new Action which will always fail on execution
	action = &state.Action{
		Kind:         "json_post",
		ProcessAfter: 1,
		MinInterval:  4,
		Comment:      "fail",
		Data:         `{"url":"http://127.0.0.1:9090/action/fail","data":{"key1":"fail"},"success_code":[200]}`,
	}

	actionJson, err = json.Marshal(action)
	require.Nil(t, err)

	resp, err = authRequest("POST", "http://127.0.0.1:8080/api/action/store", userBearerToken, actionJson)
	require.Nil(t, err)
	defer resp.Body.Close()
	require.Equal(t, http.StatusCreated, resp.StatusCode)

	// Lets wait for min_interval action to run 2x.
	time.Sleep(6 * time.Second)

	// Lets update LastSeen
	resp, err = authRequest("GET", "http://127.0.0.1:8080/api/alive", userBearerToken, nil)
	require.Nil(t, err)
	defer resp.Body.Close()
	require.Equal(t, http.StatusOK, resp.StatusCode)

	// Lets add new Action
	action = &state.Action{
		Kind:         "json_post",
		ProcessAfter: 30,
		Comment:      "never_executed",
		Data:         `{"url":"http://127.0.0.1:9090/action/never_executed","data":{"key1":"value1","key2":"action/min_interval"},"headers":{"header3":"test1","header4":"test2"},"success_code":[200]}`,
	}

	actionJson, err = json.Marshal(action)
	require.Nil(t, err)

	resp, err = authRequest("POST", "http://127.0.0.1:8080/api/action/store", userBearerToken, actionJson)
	require.Nil(t, err)
	defer resp.Body.Close()
	require.Equal(t, http.StatusCreated, resp.StatusCode)

	// Lets fetch all actions
	var actions []*state.EncryptedAction
	resp, err = authRequest("GET", "http://127.0.0.1:8080/api/action/store", userBearerToken, nil)
	require.Nil(t, err)
	defer resp.Body.Close()
	err = json.NewDecoder(resp.Body).Decode(&actions)
	require.Nil(t, err)

	require.Equal(t, 8, len(actions))
	addedActionEncrypted := actions[2]
	require.NotEqual(t, action.Data, addedActionEncrypted.Data)
	require.Equal(t, fmt.Sprintf("http://127.0.0.1:8080/api/vault/store/%s/%s", clientUUID, addedActionEncrypted.UUID), addedActionEncrypted.EncryptionMeta.VaultURL)

	// Validate all actions
	for i, test := range []struct {
		expectUUID         string
		expectKind         string
		expectProcessAfter int
		expectMinInterval  int
		expectComment      string
		expectProcessed    int
	}{
		{
			expectUUID:         "bf577b9d-26f4-4168-b8e4-0e1d692559ed",
			expectKind:         "json_post",
			expectProcessAfter: 1,
			expectComment:      "missing-encryption-key-from-vault",
			expectProcessed:    0,
		},
		{
			expectUUID:         "9acc344e-a65b-4675-9723-5664c0e73c76",
			expectKind:         "json_post",
			expectProcessAfter: 1,
			expectComment:      "",
			expectProcessed:    2,
		},
		{
			expectUUID:         "7df7c024-d0a8-4183-83fa-373ea4a7735a",
			expectKind:         "json_post",
			expectProcessAfter: 10,
			expectComment:      "test",
			expectProcessed:    2,
		},
		{
			expectKind:         "json_post",
			expectProcessAfter: 1,
			expectMinInterval:  4,
			expectComment:      "alive",
			expectProcessed:    0,
		},
		{
			expectKind:         "json_post",
			expectProcessAfter: 10,
			expectComment:      "comment",
			expectProcessed:    2,
		},
		{
			expectKind:         "json_post",
			expectProcessAfter: 1,
			expectMinInterval:  4,
			expectComment:      "min_interval",
			expectProcessed:    0,
		},
		{
			expectKind:         "json_post",
			expectProcessAfter: 1,
			expectMinInterval:  4,
			expectComment:      "fail",
			expectProcessed:    0,
		},
		{
			expectKind:         "json_post",
			expectProcessAfter: 30,
			expectComment:      "never_executed",
			expectProcessed:    0,
		},
	} {
		if test.expectUUID != "" {
			require.Equal(t, test.expectUUID, actions[i].UUID)
		}
		require.Equal(t, test.expectKind, actions[i].Kind)
		require.Equal(t, test.expectProcessAfter, actions[i].ProcessAfter)
		require.Equal(t, test.expectMinInterval, actions[i].MinInterval)
		require.Equal(t, test.expectComment, actions[i].Comment)
		require.Equal(t, test.expectProcessed, actions[i].Processed)
	}

	// Lets check if every action has proper vault url and is encrypted with hybrid key
	for _, action := range actions {
		require.Equal(t, fmt.Sprintf("http://127.0.0.1:8080/api/vault/store/%s/%s", clientUUID, action.UUID), action.EncryptionMeta.VaultURL)
		require.Equal(t, "mlkem768x25519", action.EncryptionMeta.Kind)
	}

	// Lets check that vault locked all secrets as we updated LastSeen.
	for _, action := range actions {
		resp, err = authRequest("GET", fmt.Sprintf("http://127.0.0.1:8080/api/vault/store/%s/%s", clientUUID, action.UUID), vaultBearerToken, nil)
		require.Nil(t, err)
		defer resp.Body.Close()

		if action.Processed == 2 || action.UUID == "bf577b9d-26f4-4168-b8e4-0e1d692559ed" {
			require.Equal(t, http.StatusNotFound, resp.StatusCode)
		} else {
			require.Equal(t, http.StatusLocked, resp.StatusCode)
		}
	}

	// Lets fetch single action
	resp, err = authRequest("GET", fmt.Sprintf("http://127.0.0.1:8080/api/action/store/%s", actions[1].UUID), userBearerToken, nil)
	require.Nil(t, err)
	defer resp.Body.Close()
	require.Equal(t, http.StatusOK, resp.StatusCode)
	var encryptedAction state.EncryptedAction
	err = json.NewDecoder(resp.Body).Decode(&encryptedAction)
	require.Nil(t, err)
	require.Equal(t, "YWdlLWVuY3J5cHRpb24ub3JnL3YxCi0+IG1sa2VtNzY4eDI1NTE5IGdLTGcxQmloUEpWaUhuUVdsV2hhR1BaWHRXbjFHd0Jybkp6S2tVVUlOV3ZLU21CbFdpblF3RVVtcnVRYkFqYklZaUNUMWdiSzhSTVo3YVRtMlRwejBrOU1nQk1pQ25UTVoxbnliZ0dzRHVPSXJBeXBsUlN5eW5CRTBUV3RBZFgwOVp2V2UxSEhKTmcyR0gyOWxwQmplRGd3WkFabFdUakNPaUx6MkhmSmJGZ1lCNE8rZk01cXFpZnlHMm1GZFZiNFN5ZmNiWkxPR2ZVd01HcE5IdUhia3VkbTZoM0ZyK0xob28va21lWjZYM0FJT0RtZVdvT1orL3RzVkhWMld6UlZhUWxKZlZYT0pnNURibEMra25CejR3RHRFQjFNM0VLV0hKZ0dZT25VQ1BVaVZHTGdweUUyNzUwNWRmazZxdU5pODVuQzUxd3pUcGZBeC8wMVc5WmFNdUpLc3p0TURRR1lFbGxieTFjWnJZcWw3anR5WE83MHM3YlQ1czNTRE5KVGdLaUduckFOdVlvYUc0R0NEeHY4OTJwRGs4d0Q3eVBvTkYxamVlYVJTL1lvOTJRTkNKR1F6WkRyWkJQUWFWbG10QzN0WkJBcEYwZzllaXMxKzMzUmtpUUQzM3phblplOVYrb002TzM2c09wNlRZL0wwL3BZd2VPYzBlVmZCQTdoZG14dHQvZUlHNllqZG1pK2pNRmdVUDdBaTUydWhVSWRGeXl0VFBET0dWNVJGSGhQZUpYcUFaVVFqSGQ3dGdUQ3ZFZE5HMFlVZTJkZkkzai9ib0RoTGZNRmpBVHV5YXYxaHRTaU9jSFh0QzM5Z1V2cGRGb2RlMnpHN1ZKTjZyUlpjN1c1N1R2cWhqeDRlZFdNQ1JsUzRRcWJsV3R6TXlqc1JNYjM0VFNUVWdkeXp3SFRqcWNMSnRqbHBNeWZ0UXFrTzU5Q05WVlNsdG1qNHg3SERiSHY5WGxKeVh3Z0VMMmxGU3B1V1owZlpNTVFpL09UOGVMNmxTMmlWQ0N4QVhBaDY0a3p3MXRKUm9RekJHS29wd3ptNzd6MkVpamp0dDVpS1owYzJmL0xUekFuYzZyc3BQRzdCNWpyVmhia1NkcVo2R1hRaU9HcVppMjFsK08vdVMrZVFyYXNZMzlCSmpkbUNFQ0lnaFZVNVNMamFwWnd2VEV4RW1IVmFHZDFZUVhNR3NkbkgrSDNSdHU2cExKM3VKYjJXZnZtNnBMeTBrbzJmaXNCNGNINnY2dXllR1k2RzNJQzBhSFA5RnZJak0xLytOaEZHeW0yRjRLSkgzVW5HNDUybGh2UktwT0RibldQT3FFQStFdlRNSkNRTG1MaDhCTUt6OWRxRDVTS3lKa1YvcTFHOEIrSUNEZGNDTllEZGY1KzlKNUZmV0NpKzFaVkExeXY2NEdhZmtibGFLVFZnUVlvZGxUR0N5NzNzVXB6VHdEMDl1MTZNdGlxQlV6c3ZxQ0Y5bSs4QWpPQ21Bdk83WXNKZkVhZDhjYWtHTWR1b0t0RVpSSEtrQ3VZeGh3NWViN0YwYnhISllZWXp5SlFOVldReGpGM0NNeU5CYjFLU2xqa0NLbFJoVTl0OUJUWWtJZjlOZzFCOWtib2I0WkprTU4zVTFGdWVHR0pwUjFaS3o0VnBjTTVmOEplV1ROVi8rYmRIQ0pmNXhKTHk1Q25ueDM5WVdwSy92c0dtYnh2dFBvM1hsM3RiT2JqR01jWlRPeTduY2V0WnBEVEhCMUNEdm1YREszOFI0RVRuTXJQNmZEdElGLzQ1dWZuMTN6SDB5Z2MxYVg4SzZsKzJZdUZZU2hZb3l1V0N0cVI5eS9wTzc0UU1VbHYrSW9jUys1eURZV2JjNnd3bitnQ0F5SVNhZmI5WnVkazV1NlhuUWkwekxuMUdPa3FmSlIvMitLbzRXamZZQ21IV2p0eTJWT0QvRFVxZGh5L0M3dWRwZzk0M0JPc2hzcUxvbnFEa2NKdjFIbEJGdwpBYTlhNTRkOEY5czE0MXhRTWxwME81eGhta0wxeFVGeVBTRlJGT291Nk1nCi0tLSBTNTRGaG1JWmtTUEwzdTBRb0NiT1lRVnZON1FQOTBkSlJNdUVZaXpuRmU4Ctn8YKrToZgfLMnvYMh3szRCUyfPcs82uGT962xPvBprdsyDP0cxOyDO4lp4ZrG3Ra4RNcmCXt+ZBBHEuh7jyOsUy/xnaNUBl9cWQ/qMHJaKsbPzWfXjoWIinOaglvrtfqBcls75FRrQEotL0KvKh/Ykr4kGzq/9+Osn9eOOq9+lbR9fVsY87uHvQj9m610NYV3fpPNUClxardX19AvTfGLWfhXgjOICjgL6r5LOhVTJNS46FJ7Cg+1ytQ==", encryptedAction.Data)
	require.Equal(t, actions[1].UUID, encryptedAction.UUID)

	// Lets delete single action
	resp, err = authRequest("DELETE", fmt.Sprintf("http://127.0.0.1:8080/api/action/store/%s", actions[0].UUID), userBearerToken, nil)
	require.Nil(t, err)
	defer resp.Body.Close()
	require.Equal(t, http.StatusOK, resp.StatusCode)

	// Lets confirm that it was deleted
	resp, err = authRequest("GET", fmt.Sprintf("http://127.0.0.1:8080/api/action/store/%s", actions[0].UUID), userBearerToken, nil)
	require.Nil(t, err)
	defer resp.Body.Close()
	require.Equal(t, http.StatusNotFound, resp.StatusCode)

	// Lets ensure that all fakeServer endpoints were visited
	for k, v := range map[string]int32{
		"/alive":                 2,
		"/test":                  1,
		"/action/once":           1,
		"/action/test":           1,
		"/action/min_interval":   2,
		"/action/never_executed": 0,
		"/action/missing_key":    0,
		"/action/sig_auth":       1,
	} {
		require.Equal(t, v, hitEndpoint[k].Load())
	}
	// Failing action is retried on every dispatcher tick, exact count depends on timing.
	require.GreaterOrEqual(t, hitEndpoint["/action/fail"].Load(), int32(1))

	// Lets confirm vault secret lock status
	time.Sleep(3 * time.Second)

	resp, err = authRequest("GET", "http://127.0.0.1:8080/api/action/store", userBearerToken, nil)
	require.Nil(t, err)
	defer resp.Body.Close()
	err = json.NewDecoder(resp.Body).Decode(&actions)
	require.Nil(t, err)

	require.Equal(t, 7, len(actions))

	for _, action := range actions {
		resp, err = authRequest("GET", fmt.Sprintf("http://127.0.0.1:8080/api/vault/store/%s/%s", clientUUID, action.UUID), vaultBearerToken, nil)
		require.Nil(t, err)
		defer resp.Body.Close()

		if action.Processed == 2 || action.UUID == "bf577b9d-26f4-4168-b8e4-0e1d692559ed" {
			require.Equal(t, http.StatusNotFound, resp.StatusCode)
		} else if action.MinInterval > 0 {
			require.Equal(t, http.StatusOK, resp.StatusCode)
		} else if action.Processed == 0 {
			require.Equal(t, http.StatusLocked, resp.StatusCode)
		}

		if (action.Processed == 0 && action.MinInterval == 0) || action.Processed == 2 {
			resp, err = authRequest("DELETE", fmt.Sprintf("http://127.0.0.1:8080/api/vault/store/%s/%s", clientUUID, action.UUID), vaultBearerToken, nil)
			require.Nil(t, err)
			defer resp.Body.Close()
			if action.Processed == 0 {
				require.Equal(t, http.StatusLocked, resp.StatusCode)
			} else {
				require.Equal(t, http.StatusNotFound, resp.StatusCode)
			}
		}
	}

	resp, err = http.Get("http://127.0.0.1:8080/metrics")
	require.Nil(t, err)
	require.Equal(t, http.StatusOK, resp.StatusCode)

	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	require.Nil(t, err)

	require.Contains(t, string(body), `dmh_actions{processed="0"} 4`)
	require.Contains(t, string(body), `dmh_actions{processed="1"} 0`)
	require.Contains(t, string(body), `dmh_actions{processed="2"} 3`)
	require.Contains(t, string(body), `dmh_action_errors_total{action="bf577b9d-26f4-4168-b8e4-0e1d692559ed",error="DecryptAction"} 10`)
	require.Regexp(t, `dmh_action_errors_total{action="[a-f0-9-]+",error="Run"} [0-9]+`, string(body))

	require.Contains(t, string(body), `dmh_http_requests_total{code="401",method="GET"} 3`)
	require.Contains(t, string(body), `dmh_http_requests_total{code="201",method="POST"} 10`)
	require.Contains(t, string(body), `dmh_http_requests_total{code="200",method="POST"} 3`)
	require.Contains(t, string(body), `dmh_http_requests_total{code="403",method="POST"} 1`)

	require.Contains(t, string(body), `dmh_auth_failures_total{reason="missing_credentials",type=""} 1`)
	require.Contains(t, string(body), `dmh_auth_failures_total{reason="invalid_token",type="bearer"} 1`)
	require.Contains(t, string(body), `dmh_auth_failures_total{reason="insufficient_scope",type="bearer"} 1`)
	require.Regexp(t, `dmh_auth_success_total{type="bearer"} [0-9]+`, string(body))

	// Human /alive page requires a credential when auth is enabled.
	resp, err = http.Get("http://127.0.0.1:8080/alive")
	require.Nil(t, err)
	defer resp.Body.Close()
	require.Equal(t, http.StatusUnauthorized, resp.StatusCode)

	// Bearer token without "alive" scope (user only has api:action, api:alive) is not enough.
	resp, err = authRequest("GET", "http://127.0.0.1:8080/alive", userBearerToken, nil)
	require.Nil(t, err)
	defer resp.Body.Close()
	require.Equal(t, http.StatusUnauthorized, resp.StatusCode)

	// Signed URL grants access to exactly /alive without any bearer token.
	signedAliveURL := "http://127.0.0.1:8080" + crypt.SignURL("integration-test-signed-url-secret", "/alive", time.Now().Add(time.Hour))
	resp, err = http.Get(signedAliveURL)
	require.Nil(t, err)
	defer resp.Body.Close()
	require.Equal(t, http.StatusOK, resp.StatusCode)
	body, err = io.ReadAll(resp.Body)
	require.Nil(t, err)
	require.Contains(t, string(body), `<button id="alive">`)

	// POST on the same signed URL confirms aliveness end-to-end, through the in-process vault.
	resp, err = http.Post(signedAliveURL, "", nil)
	require.Nil(t, err)
	defer resp.Body.Close()
	require.Equal(t, http.StatusOK, resp.StatusCode)

	// Signature signed with a different secret does not authorize.
	wrongSecretURL := "http://127.0.0.1:8080" + crypt.SignURL("wrong-secret", "/alive", time.Now().Add(time.Hour))
	resp, err = http.Get(wrongSecretURL)
	require.Nil(t, err)
	defer resp.Body.Close()
	require.Equal(t, http.StatusUnauthorized, resp.StatusCode)

	// Expired signature does not authorize.
	expiredURL := "http://127.0.0.1:8080" + crypt.SignURL("integration-test-signed-url-secret", "/alive", time.Now().Add(-time.Hour))
	resp, err = http.Get(expiredURL)
	require.Nil(t, err)
	defer resp.Body.Close()
	require.Equal(t, http.StatusUnauthorized, resp.StatusCode)

	// Lets delete remaining actions, DMH keeps running after this test and would recreate state file.
	resp, err = authRequest("GET", "http://127.0.0.1:8080/api/action/store", userBearerToken, nil)
	require.Nil(t, err)
	defer resp.Body.Close()
	err = json.NewDecoder(resp.Body).Decode(&actions)
	require.Nil(t, err)
	for _, action := range actions {
		resp, err = authRequest("DELETE", fmt.Sprintf("http://127.0.0.1:8080/api/action/store/%s", action.UUID), userBearerToken, nil)
		require.Nil(t, err)
		defer resp.Body.Close()
		require.Equal(t, http.StatusOK, resp.StatusCode)
	}
}

func TestDMHAuthDisabled(t *testing.T) {
	stateFile := "integration_test_auth_disabled_state.json"
	vaultFile := "integration_test_auth_disabled_vault.json"
	configFile := "integration_test_auth_disabled_config.yaml"

	f, err := os.Create(configFile)
	defer os.Remove(configFile)
	require.Nil(t, err)
	defer f.Close()
	_, err = f.WriteString(fmt.Sprintf(`
    components:
      - dmh
      - vault
      - unknown
    auth:
      enabled: false
    action:
      process_unit: minute
    state:
      file: %s
    remote_vault:
      url: http://127.0.0.1:18081
      client_uuid: auth-disabled-client
    vault:
      key: AGE-SECRET-KEY-PQ-190A4FX5QWG7EZ8RNHL3VHC4V3KEYEEAUDHAZ5G63E27QMPCECCYSTSVX9M
      file: %s
    `, stateFile, vaultFile))
	require.Nil(t, err)
	defer os.Remove(vaultFile)
	defer os.Remove(stateFile)

	err = os.Setenv("DMH_CONFIG_FILE", configFile)
	require.Nil(t, err)
	defer os.Unsetenv("DMH_CONFIG_FILE")

	oldHTTPPort := api.HTTPPort
	api.HTTPPort = 18081
	defer func() { api.HTTPPort = oldHTTPPort }()

	oldMetricInitialize := metricInitialize
	metricInitialize = func(opts *metric.Options) *metric.PromCollector {
		opts.Registry = prometheus.NewRegistry()
		return metric.Initialize(opts)
	}
	defer func() { metricInitialize = oldMetricInitialize }()

	logBuf := &syncBuffer{}
	log.SetOutput(logBuf)
	defer log.SetOutput(os.Stderr)

	go main()
	time.Sleep(1 * time.Second)

	require.Contains(t, logBuf.String(), "authentication is DISABLED")

	// Without token, API endpoints reply from handlers and not with 401.
	resp, err := http.Get("http://127.0.0.1:18081/healthz")
	require.Nil(t, err)
	defer resp.Body.Close()
	require.Equal(t, http.StatusOK, resp.StatusCode)

	resp, err = http.Get("http://127.0.0.1:18081/api/vault/store/client-uuid/secret-uuid")
	require.Nil(t, err)
	defer resp.Body.Close()
	require.Equal(t, http.StatusNotFound, resp.StatusCode)

	// Human /alive page is open without any credential when auth is disabled.
	resp, err = http.Get("http://127.0.0.1:18081/alive")
	require.Nil(t, err)
	defer resp.Body.Close()
	require.Equal(t, http.StatusOK, resp.StatusCode)
	body, err := io.ReadAll(resp.Body)
	require.Nil(t, err)
	require.Contains(t, string(body), `<button id="alive">`)

	// POST confirms aliveness end-to-end, through the in-process vault, no credential needed.
	resp, err = http.Post("http://127.0.0.1:18081/alive", "", nil)
	require.Nil(t, err)
	defer resp.Body.Close()
	require.Equal(t, http.StatusOK, resp.StatusCode)
}

func TestDMHAuthMissing(t *testing.T) {
	vaultFile := "integration_test_auth_missing_vault.json"
	configFile := "integration_test_auth_missing_config.yaml"

	f, err := os.Create(configFile)
	defer os.Remove(configFile)
	require.Nil(t, err)
	defer f.Close()
	_, err = f.WriteString(fmt.Sprintf(`
    components:
      - vault
    vault:
      key: AGE-SECRET-KEY-PQ-190A4FX5QWG7EZ8RNHL3VHC4V3KEYEEAUDHAZ5G63E27QMPCECCYSTSVX9M
      file: %s
    `, vaultFile))
	require.Nil(t, err)
	defer os.Remove(vaultFile)

	err = os.Setenv("DMH_CONFIG_FILE", configFile)
	require.Nil(t, err)
	defer os.Unsetenv("DMH_CONFIG_FILE")

	oldHTTPPort := api.HTTPPort
	api.HTTPPort = 18082
	defer func() { api.HTTPPort = oldHTTPPort }()

	oldMetricInitialize := metricInitialize
	metricInitialize = func(opts *metric.Options) *metric.PromCollector {
		opts.Registry = prometheus.NewRegistry()
		return metric.Initialize(opts)
	}
	defer func() { metricInitialize = oldMetricInitialize }()

	logBuf := &syncBuffer{}
	log.SetOutput(logBuf)
	defer log.SetOutput(os.Stderr)

	require.Panics(t, main)
	require.Contains(t, logBuf.String(), "auth.bearer.token is not configured")
}

func TestDMHMissingConfigFile(t *testing.T) {
	err := os.Setenv("DMH_CONFIG_FILE", "integration-non-existing.yaml")
	require.Nil(t, err)
	defer os.Unsetenv("DMH_CONFIG_FILE")

	logBuf := &syncBuffer{}
	log.SetOutput(logBuf)
	defer log.SetOutput(os.Stderr)

	require.Panics(t, main)
	require.Contains(t, logBuf.String(), "error loading config")
}

func TestDMHAuthInvalid(t *testing.T) {
	vaultFile := "integration_test_auth_invalid_vault.json"
	configFile := "integration_test_auth_invalid_config.yaml"
	defer os.Remove(vaultFile)
	defer os.Remove(configFile)

	err := os.Setenv("DMH_CONFIG_FILE", configFile)
	require.Nil(t, err)
	defer os.Unsetenv("DMH_CONFIG_FILE")

	oldMetricInitialize := metricInitialize
	metricInitialize = func(opts *metric.Options) *metric.PromCollector {
		opts.Registry = prometheus.NewRegistry()
		return metric.Initialize(opts)
	}
	defer func() { metricInitialize = oldMetricInitialize }()

	tests := []struct {
		inputAuthConfig   string
		expectedLogSubstr string
	}{
		{
			inputAuthConfig: `
      bearer:
        token:
          - name: admin
            hash: not-a-hash
            scope:
              - api`,
			expectedLogSubstr: "invalid auth config",
		},
		{
			inputAuthConfig: `
      bearer:
        token: 10`,
			expectedLogSubstr: "unable to unmarshal config",
		},
	}
	for _, test := range tests {
		f, err := os.Create(configFile)
		require.Nil(t, err)
		_, err = f.WriteString(fmt.Sprintf(`
    components:
      - vault
    auth:%s
    vault:
      key: AGE-SECRET-KEY-PQ-190A4FX5QWG7EZ8RNHL3VHC4V3KEYEEAUDHAZ5G63E27QMPCECCYSTSVX9M
      file: %s
    `, test.inputAuthConfig, vaultFile))
		require.Nil(t, err)
		f.Close()

		logBuf := &syncBuffer{}
		log.SetOutput(logBuf)
		defer log.SetOutput(os.Stderr)

		require.Panics(t, main)
		require.Contains(t, logBuf.String(), test.expectedLogSubstr)
	}
}

func TestDMHMissingComponentsKey(t *testing.T) {
	configFile := "integration_test_missing_components_config.yaml"
	defer os.Remove(configFile)

	f, err := os.Create(configFile)
	require.Nil(t, err)
	_, err = f.WriteString(`debug: false`)
	require.Nil(t, err)
	f.Close()

	err = os.Setenv("DMH_CONFIG_FILE", configFile)
	require.Nil(t, err)
	defer os.Unsetenv("DMH_CONFIG_FILE")

	oldHTTPPort := api.HTTPPort
	api.HTTPPort = 18083
	defer func() { api.HTTPPort = oldHTTPPort }()

	oldMetricInitialize := metricInitialize
	metricInitialize = func(opts *metric.Options) *metric.PromCollector {
		opts.Registry = prometheus.NewRegistry()
		return metric.Initialize(opts)
	}
	defer func() { metricInitialize = oldMetricInitialize }()

	logBuf := &syncBuffer{}
	log.SetOutput(logBuf)
	defer log.SetOutput(os.Stderr)

	require.Panics(t, main)
	require.Contains(t, logBuf.String(), "required config key components is not defined")
}

func TestDMHEmptyComponents(t *testing.T) {
	configFile := "integration_test_empty_components_config.yaml"
	defer os.Remove(configFile)

	f, err := os.Create(configFile)
	require.Nil(t, err)
	_, err = f.WriteString(`components: []`)
	require.Nil(t, err)
	f.Close()

	err = os.Setenv("DMH_CONFIG_FILE", configFile)
	require.Nil(t, err)
	defer os.Unsetenv("DMH_CONFIG_FILE")

	oldHTTPPort := api.HTTPPort
	api.HTTPPort = 18084
	defer func() { api.HTTPPort = oldHTTPPort }()

	oldMetricInitialize := metricInitialize
	metricInitialize = func(opts *metric.Options) *metric.PromCollector {
		opts.Registry = prometheus.NewRegistry()
		return metric.Initialize(opts)
	}
	defer func() { metricInitialize = oldMetricInitialize }()

	logBuf := &syncBuffer{}
	log.SetOutput(logBuf)
	defer log.SetOutput(os.Stderr)

	require.Panics(t, main)
	require.Contains(t, logBuf.String(), "required config key components cant be empty")
}

func TestDMHConfigFileEnvUnset(t *testing.T) {
	require.NoFileExists(t, "config.yaml")

	err := os.Unsetenv("DMH_CONFIG_FILE")
	require.Nil(t, err)

	oldHTTPPort := api.HTTPPort
	api.HTTPPort = 18085
	defer func() { api.HTTPPort = oldHTTPPort }()

	oldMetricInitialize := metricInitialize
	metricInitialize = func(opts *metric.Options) *metric.PromCollector {
		opts.Registry = prometheus.NewRegistry()
		return metric.Initialize(opts)
	}
	defer func() { metricInitialize = oldMetricInitialize }()

	logBuf := &syncBuffer{}
	log.SetOutput(logBuf)
	defer log.SetOutput(os.Stderr)

	require.Panics(t, main)
	require.Contains(t, logBuf.String(), "error loading config config.yaml")
}

func TestDMHInvalidStateConfig(t *testing.T) {
	configFile := "integration_test_invalid_state_config.yaml"
	defer os.Remove(configFile)

	f, err := os.Create(configFile)
	require.Nil(t, err)
	_, err = f.WriteString(`
    components:
      - dmh
    auth:
      enabled: false
    remote_vault:
      url: http://127.0.0.1:8080
      client_uuid: test-client-uuid
      token: test-token
    `)
	require.Nil(t, err)
	f.Close()

	err = os.Setenv("DMH_CONFIG_FILE", configFile)
	require.Nil(t, err)
	defer os.Unsetenv("DMH_CONFIG_FILE")

	oldHTTPPort := api.HTTPPort
	api.HTTPPort = 18086
	defer func() { api.HTTPPort = oldHTTPPort }()

	oldMetricInitialize := metricInitialize
	metricInitialize = func(opts *metric.Options) *metric.PromCollector {
		opts.Registry = prometheus.NewRegistry()
		return metric.Initialize(opts)
	}
	defer func() { metricInitialize = oldMetricInitialize }()

	logBuf := &syncBuffer{}
	log.SetOutput(logBuf)
	defer log.SetOutput(os.Stderr)

	require.Panics(t, main)
	require.Contains(t, logBuf.String(), "invalid dmh config")
	require.Contains(t, logBuf.String(), "state.file is required")
}

func TestDMHInvalidVaultConfig(t *testing.T) {
	vaultFile := "integration_test_invalid_vault_config_vault.json"
	configFile := "integration_test_invalid_vault_config.yaml"
	defer os.Remove(vaultFile)
	defer os.Remove(configFile)

	f, err := os.Create(configFile)
	require.Nil(t, err)
	_, err = f.WriteString(fmt.Sprintf(`
    components:
      - vault
    auth:
      enabled: false
    vault:
      key: not-a-valid-age-key
      file: %s
    `, vaultFile))
	require.Nil(t, err)
	f.Close()

	err = os.Setenv("DMH_CONFIG_FILE", configFile)
	require.Nil(t, err)
	defer os.Unsetenv("DMH_CONFIG_FILE")

	oldHTTPPort := api.HTTPPort
	api.HTTPPort = 18087
	defer func() { api.HTTPPort = oldHTTPPort }()

	oldMetricInitialize := metricInitialize
	metricInitialize = func(opts *metric.Options) *metric.PromCollector {
		opts.Registry = prometheus.NewRegistry()
		return metric.Initialize(opts)
	}
	defer func() { metricInitialize = oldMetricInitialize }()

	logBuf := &syncBuffer{}
	log.SetOutput(logBuf)
	defer log.SetOutput(os.Stderr)

	require.Panics(t, main)
	require.Contains(t, logBuf.String(), "invalid vault config")
	require.Contains(t, logBuf.String(), "vault.key must be a valid age private key")
}

func TestDMHInvalidBulkSMSConfig(t *testing.T) {
	stateFile := "integration_test_invalid_bulksms_state.json"
	configFile := "integration_test_invalid_bulksms_config.yaml"

	tests := []struct {
		inputBulkSMSConf  string
		expectedLogSubstr string
	}{
		{
			inputBulkSMSConf: `
          token: not-a-map-value`,
			expectedLogSubstr: "unable to unmarshal config",
		},
		{
			inputBulkSMSConf: `
          routing_group: invalid`,
			expectedLogSubstr: "invalid execute.plugin.bulksms config",
		},
	}
	for _, test := range tests {
		defer os.Remove(stateFile)
		defer os.Remove(configFile)

		f, err := os.Create(configFile)
		require.Nil(t, err)
		_, err = f.WriteString(fmt.Sprintf(`
    components:
      - dmh
    auth:
      enabled: false
    state:
      file: %s
    remote_vault:
      url: http://127.0.0.1:8080
      client_uuid: test-client-uuid
      token: test-token
    execute:
      plugin:
        bulksms:%s
    `, stateFile, test.inputBulkSMSConf))
		require.Nil(t, err)
		f.Close()

		err = os.Setenv("DMH_CONFIG_FILE", configFile)
		require.Nil(t, err)
		defer os.Unsetenv("DMH_CONFIG_FILE")

		oldHTTPPort := api.HTTPPort
		api.HTTPPort = 18088
		defer func() { api.HTTPPort = oldHTTPPort }()

		oldMetricInitialize := metricInitialize
		metricInitialize = func(opts *metric.Options) *metric.PromCollector {
			opts.Registry = prometheus.NewRegistry()
			return metric.Initialize(opts)
		}
		defer func() { metricInitialize = oldMetricInitialize }()

		logBuf := &syncBuffer{}
		log.SetOutput(logBuf)
		defer log.SetOutput(os.Stderr)

		require.Panics(t, main)
		require.Contains(t, logBuf.String(), test.expectedLogSubstr)
	}
}

func TestDMHInvalidMailConfig(t *testing.T) {
	stateFile := "integration_test_invalid_mail_state.json"
	configFile := "integration_test_invalid_mail_config.yaml"

	tests := []struct {
		inputMailConf     string
		expectedLogSubstr string
	}{
		{
			inputMailConf: `
          server: [1, 2, 3]`,
			expectedLogSubstr: "unable to unmarshal config",
		},
		{
			inputMailConf: `
          from: test@example.com`,
			expectedLogSubstr: "invalid execute.plugin.mail config",
		},
	}
	for _, test := range tests {
		defer os.Remove(stateFile)
		defer os.Remove(configFile)

		f, err := os.Create(configFile)
		require.Nil(t, err)
		_, err = f.WriteString(fmt.Sprintf(`
    components:
      - dmh
    auth:
      enabled: false
    state:
      file: %s
    remote_vault:
      url: http://127.0.0.1:8080
      client_uuid: test-client-uuid
      token: test-token
    execute:
      plugin:
        mail:%s
    `, stateFile, test.inputMailConf))
		require.Nil(t, err)
		f.Close()

		err = os.Setenv("DMH_CONFIG_FILE", configFile)
		require.Nil(t, err)
		defer os.Unsetenv("DMH_CONFIG_FILE")

		oldHTTPPort := api.HTTPPort
		api.HTTPPort = 18089
		defer func() { api.HTTPPort = oldHTTPPort }()

		oldMetricInitialize := metricInitialize
		metricInitialize = func(opts *metric.Options) *metric.PromCollector {
			opts.Registry = prometheus.NewRegistry()
			return metric.Initialize(opts)
		}
		defer func() { metricInitialize = oldMetricInitialize }()

		logBuf := &syncBuffer{}
		log.SetOutput(logBuf)
		defer log.SetOutput(os.Stderr)

		require.Panics(t, main)
		require.Contains(t, logBuf.String(), test.expectedLogSubstr)
	}
}

func TestDMHInvalidExecConfig(t *testing.T) {
	stateFile := "integration_test_invalid_exec_state.json"
	configFile := "integration_test_invalid_exec_config.yaml"

	tests := []struct {
		inputExecConf     string
		expectedLogSubstr string
	}{
		{
			inputExecConf: `
          allowed_paths:
            nested: value`,
			expectedLogSubstr: "unable to unmarshal config",
		},
		{
			inputExecConf: `
          allowed_paths:
            - relative/path`,
			expectedLogSubstr: "invalid execute.plugin.exec config",
		},
	}
	for _, test := range tests {
		defer os.Remove(stateFile)
		defer os.Remove(configFile)

		f, err := os.Create(configFile)
		require.Nil(t, err)
		_, err = f.WriteString(fmt.Sprintf(`
    components:
      - dmh
    auth:
      enabled: false
    state:
      file: %s
    remote_vault:
      url: http://127.0.0.1:8080
      client_uuid: test-client-uuid
      token: test-token
    execute:
      plugin:
        exec:%s
    `, stateFile, test.inputExecConf))
		require.Nil(t, err)
		f.Close()

		err = os.Setenv("DMH_CONFIG_FILE", configFile)
		require.Nil(t, err)
		defer os.Unsetenv("DMH_CONFIG_FILE")

		oldHTTPPort := api.HTTPPort
		api.HTTPPort = 18092
		defer func() { api.HTTPPort = oldHTTPPort }()

		oldMetricInitialize := metricInitialize
		metricInitialize = func(opts *metric.Options) *metric.PromCollector {
			opts.Registry = prometheus.NewRegistry()
			return metric.Initialize(opts)
		}
		defer func() { metricInitialize = oldMetricInitialize }()

		logBuf := &syncBuffer{}
		log.SetOutput(logBuf)
		defer log.SetOutput(os.Stderr)

		require.Panics(t, main)
		require.Contains(t, logBuf.String(), test.expectedLogSubstr)
	}
}

func TestDMHStateFileCorrupt(t *testing.T) {
	stateFile := "integration_test_corrupt_state.json"
	configFile := "integration_test_corrupt_state_config.yaml"
	defer os.Remove(stateFile)
	defer os.Remove(configFile)

	err := os.WriteFile(stateFile, []byte("not valid json"), 0644)
	require.Nil(t, err)

	f, err := os.Create(configFile)
	require.Nil(t, err)
	_, err = f.WriteString(fmt.Sprintf(`
    components:
      - dmh
    auth:
      enabled: false
    state:
      file: %s
    remote_vault:
      url: http://127.0.0.1:8080
      client_uuid: test-client-uuid
      token: test-token
    `, stateFile))
	require.Nil(t, err)
	f.Close()

	err = os.Setenv("DMH_CONFIG_FILE", configFile)
	require.Nil(t, err)
	defer os.Unsetenv("DMH_CONFIG_FILE")

	oldHTTPPort := api.HTTPPort
	api.HTTPPort = 18090
	defer func() { api.HTTPPort = oldHTTPPort }()

	oldMetricInitialize := metricInitialize
	metricInitialize = func(opts *metric.Options) *metric.PromCollector {
		opts.Registry = prometheus.NewRegistry()
		return metric.Initialize(opts)
	}
	defer func() { metricInitialize = oldMetricInitialize }()

	logBuf := &syncBuffer{}
	log.SetOutput(logBuf)
	defer log.SetOutput(os.Stderr)

	require.Panics(t, main)
	require.Contains(t, logBuf.String(), "unable to create state")
}

func TestDMHVaultFileCorrupt(t *testing.T) {
	vaultFile := "integration_test_corrupt_vault.json"
	configFile := "integration_test_corrupt_vault_config.yaml"
	defer os.Remove(vaultFile)
	defer os.Remove(configFile)

	err := os.WriteFile(vaultFile, []byte("not valid json"), 0644)
	require.Nil(t, err)

	f, err := os.Create(configFile)
	require.Nil(t, err)
	_, err = f.WriteString(fmt.Sprintf(`
    components:
      - vault
    auth:
      enabled: false
    vault:
      key: AGE-SECRET-KEY-PQ-190A4FX5QWG7EZ8RNHL3VHC4V3KEYEEAUDHAZ5G63E27QMPCECCYSTSVX9M
      file: %s
    `, vaultFile))
	require.Nil(t, err)
	f.Close()

	err = os.Setenv("DMH_CONFIG_FILE", configFile)
	require.Nil(t, err)
	defer os.Unsetenv("DMH_CONFIG_FILE")

	oldHTTPPort := api.HTTPPort
	api.HTTPPort = 18091
	defer func() { api.HTTPPort = oldHTTPPort }()

	oldMetricInitialize := metricInitialize
	metricInitialize = func(opts *metric.Options) *metric.PromCollector {
		opts.Registry = prometheus.NewRegistry()
		return metric.Initialize(opts)
	}
	defer func() { metricInitialize = oldMetricInitialize }()

	logBuf := &syncBuffer{}
	log.SetOutput(logBuf)
	defer log.SetOutput(os.Stderr)

	require.Panics(t, main)
	require.Contains(t, logBuf.String(), "unable to create vault")
}

func TestDMHPluginConfig(t *testing.T) {
	stateFile := "integration_test_plugin_config_state.json"
	vaultFile := "integration_test_plugin_config_vault.json"
	configFile := "integration_test_plugin_config_config.yaml"

	f, err := os.Create(configFile)
	defer os.Remove(configFile)
	require.Nil(t, err)
	defer f.Close()
	_, err = f.WriteString(fmt.Sprintf(`
    components:
      - dmh
      - vault
    auth:
      enabled: false
    action:
      process_unit: hour
    state:
      file: %s
    remote_vault:
      url: http://127.0.0.1:18093
      client_uuid: plugin-config-client
    vault:
      key: AGE-SECRET-KEY-PQ-190A4FX5QWG7EZ8RNHL3VHC4V3KEYEEAUDHAZ5G63E27QMPCECCYSTSVX9M
      file: %s
    execute:
      plugin:
        bulksms:
          token:
            id: test-id
            secret: test-secret
        mail:
          server: 127.0.0.1
          from: dmh@example.com
        exec:
          allowed_paths:
            - /opt/dmh/allowed.sh
    `, stateFile, vaultFile))
	require.Nil(t, err)
	defer os.Remove(vaultFile)
	defer os.Remove(stateFile)

	err = os.Setenv("DMH_CONFIG_FILE", configFile)
	require.Nil(t, err)
	defer os.Unsetenv("DMH_CONFIG_FILE")

	oldHTTPPort := api.HTTPPort
	api.HTTPPort = 18093
	defer func() { api.HTTPPort = oldHTTPPort }()

	oldMetricInitialize := metricInitialize
	metricInitialize = func(opts *metric.Options) *metric.PromCollector {
		opts.Registry = prometheus.NewRegistry()
		return metric.Initialize(opts)
	}
	defer func() { metricInitialize = oldMetricInitialize }()

	logBuf := &syncBuffer{}
	log.SetOutput(logBuf)
	defer log.SetOutput(os.Stderr)

	go main()
	time.Sleep(1 * time.Second)

	for _, test := range []struct {
		inputAction       *state.Action
		expectedCode      int
		expectedErrorText string
	}{
		{
			inputAction: &state.Action{
				Kind:         "mail",
				ProcessAfter: 1,
				Data:         `{"destination":["user@example.com"],"subject":"subject","message":"message"}`,
			},
			expectedCode: http.StatusCreated,
		},
		{
			inputAction: &state.Action{
				Kind:         "bulksms",
				ProcessAfter: 1,
				Data:         `{"destination":["+48123456789"],"message":"message"}`,
			},
			expectedCode: http.StatusCreated,
		},
		{
			inputAction: &state.Action{
				Kind:         "exec",
				ProcessAfter: 1,
				Data:         `{"path":"/opt/dmh/allowed.sh","timeout":10,"exit_code":[0]}`,
			},
			expectedCode: http.StatusCreated,
		},
		{
			inputAction: &state.Action{
				Kind:         "exec",
				ProcessAfter: 1,
				Data:         `{"path":"/bin/sh","timeout":10,"exit_code":[0]}`,
			},
			expectedCode:      http.StatusBadRequest,
			expectedErrorText: "path /bin/sh is not permitted by execute.plugin.exec config",
		},
	} {
		actionJson, err := json.Marshal(test.inputAction)
		require.Nil(t, err)

		resp, err := http.Post("http://127.0.0.1:18093/api/action/store", "application/json", bytes.NewReader(actionJson))
		require.Nil(t, err)
		defer resp.Body.Close()
		require.Equal(t, test.expectedCode, resp.StatusCode)

		body, err := io.ReadAll(resp.Body)
		require.Nil(t, err)
		require.Contains(t, string(body), test.expectedErrorText)
	}
}

func TestDMHRetryVaultSecretDeletion(t *testing.T) {
	stateFile := "integration_test_retry_vault_secret_deletion_state.json"
	vaultFile := "integration_test_retry_vault_secret_deletion_vault.json"
	configFile := "integration_test_retry_vault_secret_deletion_config.yaml"
	clientUUID := "retry-vault-secret-deletion-client"
	actionUUID := "9acc344e-a65b-4675-9723-5664c0e73c76"

	f, err := os.Create(stateFile)
	defer os.Remove(stateFile)
	require.Nil(t, err)
	defer f.Close()
	_, err = f.WriteString(fmt.Sprintf(`{"last_seen":"2025-03-26T14:55:40.119447+01:00","actions":[{"uuid":"%s","kind":"json_post","data":"YWdlLWVuY3J5cHRpb24ub3JnL3YxCi0+IG1sa2VtNzY4eDI1NTE5IGdLTGcxQmloUEpWaUhuUVdsV2hhR1BaWHRXbjFHd0Jybkp6S2tVVUlOV3ZLU21CbFdpblF3RVVtcnVRYkFqYklZaUNUMWdiSzhSTVo3YVRtMlRwejBrOU1nQk1pQ25UTVoxbnliZ0dzRHVPSXJBeXBsUlN5eW5CRTBUV3RBZFgwOVp2V2UxSEhKTmcyR0gyOWxwQmplRGd3WkFabFdUakNPaUx6MkhmSmJGZ1lCNE8rZk01cXFpZnlHMm1GZFZiNFN5ZmNiWkxPR2ZVd01HcE5IdUhia3VkbTZoM0ZyK0xob28va21lWjZYM0FJT0RtZVdvT1orL3RzVkhWMld6UlZhUWxKZlZYT0pnNURibEMra25CejR3RHRFQjFNM0VLV0hKZ0dZT25VQ1BVaVZHTGdweUUyNzUwNWRmazZxdU5pODVuQzUxd3pUcGZBeC8wMVc5WmFNdUpLc3p0TURRR1lFbGxieTFjWnJZcWw3anR5WE83MHM3YlQ1czNTRE5KVGdLaUduckFOdVlvYUc0R0NEeHY4OTJwRGs4d0Q3eVBvTkYxamVlYVJTL1lvOTJRTkNKR1F6WkRyWkJQUWFWbG10QzN0WkJBcEYwZzllaXMxKzMzUmtpUUQzM3phblplOVYrb002TzM2c09wNlRZL0wwL3BZd2VPYzBlVmZCQTdoZG14dHQvZUlHNllqZG1pK2pNRmdVUDdBaTUydWhVSWRGeXl0VFBET0dWNVJGSGhQZUpYcUFaVVFqSGQ3dGdUQ3ZFZE5HMFlVZTJkZkkzai9ib0RoTGZNRmpBVHV5YXYxaHRTaU9jSFh0QzM5Z1V2cGRGb2RlMnpHN1ZKTjZyUlpjN1c1N1R2cWhqeDRlZFdNQ1JsUzRRcWJsV3R6TXlqc1JNYjM0VFNUVWdkeXp3SFRqcWNMSnRqbHBNeWZ0UXFrTzU5Q05WVlNsdG1qNHg3SERiSHY5WGxKeVh3Z0VMMmxGU3B1V1owZlpNTVFpL09UOGVMNmxTMmlWQ0N4QVhBaDY0a3p3MXRKUm9RekJHS29wd3ptNzd6MkVpamp0dDVpS1owYzJmL0xUekFuYzZyc3BQRzdCNWpyVmhia1NkcVo2R1hRaU9HcVppMjFsK08vdVMrZVFyYXNZMzlCSmpkbUNFQ0lnaFZVNVNMamFwWnd2VEV4RW1IVmFHZDFZUVhNR3NkbkgrSDNSdHU2cExKM3VKYjJXZnZtNnBMeTBrbzJmaXNCNGNINnY2dXllR1k2RzNJQzBhSFA5RnZJak0xLytOaEZHeW0yRjRLSkgzVW5HNDUybGh2UktwT0RibldQT3FFQStFdlRNSkNRTG1MaDhCTUt6OWRxRDVTS3lKa1YvcTFHOEIrSUNEZGNDTllEZGY1KzlKNUZmV0NpKzFaVkExeXY2NEdhZmtibGFLVFZnUVlvZGxUR0N5NzNzVXB6VHdEMDl1MTZNdGlxQlV6c3ZxQ0Y5bSs4QWpPQ21Bdk83WXNKZkVhZDhjYWtHTWR1b0t0RVpSSEtrQ3VZeGh3NWViN0YwYnhISllZWXp5SlFOVldReGpGM0NNeU5CYjFLU2xqa0NLbFJoVTl0OUJUWWtJZjlOZzFCOWtib2I0WkprTU4zVTFGdWVHR0pwUjFaS3o0VnBjTTVmOEplV1ROVi8rYmRIQ0pmNXhKTHk1Q25ueDM5WVdwSy92c0dtYnh2dFBvM1hsM3RiT2JqR01jWlRPeTduY2V0WnBEVEhCMUNEdm1YREszOFI0RVRuTXJQNmZEdElGLzQ1dWZuMTN6SDB5Z2MxYVg4SzZsKzJZdUZZU2hZb3l1V0N0cVI5eS9wTzc0UU1VbHYrSW9jUys1eURZV2JjNnd3bitnQ0F5SVNhZmI5WnVkazV1NlhuUWkwekxuMUdPa3FmSlIvMitLbzRXamZZQ21IV2p0eTJWT0QvRFVxZGh5L0M3dWRwZzk0M0JPc2hzcUxvbnFEa2NKdjFIbEJGdwpBYTlhNTRkOEY5czE0MXhRTWxwME81eGhta0wxeFVGeVBTRlJGT291Nk1nCi0tLSBTNTRGaG1JWmtTUEwzdTBRb0NiT1lRVnZON1FQOTBkSlJNdUVZaXpuRmU4Ctn8YKrToZgfLMnvYMh3szRCUyfPcs82uGT962xPvBprdsyDP0cxOyDO4lp4ZrG3Ra4RNcmCXt+ZBBHEuh7jyOsUy/xnaNUBl9cWQ/qMHJaKsbPzWfXjoWIinOaglvrtfqBcls75FRrQEotL0KvKh/Ykr4kGzq/9+Osn9eOOq9+lbR9fVsY87uHvQj9m610NYV3fpPNUClxardX19AvTfGLWfhXgjOICjgL6r5LOhVTJNS46FJ7Cg+1ytQ==","process_after":1,"comment":"","processed":1,"encryption":{"kind":"mlkem768x25519","vault_url":"http://127.0.0.1:18094/api/vault/store/%s/%s"}}]}`, actionUUID, clientUUID, actionUUID))
	require.Nil(t, err)

	f, err = os.Create(vaultFile)
	defer os.Remove(vaultFile)
	require.Nil(t, err)
	defer f.Close()
	_, err = f.WriteString(fmt.Sprintf(`{"%s":{"last_seen":"2025-03-26T14:55:40.119447+01:00","secrets":{"%s":{"key":"YWdlLWVuY3J5cHRpb24ub3JnL3YxCi0+IG1sa2VtNzY4eDI1NTE5IGc2TlVvaDIzZE9VUHZEWWdiMUN1c1VuWHBJREZFaERYNVJHekwzTklyTkJCMkV6RE0zYVFrRFNkNlMrc3JaMVRSN3k3dk91V21FN0dZckVQcGpHMUg5M2dPWThBeUdpcW9aUHArbUZBVENyWnc1V3ArQnA3UVZvM3NqNzVsNE1ueVBZMDR3VG1xNkdVdm8zKy80RVFpRFhueUtjdmloMXE0MVBrSkV0ZUhJTEdkUDY0OFVVY3AvaFBLSTNkK25XMXBrMGJ0YlF3Y0pWVjROTE1SR3JzMmU5NDlYQk5LcUg0QVo2RCtuckhQMkUxS3BIdUxJMURNL2NBLzc5M2JCOG10V2xTc2xFSGswVmxpSG5yTGNQRFg1T3h3VGg5ZnlwSlZ0bXlrbTZ2SFZ4RUNtWXhFTGozVEpveFpaVEZkd2JURE9WQ0dNQ1pibFE0OEVHSnZMVlZhdkxGVDFmMmgwT0RGdEtXR0h4TUgrb1BXK290VTdQVlRUVFB0dFVseGtyYjFYVHBoZi9LNkZlbC9SeDA2VnduQTl3V3lrSVVVUmJiRVRGeklmVXNBbHNCSXBiVDBzd3dpTWhXN1ZPSjJxYzZCWW9Rc25rVHg2QU1lUlpPRDFBSDBkSEg4ZmdKODNaZ0o0M2Z3M3AzZVZ5OStPeDBxU0xmYnZveUd6V1R1WDV2WXdRMCtoMDZHVWNyTG9WbURheTF0R2tsTW04V252RVdWaldHTXk3SW9HdFprWkFpMHcweWRyejI3U3lYbHNseVBpeHB4d1NYbXF2R3N4M0JyMEhCMjQ3YXpIbVhTaHdWckgxVlNSeUYvdlcwZ0FlV0dnUldMZ283eEZUa1VOcS9YT0VJekxkWGxxSFRBYTdPVmU3L1h5Z3hzZmNIWFFwRnlpbGV4RklkZktCZlRmV3dKckJHL29pd3hjT3ZrblBTdnl4VFlXOUVaalhDNk95dzZEWHpGRVArZ1lXWnBnQXNGV2VybUQwWExRZGQvM2Yra3VmdDI2MDV4MnFIK2RqaUh1VDE0K2tZZkJQMzBLQnY2SHhqblVOMmgybDk3TlpNbE5VL1FUNjNzOC85eGt0QzV5UzA0c3RvMzE2R2RCd1ZlU2VNNm5YK0Q3eGM5R1lrUzZ3QnVMaUcwUDlBR0dhZ09PWlp4ZmlzT1A5WEVuajUzUVoyYkNEZlpHOEFSdHhxK1VYV28vUjB0SHRBWVNWOVNvYkt6SGRHZEdwc21obndBaUY4Y0tBWStVYVZqYk1uTGZ1aUY4QTFoYjlEbW1aSjUydnhBNmdYNU16dkFsUW9RWmdJZGdkTEs2czBDQ2Vrb0E0S2xVRUhxSWV6RzZBNUFiKzNjT01jTitTTmwvZkJWTkRwcXIzeFB2ZUkrdGs1TnJneWFQRWdTUVNFUnRSY3RTWWhtY2JwazU0cDR2VzZCZGE5KzY5aGhLM3E2OGdLQmlFWXZSY3ladDZRMHhzRVB6VmlZQW9OaER2YlY3a3l4YkdoTUxWRDIwc1djYkZvemhYSThSeHloVlZtN2YwenFEZTdCbnZvTmlZaFZ5Rkp4UjA3L3pnSXhWQW4yeStBNEF0Nkp1eXhsSjJTNks5SlRPN25LajE4MXpJR1RwY1ROM1htL3VzdGpJVUNoQ1dFMDlMYTI5TW53L25uTGx6L0hiSTI5Mm82NXhiNzhPN2tOU08vOUg1c1ZpMThhTm1HTGYxSHczRDMwRDZGcDU3bWhSV1czdmhsRm9hcXhOMzZBMWF5Qm5Ib2FUU1ZZSGRZanpXcWVFK3N5eS81Wi82TDlrZXNtbEl2cG1wWjYyWjRzOXlIT0tRMkV1aEdMcUFKWmQ4UEE1NTVXb25UN3A2SFVqZ3FlT1ZDSXFxaFBEWjVQTHM1TEo0ZFZ6TW8zSzBtTHBqQWxhM0tCVmw1Z1BIR1FXVGhwaXI4TlRXM1pVV1FGT0lkOTFCWWxaQ1pqNFA1U0hQN2ptWGNCbkFuYWhPM003bzdOZwpNaTBMaGZ2TXZtN0o3d3pFZE9na3hOSDJZTGd3WmcwVE4ySDhCa0RFTitZCi0tLSBjbG9tMXpZUEduZTRTL0dyKzhVcDU1VDRwNWJOVjdvUnJvQ1phUHFJaWxRCrV1aYw0JYJhRDFR92RC/1ZwWxoLi0Syrsp2GxjX9v9I0+2Iyy9GGe9sVcU8xONPRdgSx8GlCSO7X0C/S8Ffl5tehN2nrNyT1a8LhP8zlpFH409IfZyWURAggryYk7b/V/Y5TYqIi592dRY+h+8=","process_after":1,"encryption":{"kind":"mlkem768x25519"}}}}}`, clientUUID, actionUUID))
	require.Nil(t, err)

	f, err = os.Create(configFile)
	defer os.Remove(configFile)
	require.Nil(t, err)
	defer f.Close()
	_, err = f.WriteString(fmt.Sprintf(`
    components:
      - dmh
      - vault
    auth:
      enabled: false
    action:
      process_unit: second
    state:
      file: %s
    remote_vault:
      url: http://127.0.0.1:18094
      client_uuid: %s
    vault:
      key: AGE-SECRET-KEY-PQ-190A4FX5QWG7EZ8RNHL3VHC4V3KEYEEAUDHAZ5G63E27QMPCECCYSTSVX9M
      file: %s
    `, stateFile, clientUUID, vaultFile))
	require.Nil(t, err)

	err = os.Setenv("DMH_CONFIG_FILE", configFile)
	require.Nil(t, err)
	defer os.Unsetenv("DMH_CONFIG_FILE")

	oldHTTPPort := api.HTTPPort
	api.HTTPPort = 18094
	defer func() { api.HTTPPort = oldHTTPPort }()

	oldGetActionsInterval, oldGetActionsIntervalUnit := getActionsInterval, getActionsIntervalUnit
	getActionsInterval = 1
	getActionsIntervalUnit = time.Second
	defer func() { getActionsInterval, getActionsIntervalUnit = oldGetActionsInterval, oldGetActionsIntervalUnit }()

	oldMetricInitialize := metricInitialize
	metricInitialize = func(opts *metric.Options) *metric.PromCollector {
		opts.Registry = prometheus.NewRegistry()
		return metric.Initialize(opts)
	}
	defer func() { metricInitialize = oldMetricInitialize }()

	logBuf := &syncBuffer{}
	log.SetOutput(logBuf)
	defer log.SetOutput(os.Stderr)

	var actionRuns atomic.Int32
	s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.RequestURI() == "/test" {
			actionRuns.Add(1)
		}
		w.WriteHeader(http.StatusOK)
	}))
	l, err := net.Listen("tcp", "127.0.0.1:9090")
	require.Nil(t, err)
	s.Listener = l
	s.Start()
	defer s.Close()

	go main()
	time.Sleep(3 * time.Second)

	resp, err := http.Get(fmt.Sprintf("http://127.0.0.1:18094/api/action/store/%s", actionUUID))
	require.Nil(t, err)
	defer resp.Body.Close()
	require.Equal(t, http.StatusOK, resp.StatusCode)
	var action state.EncryptedAction
	err = json.NewDecoder(resp.Body).Decode(&action)
	require.Nil(t, err)
	require.Equal(t, 2, action.Processed)

	resp, err = http.Get(fmt.Sprintf("http://127.0.0.1:18094/api/vault/store/%s/%s", clientUUID, actionUUID))
	require.Nil(t, err)
	defer resp.Body.Close()
	require.Equal(t, http.StatusNotFound, resp.StatusCode)

	require.Equal(t, int32(0), actionRuns.Load())
}
