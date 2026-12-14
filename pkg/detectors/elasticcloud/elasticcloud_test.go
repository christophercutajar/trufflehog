package elasticcloud

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"hash/crc32"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/stretchr/testify/require"

	"github.com/trufflesecurity/trufflehog/v3/pkg/detectors"
	"github.com/trufflesecurity/trufflehog/v3/pkg/engine/ahocorasick"
)

// buildKey assembles a key with the structure and checksum of an Elastic Cloud
// API key from a made-up id and secret. The fixtures are built at runtime so
// the source holds no key-shaped literals that secret scanners would flag.
func buildKey(id, secret string) string {
	inner := base64.StdEncoding.EncodeToString([]byte(id + ":" + secret))
	trailer := make([]byte, trailerLength)
	binary.BigEndian.PutUint32(trailer[4:], crc32.ChecksumIEEE([]byte(inner)))
	return keyPrefix + base64.StdEncoding.EncodeToString(append([]byte(inner), trailer...))
}

var (
	validKeyA = buildKey("FakeTestIdAAAAAAAAAA", "FakeTestSecretAAAAAAAA")
	validKeyB = buildKey("FakeTestIdBBBBBBBBBB", "FakeTestSecretBBBBBBBB")

	// validKeyA with one character changed: still well-formed base64 of the
	// right length, but the checksum no longer matches.
	badChecksumKey = validKeyA[:30] + "B" + validKeyA[31:]
)

func TestElasticCloud_Pattern(t *testing.T) {
	d := Scanner{}
	ahoCorasickCore := ahocorasick.NewAhoCorasickCore([]detectors.Detector{d})
	tests := []struct {
		name  string
		input string
		want  []string
	}{
		{
			name: "valid pattern",
			input: `
				[INFO] Sending request to the Elastic Cloud API
				[DEBUG] Using Key=` + validKeyA + `
				[INFO] Response received: 200 OK
			`,
			want: []string{validKeyA},
		},
		{
			name: "finds all matches",
			input: `
				[INFO] Sending request to the Elastic Cloud API
				[DEBUG] Using Key=` + validKeyA + `
				[ERROR] Response received 401 Unauthorized
				[DEBUG] Using Elastic Cloud Key=` + validKeyB + `
				[INFO] Response received: 200 OK
			`,
			want: []string{
				validKeyA,
				validKeyB,
			},
		},
		{
			name:  "invalid pattern - checksum mismatch",
			input: "EC_API_KEY=" + badChecksumKey,
			want:  []string{},
		},
		{
			name:  "invalid pattern - right length and alphabet but no valid structure",
			input: "EC_API_KEY=essu_" + strings.Repeat("A", 92),
			want:  []string{},
		},
		{
			name: "invalid pattern",
			input: `
				[INFO] Sending request to the Elastic Cloud API
				[DEBUG] Using Key=essu_a2Cy8xCLyvrAf7lZKfhQhyCr4RAID9
				[ERROR] Response received: 401 Unauthorized
			`,
			want: []string{},
		},
		{
			name: "does not match truncated prefix of overlong token",
			input: `
				[INFO] Sending request to the Elastic Cloud API
				[DEBUG] Using Key=` + validKeyA + `ABBBBBBBB
				[ERROR] Response received: 401 Unauthorized
			`,
			want: []string{},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			matchedDetectors := ahoCorasickCore.FindDetectorMatches([]byte(test.input))
			require.NotEmpty(t, matchedDetectors, "expected keywords %v to be found in the input", d.Keywords())

			results, err := d.FromData(context.Background(), false, []byte(test.input))
			require.NoError(t, err)

			require.Len(t, results, len(test.want), "mismatch in result count")

			actual := make(map[string]struct{}, len(results))
			for _, r := range results {
				if len(r.RawV2) > 0 {
					actual[string(r.RawV2)] = struct{}{}
				} else {
					actual[string(r.Raw)] = struct{}{}
				}
				require.Equal(t, map[string]string{"key": string(r.Raw)}, r.SecretParts)
			}

			expected := make(map[string]struct{}, len(test.want))
			for _, v := range test.want {
				expected[v] = struct{}{}
			}

			require.Empty(t, cmp.Diff(expected, actual), "%s diff: (-want +got)", test.name)
		})
	}
}

const (
	// A key-shaped string that satisfies the pattern; it is not a real credential.

	unauthenticatedBody  = `{"errors":[{"code":"root.unauthenticated","message":"The supplied authentication is invalid"}]}`
	permissionDeniedBody = `{"errors":[{"code":"root.permission_denied","message":"To access the resource [r:/deployments], the user must have the required authorization."}]}`
	otherErrorBody       = `{"errors":[{"code":"some.other_error","message":"something else"}]}`
)

// redirectTransport sends every request to the test server, whatever its host,
// so verification can be tested without network access.
type redirectTransport struct {
	target *url.URL
}

func (rt redirectTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	req = req.Clone(req.Context())
	req.URL.Scheme = rt.target.Scheme
	req.URL.Host = rt.target.Host
	return http.DefaultTransport.RoundTrip(req)
}

func newTestClient(t *testing.T, handler http.HandlerFunc) *http.Client {
	t.Helper()
	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)
	target, err := url.Parse(server.URL)
	require.NoError(t, err)
	return &http.Client{Transport: redirectTransport{target: target}}
}

func TestVerifyMatch(t *testing.T) {
	tests := []struct {
		name         string
		status       int
		body         string
		header       map[string]string
		wantVerified bool
		wantExtra    map[string]string
		wantErr      bool
	}{
		{name: "valid key", status: http.StatusOK, body: `{"deployments":[]}`, wantVerified: true},
		{
			name:         "valid key reports its expiration",
			status:       http.StatusOK,
			body:         `{"deployments":[]}`,
			header:       map[string]string{expirationResponseHeader: "2027-01-01T00:00:00Z"},
			wantVerified: true,
			wantExtra:    map[string]string{"expiration": "2027-01-01T00:00:00Z"},
		},
		{name: "valid key without permission", status: http.StatusForbidden, body: permissionDeniedBody, wantVerified: true},
		{name: "invalid key", status: http.StatusUnauthorized, body: unauthenticatedBody},
		{name: "unauthorized with unrecognised error code", status: http.StatusUnauthorized, body: otherErrorBody, wantErr: true},
		{name: "forbidden with unrecognised error code", status: http.StatusForbidden, body: otherErrorBody, wantErr: true},
		{name: "unauthorized with non-JSON body", status: http.StatusUnauthorized, body: "<html>denied</html>", wantErr: true},
		{name: "forbidden with empty body", status: http.StatusForbidden, wantErr: true},
		{name: "rate limited", status: http.StatusTooManyRequests, wantErr: true},
		{name: "server error", status: http.StatusInternalServerError, wantErr: true},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			var gotMethod, gotAuth string
			client := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
				gotMethod, gotAuth = r.Method, r.Header.Get("Authorization")
				for k, v := range test.header {
					w.Header().Set(k, v)
				}
				w.WriteHeader(test.status)
				_, _ = w.Write([]byte(test.body))
			})

			verified, extra, err := verifyMatch(context.Background(), client, validKeyA)

			require.Equal(t, http.MethodGet, gotMethod, "verification must be a read-only request")
			require.Equal(t, "ApiKey "+validKeyA, gotAuth)
			require.Equal(t, test.wantVerified, verified)
			require.Equal(t, test.wantExtra, extra)
			if test.wantErr {
				require.Error(t, err)
			} else {
				require.NoError(t, err)
			}
		})
	}
}

func TestVerifyMatch_Timeout(t *testing.T) {
	client := newTestClient(t, func(_ http.ResponseWriter, r *http.Request) {
		<-r.Context().Done()
	})

	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()

	verified, _, err := verifyMatch(ctx, client, validKeyA)
	require.False(t, verified)
	require.Error(t, err, "a timeout is an indeterminate result")
}

func TestFromData_Verification(t *testing.T) {
	tests := []struct {
		name         string
		status       int
		body         string
		wantVerified bool
		wantErr      bool
	}{
		{name: "verified", status: http.StatusOK, body: `{"deployments":[]}`, wantVerified: true},
		{name: "verified without permission", status: http.StatusForbidden, body: permissionDeniedBody, wantVerified: true},
		{name: "unverified", status: http.StatusUnauthorized, body: unauthenticatedBody},
		{name: "indeterminate", status: http.StatusBadGateway, wantErr: true},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			client := newTestClient(t, func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(test.status)
				_, _ = w.Write([]byte(test.body))
			})

			results, err := Scanner{client: client}.FromData(context.Background(), true, []byte("EC_API_KEY="+validKeyA))
			require.NoError(t, err)
			require.Len(t, results, 1)
			require.Equal(t, test.wantVerified, results[0].Verified)
			require.Equal(t, test.wantErr, results[0].VerificationError() != nil)
		})
	}
}

func TestFromData_NoVerificationMakesNoRequests(t *testing.T) {
	requests := 0
	client := newTestClient(t, func(w http.ResponseWriter, _ *http.Request) {
		requests++
		w.WriteHeader(http.StatusOK)
	})

	results, err := Scanner{client: client}.FromData(context.Background(), false, []byte(validKeyA))
	require.NoError(t, err)
	require.Len(t, results, 1)
	require.False(t, results[0].Verified)
	require.Zero(t, requests)
}

func TestValidKey(t *testing.T) {
	require.True(t, validKey(validKeyA))
	require.True(t, validKey(validKeyB))
	require.False(t, validKey(""))
	require.False(t, validKey(keyPrefix))
	require.False(t, validKey(badChecksumKey))
	require.False(t, validKey("essa_"+strings.TrimPrefix(validKeyA, keyPrefix)), "wrong prefix")
	require.False(t, validKey("essu_!!!notbase64!!!"))
	// Valid base64, but too short to hold a payload and a trailer.
	require.False(t, validKey("essu_AAAAAAAAAAAA"))
}
