package elasticcloud

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"hash/crc32"
	"io"
	"net/http"
	"strings"

	regexp "github.com/wasilibs/go-re2"

	"github.com/trufflesecurity/trufflehog/v3/pkg/common"
	"github.com/trufflesecurity/trufflehog/v3/pkg/detectors"
	"github.com/trufflesecurity/trufflehog/v3/pkg/pb/detector_typepb"
)

type Scanner struct {
	client *http.Client
}

// Ensure the Scanner satisfies the interface at compile time.
var _ detectors.Detector = (*Scanner)(nil)

const (
	keyPrefix = "essu_"

	// trailerLength is the number of bytes appended to the inner payload before
	// the whole value is base64-encoded: 4 reserved bytes followed by a
	// big-endian CRC-32 (IEEE) of the inner payload.
	trailerLength = 8

	verifyURL = "https://api.elastic-cloud.com/api/v1/deployments"

	errCodeUnauthenticated   = "root.unauthenticated"
	errCodePermissionDenied  = "root.permission_denied"
	expirationResponseHeader = "X-Elastic-Api-Key-Expiration"
)

var (
	defaultClient = common.SaneHttpClient()
	keyPat        = regexp.MustCompile(`\b(essu_[A-Za-z0-9+/=]{92})(?:[^A-Za-z0-9+/=]|\z)`)
)

// Keywords are used for efficiently pre-filtering chunks.
// Use identifiers in the secret preferably, or the provider name.
func (s Scanner) Keywords() []string {
	return []string{"essu_"}
}

// FromData will find and optionally verify Elastic Cloud API keys in a given set of bytes.
func (s Scanner) FromData(ctx context.Context, verify bool, data []byte) (results []detectors.Result, err error) {
	dataStr := string(data)

	uniqueMatches := make(map[string]struct{})
	for _, match := range keyPat.FindAllStringSubmatch(dataStr, -1) {
		if !validKey(match[1]) {
			continue
		}
		uniqueMatches[match[1]] = struct{}{}
	}

	for match := range uniqueMatches {
		s1 := detectors.Result{
			DetectorType: detector_typepb.DetectorType_ElasticCloud,
			Raw:          []byte(match),
			SecretParts:  map[string]string{"key": match},
		}

		if verify {
			client := s.client
			if client == nil {
				client = defaultClient
			}

			isVerified, extraData, verificationErr := verifyMatch(ctx, client, match)
			s1.Verified = isVerified
			s1.ExtraData = extraData
			s1.SetVerificationError(verificationErr, match)
		}

		results = append(results, s1)
	}

	return
}

// validKey reports whether key has the structure of an Elastic Cloud API key:
//
//	essu_ + base64( base64("<id>:<secret>") + 4 reserved bytes + CRC-32(base64("<id>:<secret>")) )
//
// The CRC-32 uses the IEEE polynomial, big-endian, over the inner base64 text.
// Checking it rejects random strings that merely look like a key.
func validKey(key string) bool {
	payload, ok := strings.CutPrefix(key, keyPrefix)
	if !ok {
		return false
	}

	raw, err := base64.StdEncoding.DecodeString(payload)
	if err != nil || len(raw) <= trailerLength {
		return false
	}

	inner, trailer := raw[:len(raw)-trailerLength], raw[len(raw)-trailerLength:]
	if crc32.ChecksumIEEE(inner) != binary.BigEndian.Uint32(trailer[4:]) {
		return false
	}

	// The inner payload is itself base64 of "<id>:<secret>".
	idAndSecret, err := base64.StdEncoding.DecodeString(string(inner))
	if err != nil {
		return false
	}
	id, secret, found := bytes.Cut(idAndSecret, []byte(":"))
	return found && len(id) > 0 && len(secret) > 0
}

type apiErrors struct {
	Errors []struct {
		Code string `json:"code"`
	} `json:"errors"`
}

func (e apiErrors) hasCode(code string) bool {
	for _, apiErr := range e.Errors {
		if apiErr.Code == code {
			return true
		}
	}
	return false
}

// verifyMatch calls the read-only "List Deployments" endpoint of the Elastic
// Cloud API. Authentication is checked before authorization, so:
//   - 200: the key is valid and may list deployments.
//   - root.permission_denied: the key is valid but lacks permission for this
//     resource (for example it is limited to project-level access), so it is
//     still a live credential.
//   - root.unauthenticated: the key is invalid, revoked or expired.
//
// Anything else is treated as indeterminate.
func verifyMatch(ctx context.Context, client *http.Client, token string) (bool, map[string]string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, verifyURL, nil)
	if err != nil {
		return false, nil, err
	}
	req.Header.Set("Authorization", "ApiKey "+token)
	req.Header.Set("Accept", "application/json")

	res, err := client.Do(req)
	if err != nil {
		return false, nil, err
	}
	defer func() {
		_, _ = io.Copy(io.Discard, res.Body)
		_ = res.Body.Close()
	}()

	if res.StatusCode == http.StatusOK {
		var extraData map[string]string
		if expiration := res.Header.Get(expirationResponseHeader); expiration != "" {
			extraData = map[string]string{"expiration": expiration}
		}
		return true, extraData, nil
	}

	if res.StatusCode != http.StatusUnauthorized && res.StatusCode != http.StatusForbidden {
		return false, nil, fmt.Errorf("unexpected HTTP response status %d", res.StatusCode)
	}

	var body apiErrors
	if err := json.NewDecoder(io.LimitReader(res.Body, 1<<20)).Decode(&body); err != nil {
		return false, nil, fmt.Errorf("decoding %d response: %w", res.StatusCode, err)
	}

	switch {
	case body.hasCode(errCodePermissionDenied):
		return true, nil, nil
	case body.hasCode(errCodeUnauthenticated):
		return false, nil, nil
	default:
		return false, nil, fmt.Errorf("unexpected %d error response", res.StatusCode)
	}
}

func (s Scanner) Type() detector_typepb.DetectorType {
	return detector_typepb.DetectorType_ElasticCloud
}

func (s Scanner) Description() string {
	return "Elastic Cloud API keys can be used to access and manage Elastic Cloud accounts and resources."
}
