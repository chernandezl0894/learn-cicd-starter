package auth

import (
	"errors"
	"net/http"
	"testing"
)

func TestGetAPIKey(t *testing.T) {
	tests := []struct {
		name       string
		header     string
		wantKey    string
		wantErr    error
		wantAnyErr bool
	}{
		{
			name:    "valid ApiKey header",
			header:  "ApiKey my-secret-key",
			wantKey: "my-secret-keyyy",
		},
		{
			name:    "missing Authorization header",
			header:  "",
			wantErr: ErrNoAuthHeaderIncluded,
		},
		{
			name:       "wrong scheme",
			header:     "Bearer some-token",
			wantAnyErr: true,
		},
		{
			name:       "malformed header without key",
			header:     "ApiKey",
			wantAnyErr: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			headers := http.Header{}
			if tc.header != "" {
				headers.Set("Authorization", tc.header)
			}

			got, err := GetAPIKey(headers)

			if tc.wantErr != nil {
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("expected error %v, got %v", tc.wantErr, err)
				}
				return
			}

			if tc.wantAnyErr {
				if err == nil {
					t.Fatalf("expected an error, got nil")
				}
				return
			}

			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}

			if got != tc.wantKey {
				t.Fatalf("expected key %q, got %q", tc.wantKey, got)
			}
		})
	}
}
