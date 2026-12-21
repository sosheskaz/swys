package config_test

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/sosheskaz/swys/internal/config"
)

func TestConfigFields(t *testing.T) {
	t.Parallel()
	cfg, err := config.Decode([]byte(`
network.timeout = "later"
[http]
max-redirects = 0
follow = false
[hash]
"sha256" = { encoding = "" }
`))
	require.NoError(t, err)
	for _, tc := range []struct {
		key, kind, value string
		present          bool
	}{
		{"network.timeout", "string", "later", true},
		{"http.max-redirects", "int", "0", true},
		{"http.follow", "bool", "false", true},
		{"hash.sha256.encoding", "string", "", true},
		{"hash.sha512.encoding", "string", "", false},
	} {
		field, ok := config.Lookup(tc.key)
		require.True(t, ok, tc.key)
		assert.Equal(t, tc.kind, field.Kind, tc.key)
		value, present := field.Get(cfg)
		assert.Equal(t, tc.present, present, tc.key)
		assert.Equal(t, tc.value, value, tc.key)
	}
	_, ok := config.Lookup("http")
	assert.False(t, ok, "a table is not a setting")
}

func TestConfigSchemaErrors(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, document, want string
	}{
		{"unknown section", "[bad]", "bad"},
		{"unknown key", "[http]\npass = 'private'", "http.pass"},
		{"case alias", "http.timeout='1s'\nHTTP.timeout='private'", "HTTP"},
		{"quoted case alias", `http = { "\u0054imeout" = "private" }`, "Timeout"},
		{"literal dot", `"http.timeout" = "private"`, "http.timeout"},
		{"wrong leaf", "http.timeout = 30", "http.timeout"},
		{"scalar section", "http = 'private'", "http"},
		{"table leaf", "[http.timeout]", "http.timeout"},
		{"array of tables", "[[http]]", "http"},
		{"duplicate", "http.timeout='private'\nhttp.timeout='1s'", "2:"},
		{"syntax", "http.timeout='private", "1:"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			cfg, err := config.Decode([]byte(tc.document))
			require.ErrorIs(t, err, config.ErrInvalidConfig)
			assert.Nil(t, cfg)
			require.ErrorContains(t, err, tc.want)
			assert.NotContains(t, err.Error(), "private")
		})
	}
}
