package config_test

import (
	"bytes"
	"testing"

	"github.com/pelletier/go-toml/v2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/sosheskaz/swys/internal/config"
)

func TestEdit(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, before, key string
		value             any
		after             string
	}{
		{"new file", "", "net.connect.wait", "5s", "[net.connect]\n# Wait.\nwait = \"5s\"\n"},
		{
			"append section", "[http]\nfollow = false",
			"net.connect.wait", "1s", "[http]\nfollow = false\n\n[net.connect]\n# Wait.\nwait = \"1s\"",
		},
		{
			"quoted header", "['net'.\"connect\"]  # settings\r\n  'wait'  = '3s' # mine\r\n",
			"net.connect.wait", "0", "['net'.\"connect\"]  # settings\r\n  'wait'  = '0' # mine\r\n",
		},
		{"unchanged spelling", "http.max-redirects = 0x0a", "http.max-redirects", 10, "http.max-redirects = 0x0a"},
		{
			"dotted sibling", "net.connect.duplex=true\n\n[dns]\n",
			"net.connect.wait", "5s", "net.connect.duplex=true\n# Wait.\nnet.connect.wait = \"5s\"\n\n[dns]\n",
		},
		{
			"dotted in table", "[net]\n   connect.wait = \"5s\"\r\n",
			"net.connect.duplex", false, "[net]\n   connect.wait = \"5s\"\r\n   # Wait.\n   connect.duplex = false\n",
		},
		{
			"preserve adjacent notes", "[http]\r\n\tfollow=false\r\n\r\n# DNS\r\n[dns]\r\n",
			"http.timeout", "0", "[http]\r\n\tfollow=false\r\n\t# Wait.\r\n\ttimeout = \"0\"\r\n\r\n# DNS\r\n[dns]\r\n",
		},
		{"empty table", "[http] # request\n# DNS\n[dns]", "http.follow", true, "[http] # request\n# Wait.\nfollow = true\n# DNS\n[dns]"},
		{
			"expand inline", "http = { follow = true } # http\n",
			"http.timeout", "30s", "http = {\n    follow = true,\n    # Wait.\n    timeout = \"30s\",\n} # http\n",
		},
		{
			"inline nested", "net={connect={duplex=true, wait='1s'}, listen={}}",
			"net.connect.wait", "3s", "net={connect={duplex=true, wait='3s'}, listen={}}",
		},
		{
			"multiline inline", "net={\n  connect={\n    duplex=false  # mine\n  },\n}\n",
			"net.connect.wait", "3s", "net={\n  connect={\n    duplex=false,  # mine\n    # Wait.\n    wait = \"3s\",\n  },\n}\n",
		},
		{
			"trailing comma", "http={\n\tfollow = true, # comma,\n}",
			"http.timeout", "1s", "http={\n\tfollow = true, # comma,\n\t# Wait.\n\ttimeout = \"1s\",\n}",
		},
		{"delete first", "http = { follow = true, timeout = '1s' }", "http.follow", nil, "http = { timeout = '1s' }"},
		{"delete last", "http = { follow = true, timeout = '1s' }", "http.timeout", nil, "http = { follow = true }"},
		{"delete sole dotted", "http.timeout = '1s'\n", "http.timeout", nil, ""},
		{
			"delete documented", "http = {\n    follow = true,\n    # Wait.\n    timeout = \"30s\",\n}\n",
			"http.timeout", nil, "http = {\n    follow = true,\n}\n",
		},
		{"keep edited comment", "[http]\n# Wait. Edited\ntimeout='1s'\n", "http.timeout", nil, "[http]\n# Wait. Edited\n"},
		{"keep trailing note", "[http]\nfollow=false # Wait.\ntimeout='1s'\n", "http.timeout", nil, "[http]\nfollow=false # Wait.\n"},
		{"escape DEL", "net.connect.alpn = 'h2'", "net.connect.alpn", "test\x7f", "net.connect.alpn = \"test\\u007f\""},
		{"absent", "# untouched", "http.timeout", nil, "# untouched"},
		{"embedded escapes", "http.method = 'GET'\n", "http.method", "abc'\n[name]", "http.method = \"abc'\\n[name]\"\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			data := []byte(tc.before)
			got, err := config.Edit(data, tc.key, tc.value, "Wait.")
			require.NoError(t, err)
			assert.Equal(t, tc.before, string(data))
			assert.Equal(t, tc.after, string(got))
			repeated, err := config.Edit(got, tc.key, tc.value, "Updated description.")
			require.NoError(t, err)
			assert.Equal(t, got, repeated)
		})
	}
}

func TestEditRoundTripWithoutFinalNewline(t *testing.T) {
	t.Parallel()
	before := []byte("[http]\r\n  follow = false")
	const description = "Timeout.\nZero disables it."
	edited, err := config.Edit(before, "http.timeout", "30s", description)
	require.NoError(t, err)
	assert.Equal(t, "[http]\r\n  follow = false\r\n  # Timeout.\r\n  # Zero disables it.\r\n  timeout = \"30s\"", string(edited))
	changed, err := config.Edit(edited, "http.timeout", "5s", "Another description.")
	require.NoError(t, err)
	assert.Equal(t, bytes.Replace(edited, []byte("30s"), []byte("5s"), 1), changed)
	restored, err := config.Edit(changed, "http.timeout", nil, description)
	require.NoError(t, err)
	assert.Equal(t, before, restored)
}

func TestEditRejectsInvalidUTF8(t *testing.T) {
	t.Parallel()
	got, err := config.Edit(nil, "net.connect.alpn", "test\xff", "ALPN protocols.")
	require.ErrorContains(t, err, "UTF-8")
	assert.Nil(t, got)
}

func TestEditRejectsUnsafeChange(t *testing.T) {
	t.Parallel()
	for _, data := range []string{"http = 1", "[broken", "[http.timeout]\nvalue = 1", "http.timeout = [1,2]"} {
		result, err := config.Edit([]byte(data), "http.timeout", "1s", "Wait.")
		require.Error(t, err, data)
		assert.Nil(t, result)
	}
}

func FuzzEdit(f *testing.F) {
	for _, data := range []string{"", "http = {follow=true}", "[http]\ntimeout = '2m'\n", "http.timeout = '1s' # old\n", "http={\n# comment,\n}", "[broken"} {
		f.Add([]byte(data), "20s")
	}
	f.Fuzz(func(t *testing.T, data []byte, value string) {
		original := bytes.Clone(data)
		got, err := config.Edit(data, "http.timeout", value, "Timeout.")
		require.Equal(t, original, data)
		if err != nil {
			require.Nil(t, got)
			return
		}
		var decoded map[string]any
		require.NoError(t, toml.Unmarshal(got, &decoded))
		table, ok := decoded["http"].(map[string]any)
		require.True(t, ok)
		assert.Equal(t, value, table["timeout"])
		same, err := config.Edit(got, "http.timeout", value, "Timeout.")
		require.NoError(t, err)
		assert.Equal(t, got, same)
		removed, err := config.Edit(got, "http.timeout", nil, "Timeout.")
		require.NoError(t, err)
		var absent map[string]any
		require.NoError(t, toml.Unmarshal(removed, &absent))
		if rest, exists := absent["http"].(map[string]any); exists {
			assert.NotContains(t, rest, "timeout")
		}
	})
}
