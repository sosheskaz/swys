package http

import (
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/spf13/cobra"

	"github.com/sosheskaz/swys/cmd/internal/cli/auth"
	"github.com/sosheskaz/swys/cmd/internal/cli/commandio"
	"github.com/sosheskaz/swys/cmd/internal/cli/encoding"
	"github.com/sosheskaz/swys/cmd/internal/cli/flagcompletion"
	"github.com/sosheskaz/swys/cmd/internal/cli/tlsconfig"
)

var httpHeaderNames = []string{
	"Accept", "Content-Type", "Accept-Encoding", "Authorization", "Cache-Control",
	"User-Agent", "Host", "Cookie", "Origin", "Referer", "Range", "If-Match",
	"If-None-Match", "If-Modified-Since", "If-Unmodified-Since",
}

var httpHeaderValues = map[string][]string{
	"accept": {
		httpMediaTypeJSON, "text/plain", "text/html", "application/xml", "application/octet-stream", "*/*",
	},
	"content-type": {
		httpMediaTypeJSON, "text/plain", "application/xml", "application/octet-stream",
		"application/x-www-form-urlencoded", "multipart/form-data",
	},
	"accept-encoding": {
		httpCodingGzip, "identity",
	},
	"authorization": {"Bearer ", "Basic "},
	"cache-control": {"no-cache", "no-store", "max-age=", "only-if-cached", "no-transform"},
}

func registerHTTPCompletions(cmd *cobra.Command, options *httpOptions) {
	mustRegisterHTTPCompletion(cmd, "http", func(_ *cobra.Command, _ []string, prefix string) ([]string, cobra.ShellCompDirective) {
		return prefixMatches(httpVersions, prefix), cobra.ShellCompDirectiveNoFileComp
	})
	mustRegisterHTTPCompletion(cmd, "select", func(_ *cobra.Command, _ []string, toComplete string) ([]string, cobra.ShellCompDirective) {
		return prefixMatches([]string{httpSelectBody, httpSelectResponse}, toComplete), cobra.ShellCompDirectiveNoFileComp
	})
	mustRegisterHTTPCompletion(cmd, httpFormatJSON, completeHTTPJSON)
	mustRegisterHTTPCompletion(cmd, "file", completeHTTPFileField)
	mustRegisterHTTPCompletion(cmd, "header", completeHTTPHeader)
	mustRegisterHTTPCompletion(cmd, "form", noFileHTTPCompletion)
	for _, name := range []string{httpDataFlagName, "resolve", tlsconfig.ServerNameFlagName, commandio.ConnectTimeoutFlagName, "timeout", "max-redirects"} {
		mustRegisterHTTPCompletion(cmd, name, noFileHTTPCompletion)
	}
	for _, name := range []string{httpInsecureFlagName, tlsconfig.InsecureNoVerifyFlagName, tlsconfig.SystemCAFlagName} {
		mustRegisterHTTPCompletion(cmd, name, func(cmd *cobra.Command, _ []string, prefix string) ([]string, cobra.ShellCompDirective) {
			var values []string
			for _, value := range []string{"true", "false"} {
				if httpTrustCompletionCompatible(cmd, name, value == "true") {
					values = append(values, value)
				}
			}
			return prefixMatches(values, prefix), cobra.ShellCompDirectiveNoFileComp
		})
	}
	mustRegisterHTTPCompletion(cmd, tlsconfig.CAFlagName, func(cmd *cobra.Command, _ []string, _ string) ([]string, cobra.ShellCompDirective) {
		if !httpTrustCompletionCompatible(cmd, tlsconfig.CAFlagName, true) {
			return nil, cobra.ShellCompDirectiveNoFileComp
		}
		return nil, cobra.ShellCompDirectiveDefault
	})
	mustRegisterHTTPCompletion(cmd, "stdin", func(cmd *cobra.Command, _ []string, toComplete string) ([]string, cobra.ShellCompDirective) {
		values := []string{httpStdinAuto, httpStdinNever, httpStdinAlways}
		if httpCompletionUsesStdin(cmd, options) {
			values = []string{httpStdinAuto, httpStdinAlways}
		} else if httpHasBodySource(cmd) {
			values = []string{httpStdinAuto, httpStdinNever}
		}
		return prefixMatches(values, toComplete), cobra.ShellCompDirectiveNoFileComp
	})
	mustRegisterHTTPCompletion(cmd, commandio.FormatFlagName, func(_ *cobra.Command, _ []string, toComplete string) ([]string, cobra.ShellCompDirective) {
		values := []string{httpFormatRaw, httpFormatJSON}
		if options.selection == httpSelectResponse {
			values = []string{httpFormatText, httpFormatPlain, httpFormatJSON}
		}
		return prefixMatchesWithDescriptions(values, commandio.StructuredFormatDescriptions, toComplete), cobra.ShellCompDirectiveNoFileComp
	})
	mustRegisterHTTPCompletion(cmd, commandio.EncodingFlagName,
		func(_ *cobra.Command, _ []string, toComplete string) ([]string, cobra.ShellCompDirective) {
			return prefixMatchesWithDescriptions(encoding.Names(), commandio.ByteEncodingDescriptions, toComplete), cobra.ShellCompDirectiveNoFileComp
		})
	mustRegisterHTTPCompletion(cmd, commandio.InputEncodingFlagName, func(_ *cobra.Command, _ []string, toComplete string) ([]string, cobra.ShellCompDirective) {
		values := encoding.Names()
		if len(options.forms) != 0 || len(options.files) != 0 {
			values = []string{httpEncodingRaw}
		}
		return prefixMatchesWithDescriptions(values, commandio.ByteEncodingDescriptions, toComplete), cobra.ShellCompDirectiveNoFileComp
	})
	cmd.ValidArgsFunction = func(*cobra.Command, []string, string) ([]string, cobra.ShellCompDirective) {
		return nil, cobra.ShellCompDirectiveNoFileComp
	}
}

func mustRegisterHTTPCompletion(cmd *cobra.Command, name string, completion cobra.CompletionFunc) {
	if err := flagcompletion.Register(cmd, name, completion); err != nil {
		panic(err)
	}
}

func noFileHTTPCompletion(*cobra.Command, []string, string) ([]string, cobra.ShellCompDirective) {
	return nil, cobra.ShellCompDirectiveNoFileComp
}

func completeHTTPMethod(_ *cobra.Command, _ []string, toComplete string) ([]string, cobra.ShellCompDirective) {
	values := []string{
		http.MethodGet, http.MethodHead, http.MethodPost, http.MethodPut, http.MethodPatch,
		http.MethodDelete, http.MethodOptions, http.MethodConnect, http.MethodTrace, "QUERY",
	}
	return prefixMatches(values, toComplete), cobra.ShellCompDirectiveNoFileComp
}

func completeHTTPJSON(cmd *cobra.Command, _ []string, toComplete string) ([]string, cobra.ShellCompDirective) {
	if !strings.HasPrefix(toComplete, "@") {
		return nil, cobra.ShellCompDirectiveNoFileComp
	}
	allow := httpJSONPathAllowed
	paths := completeHTTPPaths(toComplete[1:], allow)
	for index := range paths {
		paths[index] = "@" + paths[index]
	}
	if toComplete == "@" || toComplete == "@-" {
		paths = append([]string{"@-"}, paths...)
	}
	directive := cobra.ShellCompDirectiveNoFileComp | cobra.ShellCompDirectiveNoSpace
	if toComplete == "@-" || httpCompletionTerminalPath(toComplete[1:], allow) {
		directive = cobra.ShellCompDirectiveNoFileComp
	}
	if httpCompletionStdin(cmd) == httpStdinNever {
		paths = slices.DeleteFunc(paths, func(path string) bool { return path == "@-" })
	}
	return paths, directive
}

func httpJSONPathAllowed(info os.FileInfo) bool {
	return info != nil && info.Mode().IsRegular()
}

func completeHTTPFileField(_ *cobra.Command, _ []string, toComplete string) ([]string, cobra.ShellCompDirective) {
	name, path, ok := strings.Cut(toComplete, "=")
	if !ok || name == "" {
		return nil, cobra.ShellCompDirectiveNoFileComp
	}
	paths := completeHTTPPaths(path, func(os.FileInfo) bool { return true })
	for index := range paths {
		paths[index] = name + "=" + paths[index]
	}
	directive := cobra.ShellCompDirectiveNoFileComp | cobra.ShellCompDirectiveNoSpace
	if httpCompletionTerminalPath(path, func(os.FileInfo) bool { return true }) {
		directive = cobra.ShellCompDirectiveNoFileComp
	}
	return paths, directive
}

func httpCompletionTerminalPath(path string, allowFile func(os.FileInfo) bool) bool {
	info, err := os.Stat(path)
	return err == nil && !info.IsDir() && allowFile(info)
}

func completeHTTPPaths(prefix string, allowFile func(os.FileInfo) bool) []string {
	directory, base := filepath.Split(prefix)
	readDirectory := directory
	if readDirectory == "" {
		readDirectory = "."
	}
	entries, err := os.ReadDir(readDirectory)
	if err != nil {
		return nil
	}
	values := make([]string, 0, len(entries))
	for _, entry := range entries {
		name := entry.Name()
		if !strings.HasPrefix(name, base) {
			continue
		}
		value := directory + name
		info, statErr := os.Stat(filepath.Join(readDirectory, name))
		if statErr == nil && info.IsDir() {
			values = append(values, value+string(filepath.Separator))
		} else if allowFile(info) {
			values = append(values, value)
		}
	}
	slices.Sort(values)
	return values
}

func completeHTTPHeader(cmd *cobra.Command, _ []string, toComplete string) ([]string, cobra.ShellCompDirective) {
	name, value, hasColon := strings.Cut(toComplete, ":")
	if !hasColon {
		values := make([]string, 0, len(httpHeaderNames))
		for _, candidate := range httpHeaderNames {
			if strings.HasPrefix(strings.ToLower(candidate), strings.ToLower(name)) && !httpCompletionExcludesHeader(cmd, candidate) {
				completion := name + candidate[len(name):] + ": "
				values = append(values, cobra.CompletionWithDesc(completion, "request header"))
			}
		}
		return values, cobra.ShellCompDirectiveNoFileComp | cobra.ShellCompDirectiveNoSpace
	}

	common := httpHeaderValues[strings.ToLower(strings.TrimSpace(name))]
	if httpCompletionExcludesHeader(cmd, name) {
		common = nil
	}
	if len(common) == 0 {
		return nil, cobra.ShellCompDirectiveNoFileComp
	}
	leading := value[:len(value)-len(strings.TrimLeft(value, " \t"))]
	content := strings.TrimLeft(value, " \t")
	base := name + ":" + leading
	if strings.EqualFold(strings.TrimSpace(name), "Authorization") {
		return prefixMatchesWithBase(common, base, content), cobra.ShellCompDirectiveNoFileComp | cobra.ShellCompDirectiveNoSpace
	}
	if httpListHeader(name) {
		return completeHTTPHeaderList(base, content, common), cobra.ShellCompDirectiveNoFileComp | cobra.ShellCompDirectiveNoSpace
	}
	return prefixMatchesWithBase(common, base, content), cobra.ShellCompDirectiveNoFileComp
}

func httpListHeader(name string) bool {
	return strings.EqualFold(strings.TrimSpace(name), "Accept") ||
		strings.EqualFold(strings.TrimSpace(name), "Accept-Encoding") ||
		strings.EqualFold(strings.TrimSpace(name), "Cache-Control")
}

func completeHTTPHeaderList(base, content string, common []string) []string {
	comma := strings.LastIndex(content, ",")
	previous := ""
	current := content
	seenContent := ""
	if comma >= 0 {
		previous = content[:comma+1]
		current = strings.TrimLeft(content[comma+1:], " \t")
		seenContent = content[:comma]
	}
	seen := make(map[string]bool)
	for _, item := range strings.Split(seenContent, ",") {
		seen[httpHeaderValueKey(item)] = true
	}
	separator := ""
	if previous != "" {
		separator = " "
	}
	values := make([]string, 0, len(common))
	for _, candidate := range common {
		key := httpHeaderValueKey(candidate)
		if !seen[key] && strings.HasPrefix(strings.ToLower(candidate), strings.ToLower(current)) {
			values = append(values, base+previous+separator+candidate)
		}
	}
	return values
}

func httpHeaderValueKey(value string) string {
	value = strings.ToLower(strings.TrimSpace(value))
	if index := strings.IndexByte(value, '='); index >= 0 {
		return value[:index]
	}
	return value
}

func prefixMatches(values []string, prefix string) []string {
	return prefixMatchesWithBase(values, "", prefix)
}

func prefixMatchesWithDescriptions(values []string, descriptions map[string]string, prefix string) []string {
	return commandio.CompletionsWithDescriptions(prefixMatches(values, prefix), descriptions)
}

func prefixMatchesWithBase(values []string, base, prefix string) []string {
	matches := make([]string, 0, len(values))
	for _, value := range values {
		if strings.HasPrefix(strings.ToLower(value), strings.ToLower(prefix)) {
			completion := base + value
			if strings.HasSuffix(value, " ") {
				completion = cobra.CompletionWithDesc(completion, "type credentials after the scheme")
			}
			matches = append(matches, completion)
		}
	}
	return matches
}

func httpCompletionUsesStdin(cmd *cobra.Command, options *httpOptions) bool {
	return cmd.Flags().Changed("input") && cmd.Flag("input").Value.String() == "-" || cmd.Flags().Changed(httpFormatJSON) && options.jsonData == "@-"
}

func httpCompletionStdin(cmd *cobra.Command) string {
	return httpCompletionString(cmd, "stdin")
}

func httpCompletionHasFiles(cmd *cobra.Command) bool {
	return len(httpCompletionStringArray(cmd, "file")) != 0
}

// httpCompletionExcludesHeader hides headers that other flags generate.
func httpCompletionExcludesHeader(cmd *cobra.Command, name string) bool {
	name = strings.TrimSpace(name)
	return strings.EqualFold(name, "Content-Type") && httpCompletionHasFiles(cmd) ||
		strings.EqualFold(name, "Authorization") && httpCompletionHasCredential(cmd)
}

func httpCompletionHasCredential(cmd *cobra.Command) bool {
	_, selected := auth.Selected(cmd.Flags())
	return selected
}

func prepareHTTPCompletion(completionCmd *cobra.Command, args []string) {
	if (completionCmd.Name() != cobra.ShellCompRequestCmd && completionCmd.Name() != cobra.ShellCompNoDescRequestCmd) || len(args) == 0 {
		return
	}

	completedArgs := args[:len(args)-1]
	probeRoot := commandio.NewProbeRoot()
	probeRoot.AddCommand(NewCommand(commandio.NewLifecycle()))
	probeCommand, probeArgs, err := probeRoot.Find(completedArgs)
	if err != nil || !commandio.HasShape(probeCommand, httpRequestShape) {
		return
	}
	if err := probeCommand.ParseFlags(probeArgs); err != nil {
		return
	}
	actualCommand, _, err := completionCmd.Root().Find(completedArgs)
	if err != nil || !commandio.HasShape(actualCommand, httpRequestShape) {
		return
	}

	hide := func(names ...string) {
		for _, name := range names {
			if flag := actualCommand.Flags().Lookup(name); flag != nil {
				flag.Hidden = true
			}
		}
	}
	prepareHTTPBodyCompletion(probeCommand, hide)
	tlsconfig.SetArtifactEncodingVisibility(actualCommand, probeCommand, true)
	prepareHTTPTrustCompletion(probeCommand, hide)
	hide(auth.HiddenForCompletion(probeCommand.Flags(), httpCompletionStringArray(probeCommand, "header"))...)
}

func httpTrustCompletionCompatible(cmd *cobra.Command, name string, enabled bool) bool {
	if !enabled {
		return true
	}
	if name == httpInsecureFlagName || name == tlsconfig.InsecureNoVerifyFlagName {
		systemCA, err := cmd.Flags().GetBool(tlsconfig.SystemCAFlagName)
		return err == nil && !systemCA && httpCompletionString(cmd, tlsconfig.CAFlagName) == ""
	}
	return tlsconfig.SkipVerifyFlag(cmd.Flags()) == ""
}

func prepareHTTPTrustCompletion(cmd *cobra.Command, hide func(...string)) {
	if !httpTrustCompletionCompatible(cmd, tlsconfig.CAFlagName, true) {
		hide(tlsconfig.CAFlagName, tlsconfig.SystemCAFlagName)
	}
	if !httpTrustCompletionCompatible(cmd, httpInsecureFlagName, true) {
		hide(httpInsecureFlagName, tlsconfig.InsecureNoVerifyFlagName)
	}
}

func prepareHTTPBodyCompletion(cmd *cobra.Command, hide func(...string)) {
	stdin := httpCompletionString(cmd, "stdin")
	if stdin == httpStdinAlways && !httpCompletionProbeUsesStdin(cmd) {
		hide("input", httpDataFlagName, httpFormatJSON, "form", "file")
	}
	inputEncoding := httpCompletionString(cmd, commandio.InputEncodingFlagName)
	if inputEncoding != httpEncodingRaw {
		hide("form", "file")
	}
	headers := httpCompletionStringArray(cmd, "header")
	if slices.ContainsFunc(headers, httpCompletionIsContentType) {
		hide("file")
	}
}

func httpCompletionProbeUsesStdin(cmd *cobra.Command) bool {
	input := httpCompletionString(cmd, "input")
	jsonData := httpCompletionString(cmd, httpFormatJSON)
	return cmd.Flags().Changed("input") && input == "-" || cmd.Flags().Changed(httpFormatJSON) && jsonData == "@-"
}

func httpCompletionIsContentType(value string) bool {
	name, _, ok := strings.Cut(value, ":")
	return ok && strings.EqualFold(strings.TrimSpace(name), "Content-Type")
}

func httpCompletionString(cmd *cobra.Command, name string) string {
	value, err := cmd.Flags().GetString(name)
	if err != nil {
		return ""
	}
	return value
}

func httpCompletionStringArray(cmd *cobra.Command, name string) []string {
	values, err := cmd.Flags().GetStringArray(name)
	if err != nil {
		return nil
	}
	return values
}
