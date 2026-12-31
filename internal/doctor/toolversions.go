package doctor

import (
	"slices"
	"strings"
)

func loadToolVersions(root string) (node, python []string) {
	data, err := readConfig(root, ".tool-versions")
	if err != nil {
		return nil, nil
	}
	for _, line := range strings.Split(string(data), "\n") {
		text, _, _ := strings.Cut(line, "#")
		fields := strings.Fields(text)
		if len(fields) < 2 {
			continue
		}
		switch fields[0] {
		case "nodejs", "node":
			node = append(node, fields[1:]...)
		case "python":
			python = append(python, fields[1:]...)
		}
	}
	return node, python
}

// A line may list several versions. Only warn when all of them can be
// compared and none matches. Selectors like "system" may also resolve.
func checkToolVersions(name string, pins []string, tool Tool, add func(string, string, string, string, string)) {
	if len(pins) == 0 || tool.Path == "" {
		return
	}
	have, _, known := parseVersion(tool.Version, false)
	if name == "Python" {
		have, known = pythonRelease(tool.Version)
		known = known && tool.Evidence == "windows-file-version"
	}
	uncertain := !known
	for _, pin := range pins {
		want, n, ok := parseVersion(pin, true)
		if !ok || n == 0 {
			uncertain = true
		} else if known && slices.Equal(want[:n], have[:n]) {
			return
		}
	}
	if uncertain {
		add("TOOL_VERSIONS_UNVERIFIED", "info", "The "+name+" selection could not be verified",
			"The installed version or a .tool-versions entry could not be compared.",
			"Check how your version manager resolves the listed versions in this project.")
		return
	}
	add("TOOL_VERSIONS_MISMATCH", "warning", name+" does not match .tool-versions",
		".tool-versions lists "+shortText(strings.Join(pins, " "))+" but PATH selects "+name+" "+have.String()+".",
		"Select one of the listed versions and scan again in a fresh terminal.")
}
