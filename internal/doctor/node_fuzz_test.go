package doctor

import "testing"

func FuzzParseVersion(f *testing.F) {
	f.Add("20.11", true)
	f.Add("20.x.x", false)

	f.Fuzz(func(t *testing.T, s string, partial bool) {
		if v, _, ok := parseVersion(s, partial); ok {
			_ = v.String()
		}
	})
}

func FuzzSatisfies(f *testing.F) {
	f.Add("0.0.5", "^0.0.4")
	f.Add("22.4.1", "~ 22.4")

	f.Fuzz(func(t *testing.T, installedVersion, spec string) {
		installed, _, ok := parseVersion(installedVersion, false)
		if !ok {
			// Keep testing the range against 0.0.0 when a mutation breaks the version.
			installed = release{}
		}
		satisfies(installed, spec)
	})
}
