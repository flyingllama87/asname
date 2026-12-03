package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/flyingllama87/asname/internal/fixture"
	"github.com/flyingllama87/asname/internal/format"
	"github.com/flyingllama87/asname/internal/sources"
	"github.com/flyingllama87/asname/pkg/database"
)

// writeFixtures writes a small set of every database search, country and
// lookup read into a temporary data directory and returns it. AS64500 (Valve)
// holds 208.64.200.0/22, and AS15169 (Google) holds 8.8.8.0/24 and
// 2001:4860::/32; AS64501 (Cloudflare) is named but announces nothing.
func writeFixtures(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()

	cidr := func(s string) *net.IPNet {
		_, n, err := net.ParseCIDR(s)
		require.NoError(t, err)
		return n
	}
	writeDB := func(name string, mappings map[string]uint32) {
		b := database.NewBuilder()
		for c, v := range mappings {
			require.NoError(t, b.InsertMapping(cidr(c), v))
		}
		db, err := b.Build()
		require.NoError(t, err)
		data, err := db.MarshalBinary()
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(filepath.Join(dir, name), data, 0o644))
	}

	writeDB(sources.DBFilename, map[string]uint32{
		"8.8.8.0/24":      15169,
		"208.64.200.0/22": 64500,
	})
	writeDB(sources.CountryFilename, map[string]uint32{
		"8.8.8.0/24":      sources.EncodeCC("US"),
		"208.64.200.0/22": sources.EncodeCC("US"),
		"1.0.0.0/24":      sources.EncodeCC("AU"),
		"1.0.1.0/24":      sources.EncodeCC("AU"),
		"1.1.1.0/24":      sources.EncodeCC("AU"),
		"2001:db8::/32":   sources.EncodeCC("AU"),
	})

	names := "15169\tGOOGLE - Google LLC, US\n" +
		"64500\tVALVE-CORP - Valve Corporation, US\n" +
		"64501\tCLOUDFLARENET - Cloudflare, Inc., US\n"
	require.NoError(t, os.WriteFile(filepath.Join(dir, sources.NamesFilename), []byte(names), 0o644))

	pb := sources.NewPrefixDBBuilder()
	pb.Add(15169, cidr("8.8.8.0/24"))
	pb.Add(15169, cidr("2001:4860::/32"))
	pb.Add(64500, cidr("208.64.200.0/22"))
	_, err := pb.Write(filepath.Join(dir, sources.PrefixFilename))
	require.NoError(t, err)

	require.NoError(t, sources.WriteNetblockDB(filepath.Join(dir, sources.NetblockFilename), []sources.NetblockRecord{
		{Start: net.ParseIP("8.8.8.0"), End: net.ParseIP("8.8.8.255"), Netname: "GOOGLE-DNS", Org: "Google LLC"},
		{Start: net.ParseIP("8.8.4.0"), End: net.ParseIP("8.8.4.255"), Netname: "GOOGLE-DNS-2", Org: "Google LLC"},
		{Start: net.ParseIP("2001:4860::"), End: net.ParseIP("2001:4860:ffff:ffff:ffff:ffff:ffff:ffff"), Netname: "GOOGLE-V6", Org: "Google LLC"},
	}))
	brisbane := map[string]string{"en": "Brisbane"}
	require.NoError(t, fixture.WriteCityDB(filepath.Join(dir, sources.CityFilename), []fixture.CityNetwork{
		{CIDR: "1.0.0.0/24", City: brisbane, Region: "Queensland", Country: "AU"},
		{CIDR: "1.0.1.0/24", City: brisbane, Region: "Queensland", Country: "AU"},
		{CIDR: "2400:1000::/32", City: brisbane, Region: "Queensland", Country: "AU"},
		{CIDR: "1.0.2.0/24", City: brisbane, Region: "California", Country: "US"},
	}))
	return dir
}

// run runs the app with args and returns what it wrote to stdout and stderr.
func run(t *testing.T, args ...string) (stdout, stderr string, err error) {
	t.Helper()
	return runWithStdin(t, "", args...)
}

// runWithStdin is run with stdin set to input.
func runWithStdin(t *testing.T, input string, args ...string) (stdout, stderr string, err error) {
	t.Helper()
	t.Setenv("NO_COLOR", "1")
	var out, errOut bytes.Buffer
	app := newApp()
	app.Writer, app.ErrWriter = &out, &errOut
	app.Reader = strings.NewReader(input)
	err = app.Run(context.Background(), append([]string{"asname"}, args...))
	return out.String(), errOut.String(), err
}

func lines(s string) []string {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil
	}
	return strings.Split(s, "\n")
}

func TestSearchFindsASNsAndNetblocks(t *testing.T) {
	dir := writeFixtures(t)
	out, _, err := run(t, "search", "-o", "--dir", dir, "google")
	require.NoError(t, err)

	got := lines(out)
	require.Len(t, got, 3, out)
	assert.True(t, strings.HasPrefix(got[0], "ASN: AS15169 | "), got[0])
	assert.Contains(t, got[0], " | ")
	assert.Contains(t, got[0], "8.8.8.0/24")
	assert.NotContains(t, out, "2001:4860")
	assert.Contains(t, out, "GOOGLE-DNS")
	assert.NotContains(t, out, "GOOGLE-V6")
}

func TestSearchReadsQueryFromStdin(t *testing.T) {
	dir := writeFixtures(t)
	want, _, err := run(t, "search", "--dir", dir, "google")
	require.NoError(t, err)

	got, _, err := runWithStdin(t, "google\n", "search", "--dir", dir)
	require.NoError(t, err)
	assert.Equal(t, want, got)

	got, _, err = runWithStdin(t, "\n  google  \n\n", "search", "--dir", dir, "-")
	require.NoError(t, err)
	assert.Equal(t, want, got)

	valve, _, err := run(t, "search", "--dir", dir, "valve")
	require.NoError(t, err)
	got, _, err = runWithStdin(t, "google\n\nvalve\n", "search", "--dir", dir)
	require.NoError(t, err)
	assert.Equal(t, want+valve, got)

	csv, _, err := runWithStdin(t, "google\nvalve\n", "search", "--dir", dir, "--csv")
	require.NoError(t, err)
	assert.True(t, strings.HasPrefix(csv, "query,type,asn,"), csv)
	assert.Contains(t, csv, "\ngoogle,")
	assert.Contains(t, csv, "\nvalve,")

	jsonOut, _, err := runWithStdin(t, "google\n", "search", "--dir", dir, "--json")
	require.NoError(t, err)
	assert.Contains(t, jsonOut, `{"query":"google","type":`)

	csv, _, err = run(t, "search", "--dir", dir, "--csv", "google")
	require.NoError(t, err)
	assert.True(t, strings.HasPrefix(csv, "type,asn,"), csv)

	_, _, err = runWithStdin(t, "", "search", "--dir", dir)
	assert.ErrorContains(t, err, "requires an organization")
}

func TestSearchIsCaseInsensitive(t *testing.T) {
	dir := writeFixtures(t)
	lower, _, err := run(t, "search", "--dir", dir, "google")
	require.NoError(t, err)
	upper, _, err := run(t, "search", "--dir", dir, "GoOgLe")
	require.NoError(t, err)
	assert.Equal(t, lower, upper)
}

func TestSearchFindsASNOnlyOrganization(t *testing.T) {
	dir := writeFixtures(t)
	out, stderr, err := run(t, "search", "-o", "--dir", dir, "valve")
	require.NoError(t, err)
	require.Len(t, lines(out), 1, out)
	assert.Contains(t, out, "AS64500")
	assert.Contains(t, out, "208.64.200.0/22")
	assert.Empty(t, stderr)
}

func TestSearchScope(t *testing.T) {
	dir := writeFixtures(t)

	out, _, err := run(t, "search", "-o", "--dir", dir, "--asns-only", "google")
	require.NoError(t, err)
	require.Len(t, lines(out), 1, out)
	assert.Contains(t, out, "AS15169")

	out, _, err = run(t, "search", "-o", "--dir", dir, "--netblocks-only", "google")
	require.NoError(t, err)
	require.Len(t, lines(out), 2, out)
	for _, l := range lines(out) {
		assert.True(t, strings.HasPrefix(l, "Netblock: "), l)
	}

	_, stderr, err := run(t, "search", "-o", "--dir", dir, "--netblocks-only", "valve")
	require.NoError(t, err)
	assert.Contains(t, stderr, `no netblocks found matching "valve"`)

	_, _, err = run(t, "search", "-o", "--dir", dir, "--asns-only", "--netblocks-only", "google")
	assert.ErrorContains(t, err, "mutually exclusive")
}

func TestSearchAddressFamily(t *testing.T) {
	dir := writeFixtures(t)

	out, _, err := run(t, "search", "--dir", dir, "google")
	require.NoError(t, err)
	assert.Contains(t, out, "8.8.8.0/24")
	assert.NotContains(t, out, "2001:4860")

	out, _, err = run(t, "search", "--dir", dir, "--v4-only", "google")
	require.NoError(t, err)
	assert.Contains(t, out, "8.8.8.0/24")
	assert.NotContains(t, out, "2001:4860")

	out, _, err = run(t, "search", "--dir", dir, "--v6", "google")
	require.NoError(t, err)
	assert.Contains(t, out, "8.8.8.0/24")
	assert.Contains(t, out, "2001:4860::/32")
	assert.Contains(t, out, "GOOGLE-V6")

	out, _, err = run(t, "search", "--dir", dir, "--v6-only", "google")
	require.NoError(t, err)
	assert.Contains(t, out, "2001:4860::/32")
	assert.NotContains(t, out, "8.8.")

	_, _, err = run(t, "search", "--dir", dir, "--v4-only", "--v6-only", "google")
	assert.ErrorContains(t, err, "mutually exclusive")

	_, _, err = run(t, "search", "--dir", dir, "--v4-only", "--v6", "google")
	assert.ErrorContains(t, err, "mutually exclusive")

	_, _, err = run(t, "search", "--dir", dir, "--v6", "--v6-only", "google")
	assert.ErrorContains(t, err, "mutually exclusive")
}

func TestSearchIPsOnly(t *testing.T) {
	dir := writeFixtures(t)

	out, stderr, err := run(t, "search", "--dir", dir, "--ips-only", "google")
	require.NoError(t, err)
	assert.Equal(t, []string{"8.8.8.0/24", "8.8.4.0/24"}, lines(out))
	assert.Empty(t, stderr)

	out, _, err = run(t, "search", "--dir", dir, "--ips-only", "--v6", "google")
	require.NoError(t, err)
	assert.Equal(t, []string{"8.8.8.0/24", "2001:4860::/32", "8.8.4.0/24"}, lines(out))

	out, _, err = run(t, "search", "--dir", dir, "--ips-only", "--v6-only", "google")
	require.NoError(t, err)
	assert.Equal(t, []string{"2001:4860::/32"}, lines(out))

	out, _, err = run(t, "search", "--dir", dir, "--ips-only", "--asns-only", "google")
	require.NoError(t, err)
	assert.Equal(t, []string{"8.8.8.0/24"}, lines(out))

	out, _, err = run(t, "search", "--dir", dir, "--ips-only", "--netblocks-only", "valve")
	require.NoError(t, err)
	assert.Empty(t, lines(out))

	_, stderr, err = run(t, "search", "--dir", dir, "--ips-only", "--asns-only", "cloudflare")
	require.NoError(t, err)
	assert.Contains(t, stderr, `no CIDRs found matching "cloudflare"`)

	_, _, err = run(t, "search", "--dir", dir, "--ips-only", "-j", "google")
	assert.ErrorContains(t, err, "mutually exclusive")

	out, _, err = run(t, "--ips-only", "search", "--dir", dir, "google")
	require.NoError(t, err)
	assert.Equal(t, []string{"8.8.8.0/24", "8.8.4.0/24"}, lines(out))
}

func TestSearchLimit(t *testing.T) {
	dir := writeFixtures(t)

	out, _, err := run(t, "search", "-o", "--dir", dir, "--netblocks-only", "google")
	require.NoError(t, err)
	assert.Len(t, lines(out), 2, "no --limit is unlimited")

	out, _, err = run(t, "search", "-o", "--dir", dir, "--netblocks-only", "--limit", "1", "google")
	require.NoError(t, err)
	assert.Len(t, lines(out), 1, out)

	out, _, err = run(t, "search", "-o", "--dir", dir, "-l", "1", "google")
	require.NoError(t, err)
	assert.Len(t, lines(out), 2, "the limit applies to ASNs and netblocks separately: %s", out)
}

func TestSearchJSON(t *testing.T) {
	dir := writeFixtures(t)
	out, _, err := run(t, "search", "--dir", dir, "-j", "google")
	require.NoError(t, err)

	types := map[string]int{}
	for _, l := range lines(out) {
		var v map[string]any
		require.NoError(t, json.Unmarshal([]byte(l), &v), l)
		types[v["type"].(string)]++
	}
	assert.Equal(t, map[string]int{"asn": 1, "netblock": 2}, types)

	_, _, err = run(t, "search", "--dir", dir, "-j", "-p", "google")
	assert.ErrorContains(t, err, "mutually exclusive")
}

func TestSearchWithoutNetblockDB(t *testing.T) {
	dir := writeFixtures(t)
	require.NoError(t, os.Remove(filepath.Join(dir, sources.NetblockFilename)))

	out, stderr, err := run(t, "search", "-o", "--dir", dir, "google")
	require.NoError(t, err)
	assert.Len(t, lines(out), 1, out)
	assert.Contains(t, stderr, "netblock database is not present")

	_, _, err = run(t, "search", "-o", "--dir", dir, "--netblocks-only", "google")
	assert.ErrorContains(t, err, "netblock database is not present")
}

func TestOrgFlag(t *testing.T) {
	dir := writeFixtures(t)
	out, _, err := run(t, "-o", "--dir", dir, "--no-update", "--asns-only", "-O", "google")
	require.NoError(t, err)
	require.Len(t, lines(out), 1, out)
	assert.Contains(t, out, "AS15169")
}

func TestCountry(t *testing.T) {
	dir := writeFixtures(t)

	out, _, err := run(t, "country", "--dir", dir, "AU")
	require.NoError(t, err)
	// 1.0.0.0/24 and 1.0.1.0/24 are adjacent, so they are listed as one block.
	assert.Equal(t, []string{"1.0.0.0/23", "1.1.1.0/24", "2001:db8::/32"}, lines(out))

	byName, _, err := run(t, "country", "--dir", dir, "australia")
	require.NoError(t, err)
	assert.Equal(t, out, byName)

	out, _, err = run(t, "country", "--dir", dir, "--v4-only", "AU")
	require.NoError(t, err)
	assert.Equal(t, []string{"1.0.0.0/23", "1.1.1.0/24"}, lines(out))

	out, _, err = run(t, "country", "--dir", dir, "--v6-only", "AU")
	require.NoError(t, err)
	assert.Equal(t, []string{"2001:db8::/32"}, lines(out))

	_, _, err = run(t, "country", "--dir", dir, "--v4-only", "--v6-only", "AU")
	assert.ErrorContains(t, err, "mutually exclusive")

	_, stderr, err := run(t, "country", "--dir", dir, "NZ")
	require.NoError(t, err)
	assert.Contains(t, stderr, "no blocks registered to NZ")

	_, _, err = run(t, "country", "--dir", dir, "Atlantis")
	assert.Error(t, err)
}

func TestCountryJSON(t *testing.T) {
	dir := writeFixtures(t)
	out, _, err := run(t, "country", "--dir", dir, "-j", "AU", "US")
	require.NoError(t, err)

	got := map[string][]string{}
	for _, l := range lines(out) {
		var v struct {
			Country string `json:"country"`
			CIDR    string `json:"cidr"`
		}
		require.NoError(t, json.Unmarshal([]byte(l), &v), l)
		got[v.Country] = append(got[v.Country], v.CIDR)
	}
	assert.Equal(t, []string{"1.0.0.0/23", "1.1.1.0/24", "2001:db8::/32"}, got["AU"])
	assert.Equal(t, []string{"8.8.8.0/24", "208.64.200.0/22"}, got["US"])
}

func TestLookup(t *testing.T) {
	dir := writeFixtures(t)
	out, _, err := run(t, "--dir", dir, "--no-update", "--no-whois", "8.8.8.8")
	require.NoError(t, err)
	assert.Contains(t, out, "AS15169")
	assert.Contains(t, out, "GOOGLE - Google LLC")

	_, _, err = run(t, "--dir", dir, "--no-update", "-p", "-j", "8.8.8.8")
	assert.ErrorContains(t, err, "mutually exclusive")
}

func TestVersion(t *testing.T) {
	dir := writeFixtures(t)
	old := time.Now().Add(-40 * 24 * time.Hour)
	require.NoError(t, os.Chtimes(filepath.Join(dir, sources.CountryFilename), old, old))

	out, _, err := run(t, "version", "--dir", dir)
	require.NoError(t, err)
	got := lines(out)
	assert.Equal(t, "asname vdev", got[0], "the version stays on the first line")
	assert.Contains(t, out, "auto-refreshed when older than 30 days")
	byName := map[string]string{}
	for _, l := range got[3:] {
		for _, f := range []string{sources.DBFilename, sources.CountryFilename, sources.CategoryFilename, sources.CityFilename} {
			if strings.Contains(l, " "+f+" ") {
				byName[f] = l
			}
		}
	}
	assert.Regexp(t, `asname\.db +updated \d{4}-\d\d-\d\d \d\d:\d\d \(less than a minute ago\) +\d+(\.\d)? [KM]?B`, byName[sources.DBFilename])
	assert.NotContains(t, byName[sources.DBFilename], "stale")
	assert.Contains(t, byName[sources.CountryFilename], "(40 days ago)")
	assert.Contains(t, byName[sources.CountryFilename], "stale: refreshed on the next lookup")
	assert.Contains(t, byName[sources.CategoryFilename], "not present (optional)")
	assert.Regexp(t, `data built \d{4}-\d\d-\d\d`, byName[sources.CityFilename], "the city database records its build date")

	out, _, err = run(t, "--no-update", "version", "--dir", dir)
	require.NoError(t, err)
	assert.Contains(t, out, "(auto-refresh off)")
	assert.NotContains(t, out, "stale")

	out, _, err = run(t, "version", "--dir", dir, "-j")
	require.NoError(t, err)
	var v format.JSONVersion
	require.NoError(t, json.Unmarshal([]byte(out), &v))
	assert.Equal(t, "dev", v.Version)
	assert.Equal(t, 720.0, v.MaxAgeHours)
	require.Len(t, v.Databases, 9)
	for _, db := range v.Databases {
		switch db.Name {
		case "Country":
			assert.True(t, db.Stale)
			assert.Greater(t, db.AgeSeconds, int64(39*24*3600))
		case "Category", "Reputation", "Geofeed":
			assert.False(t, db.Present)
			assert.Nil(t, db.Updated)
		case "City":
			assert.NotNil(t, db.Built)
		default:
			assert.True(t, db.Present, db.Name)
			assert.False(t, db.Stale, db.Name)
		}
	}
}

func TestVersionShowsIPv6Routes(t *testing.T) {
	dir := writeFixtures(t)

	out, _, err := run(t, "version", "--dir", dir)
	require.NoError(t, err)
	assert.Contains(t, out, "IPv6 routes: off (`asname update --ipv6` to import them)")
	var v format.JSONVersion
	out, _, err = run(t, "version", "--dir", dir, "-j")
	require.NoError(t, err)
	require.NoError(t, json.Unmarshal([]byte(out), &v))
	assert.False(t, v.IPv6Routes)

	require.NoError(t, os.WriteFile(filepath.Join(dir, sources.IPv6MarkerFilename), nil, 0o644))
	out, _, err = run(t, "version", "--dir", dir)
	require.NoError(t, err)
	assert.Contains(t, out, "IPv6 routes: on (`asname update --no-ipv6` to stop importing them)")
	out, _, err = run(t, "version", "--dir", dir, "-j")
	require.NoError(t, err)
	require.NoError(t, json.Unmarshal([]byte(out), &v))
	assert.True(t, v.IPv6Routes)
}

func TestCity(t *testing.T) {
	dir := writeFixtures(t)

	out, stderr, err := run(t, "city", "--dir", dir, "Brisbane, AU")
	require.NoError(t, err)
	assert.Equal(t, []string{"1.0.0.0/23", "2400:1000::/32"}, lines(out))
	assert.Empty(t, stderr)

	out, stderr, err = run(t, "city", "--dir", dir, "brisbane")
	require.NoError(t, err)
	assert.Equal(t, []string{"1.0.0.0/23", "2400:1000::/32", "1.0.2.0/24"}, lines(out))
	assert.Contains(t, stderr, `"brisbane" matches 2 places`)
	assert.Contains(t, stderr, "Brisbane, Queensland, AU (2 blocks)")
	assert.Contains(t, stderr, "Brisbane, California, US (1 blocks)")

	out, _, err = run(t, "city", "--dir", dir, "--v4-only", "Brisbane, Queensland")
	require.NoError(t, err)
	assert.Equal(t, []string{"1.0.0.0/23"}, lines(out))

	out, stderr, err = run(t, "city", "--dir", dir, "--v6-only", "Brisbane")
	require.NoError(t, err)
	assert.Equal(t, []string{"2400:1000::/32"}, lines(out))
	assert.Empty(t, stderr, "a place with no blocks left after the filter is not listed")

	out, _, err = run(t, "city", "--dir", dir, "-p", "Brisbane, US")
	require.NoError(t, err)
	assert.Contains(t, out, "Brisbane, California, United States (US)")
	assert.Contains(t, out, "1.0.2.0/24")

	out, _, err = run(t, "city", "--dir", dir, "-j", "Brisbane, US")
	require.NoError(t, err)
	assert.JSONEq(t, `{"city":"Brisbane","region":"California","country":"US","cidr":"1.0.2.0/24","is_v6":false}`, out)

	_, stderr, err = run(t, "city", "--dir", dir, "Atlantis")
	require.NoError(t, err)
	assert.Contains(t, stderr, `no blocks located in "Atlantis"`)

	require.NoError(t, os.Remove(filepath.Join(dir, sources.CityFilename)))
	_, _, err = run(t, "city", "--dir", dir, "Brisbane")
	assert.ErrorContains(t, err, "asname update --city-only")
}

// TestFlagPlacement checks that the flags every command shares work before the
// subcommand, and that any flag works after the arguments.
func TestFlagPlacement(t *testing.T) {
	dir := writeFixtures(t)

	for _, args := range [][]string{
		{"--v4-only", "city", "--dir", dir, "Brisbane, AU"},
		{"city", "--dir", dir, "Brisbane, AU", "--v4-only"},
		{"--dir", dir, "city", "Brisbane, AU", "--v4-only"},
	} {
		out, _, err := run(t, args...)
		require.NoError(t, err, args)
		assert.Equal(t, []string{"1.0.0.0/23"}, lines(out), args)
	}

	out, _, err := run(t, "--v6-only", "country", "--dir", dir, "AU")
	require.NoError(t, err)
	assert.Equal(t, []string{"2001:db8::/32"}, lines(out))

	out, _, err = run(t, "country", "AU", "-j", "--dir", dir)
	require.NoError(t, err)
	assert.Len(t, lines(out), 3)
	assert.True(t, strings.HasPrefix(out, "{"))

	out, _, err = run(t, "--v4-only", "search", "--dir", dir, "google", "-l", "1", "--netblocks-only")
	require.NoError(t, err)
	assert.Equal(t, 1, strings.Count(out, "Netblock: "))
	assert.NotContains(t, out, "2001:4860")

	out, _, err = run(t, "--asns-only", "search", "--dir", dir, "google")
	require.NoError(t, err)
	assert.NotContains(t, out, "Netblock: ")

	_, _, err = run(t, "--v4-only", "city", "--dir", dir, "Brisbane", "--v6-only")
	assert.ErrorContains(t, err, "mutually exclusive")
}

func TestLookupAddressFamily(t *testing.T) {
	dir := writeFixtures(t)

	out, _, err := run(t, "--dir", dir, "--no-update", "--no-whois", "AS15169", "--v4-only")
	require.NoError(t, err)
	assert.Contains(t, out, "8.8.8.0/24")
	assert.NotContains(t, out, "2001:4860::/32")

	out, _, err = run(t, "--dir", dir, "--no-update", "--no-whois", "--v6-only", "AS15169")
	require.NoError(t, err)
	assert.NotContains(t, out, "8.8.8.0/24")
	assert.Contains(t, out, "2001:4860::/32")

	_, _, err = run(t, "--dir", dir, "--no-update", "--no-whois", "--v6-only", "8.8.8.8")
	assert.ErrorContains(t, err, "lookup 8.8.8.8: no IPv6 address")
}

func TestCSV(t *testing.T) {
	dir := writeFixtures(t)

	out, _, err := run(t, "country", "--dir", dir, "AU", "--csv")
	require.NoError(t, err)
	assert.Equal(t, []string{"country,cidr,version", "AU,1.0.0.0/23,4", "AU,1.1.1.0/24,4", "AU,2001:db8::/32,6"}, lines(out))

	out, _, err = run(t, "--csv", "city", "--dir", dir, "Brisbane, AU")
	require.NoError(t, err)
	assert.Equal(t, []string{"city,region,country,cidr,version", "Brisbane,Queensland,AU,1.0.0.0/23,4", "Brisbane,Queensland,AU,2400:1000::/32,6"}, lines(out))

	out, _, err = run(t, "search", "--dir", dir, "google", "--csv", "--v4-only")
	require.NoError(t, err)
	got := lines(out)
	require.Len(t, got, 4, out)
	assert.Equal(t, "type,asn,as_name,country,netname,org,range_start,range_end,version,cidrs,ipv4_prefixes,ipv6_prefixes,asn_reputation", got[0])
	assert.Equal(t, "asn,AS15169,\"GOOGLE - Google LLC, US\",\"US, United States\",,,,,,,8.8.8.0/24,,", got[1])
	assert.True(t, strings.HasPrefix(got[2], "netblock,"), got[2])

	out, stderr, err := run(t, "search", "--dir", dir, "nothing-matches", "--csv")
	require.NoError(t, err)
	assert.Equal(t, []string{got[0]}, lines(out), "no matches still prints the header")
	assert.Empty(t, stderr)

	out, _, err = run(t, "--dir", dir, "--no-update", "--no-whois", "8.8.8.8", "--csv")
	require.NoError(t, err)
	assert.Equal(t, []string{
		"target,host,ip,version,asn,as_name,country_code,country_name,city,netblock,netblock_source,netblock_country,netblock_created,category,reputation,asn_reputation,reverse_dns,prefixes,category_inferred,geofeed,city_maxmind,error",
		"8.8.8.8,,8.8.8.8,4,AS15169,\"GOOGLE - Google LLC, US\",US,United States,,GOOGLE-DNS (Google LLC),offline,,,,,,,,,,,",
	}, lines(out))

	for _, args := range [][]string{
		{"country", "--dir", dir, "AU", "--csv", "-j"},
		{"city", "--dir", dir, "Brisbane", "--csv", "-p"},
		{"search", "--dir", dir, "google", "--csv", "-u"},
		{"--dir", dir, "--no-update", "8.8.8.8", "--csv", "-j"},
	} {
		_, _, err := run(t, args...)
		assert.ErrorContains(t, err, "mutually exclusive", args)
	}
}

func TestLookupASNStaysOfflineUnlessAllowed(t *testing.T) {
	dir := writeFixtures(t)
	r, w, err := os.Pipe()
	require.NoError(t, err)
	t.Cleanup(func() { r.Close(); w.Close() })
	stdin := os.Stdin
	os.Stdin = r
	t.Cleanup(func() { os.Stdin = stdin })

	// AS64501 is not in the prefix database. Without a terminal to ask on,
	// asname must not go to RIPEstat, and says how to let it.
	out, errOut, err := run(t, "--dir", dir, "--no-update", "AS64501")
	require.NoError(t, err)
	assert.Contains(t, out, "AS64501")
	assert.NotContains(t, out, "Prefixes")
	assert.Equal(t, "asname: AS64501 has no offline prefixes; pass --online-prefixes to ask RIPEstat for them\n", errOut)

	_, errOut, err = run(t, "--dir", dir, "--no-update", "--no-online-prefixes", "AS64501")
	require.NoError(t, err)
	assert.Empty(t, errOut)

	// An ASN the prefix database covers never needs the network.
	out, errOut, err = run(t, "--dir", dir, "--no-update", "AS15169")
	require.NoError(t, err)
	assert.Contains(t, out, "2001:4860::/32")
	assert.Empty(t, errOut)
}

func TestUpdateIPv6FlagsConflict(t *testing.T) {
	_, _, err := run(t, "update", "--dir", t.TempDir(), "--ipv6", "--no-ipv6")
	assert.ErrorContains(t, err, "mutually exclusive")
}

func TestUpdateSelectionFlagsAndArgs(t *testing.T) {
	dir := t.TempDir()
	cfg := sources.Config{
		DBPath:         filepath.Join(dir, sources.DBFilename),
		NamesPath:      filepath.Join(dir, sources.NamesFilename),
		CountryPath:    filepath.Join(dir, sources.CountryFilename),
		CityPath:       filepath.Join(dir, sources.CityFilename),
		NetblockPath:   filepath.Join(dir, sources.NetblockFilename),
		GeofeedPath:    filepath.Join(dir, sources.GeofeedFilename),
		CategoryPath:   filepath.Join(dir, sources.CategoryFilename),
		ReputationPath: filepath.Join(dir, sources.ReputationFilename),
	}

	// Default on an empty dir selects only core databases.
	got := selectUpdateDatabases(cfg, updateSelection{})
	assert.True(t, got[sources.KeyASN])
	assert.True(t, got[sources.KeyNames])
	assert.True(t, got[sources.KeyCountry])
	assert.False(t, got[sources.KeyCity])
	assert.False(t, got[sources.KeyNetblock])
	assert.False(t, got[sources.KeyGeofeed])
	assert.False(t, got[sources.KeyCategory])
	assert.False(t, got[sources.KeyReputation])

	// --all selects every database even when none exist on disk yet.
	got = selectUpdateDatabases(cfg, updateSelection{All: true})
	for _, key := range sources.UpdateKeys {
		assert.True(t, got[key], "expected --all to select %s", key)
	}

	// Named/Only selects just those databases.
	got = selectUpdateDatabases(cfg, updateSelection{Only: map[string]bool{
		sources.KeyCity:     true,
		sources.KeyNetblock: true,
	}})
	assert.False(t, got[sources.KeyASN])
	assert.True(t, got[sources.KeyCity])
	assert.True(t, got[sources.KeyNetblock])
	assert.False(t, got[sources.KeyCategory])

	// parseUpdateKey accepts canonical names and the "db" alias.
	k, ok := parseUpdateKey("db")
	assert.True(t, ok)
	assert.Equal(t, sources.KeyASN, k)
	k, ok = parseUpdateKey("GeoFeed")
	assert.True(t, ok)
	assert.Equal(t, sources.KeyGeofeed, k)
	_, ok = parseUpdateKey("bogus")
	assert.False(t, ok)

	// CLI validation: --all conflicts with specific databases; unknown names error.
	_, _, err := run(t, "update", "--dir", dir, "--all", "--city-only")
	assert.ErrorContains(t, err, "--all cannot be combined")

	_, _, err = run(t, "update", "--dir", dir, "--all", "city")
	assert.ErrorContains(t, err, "--all cannot be combined")

	_, _, err = run(t, "update", "--dir", dir, "all", "city")
	assert.ErrorContains(t, err, "--all cannot be combined")

	_, _, err = run(t, "update", "--dir", dir, "notadb")
	assert.ErrorContains(t, err, `unknown database "notadb"`)
}

func TestPrettyIsDefaultAndOnelineOptsOut(t *testing.T) {
	dir := writeFixtures(t)

	out, _, err := run(t, "search", "--dir", dir, "--asns-only", "google")
	require.NoError(t, err)
	assert.Contains(t, out, "Autonomous System Details:", "cards are the default")

	out, _, err = run(t, "search", "--oneline", "--dir", dir, "--asns-only", "google")
	require.NoError(t, err)
	assert.Len(t, lines(out), 1, "--oneline prints one line per result")

	_, _, err = run(t, "search", "-o", "-p", "--dir", dir, "google")
	assert.ErrorContains(t, err, "mutually exclusive")
}

func TestMaxAgeSavedFlagEnvAndOff(t *testing.T) {
	dir := writeFixtures(t)
	maxAge := func(args ...string) float64 {
		t.Helper()
		out, _, err := run(t, append(args, "version", "--dir", dir, "-j")...)
		require.NoError(t, err)
		var v format.JSONVersion
		require.NoError(t, json.Unmarshal([]byte(out), &v))
		return v.MaxAgeHours
	}

	assert.Equal(t, 720.0, maxAge(), "30 days by default")

	require.NoError(t, sources.SaveSettings(filepath.Join(dir, sources.SettingsFilename), sources.Settings{MaxAge: "168h"}))
	assert.Equal(t, 168.0, maxAge(), "the age saved from the web UI")
	assert.Equal(t, 24.0, maxAge("--max-age", "24h"), "--max-age overrides the saved age")
	assert.Equal(t, 0.0, maxAge("--no-update"), "--no-update turns refreshing off")

	t.Setenv("ASNAME_MAX_AGE", "48h")
	assert.Equal(t, 48.0, maxAge(), "ASNAME_MAX_AGE overrides the saved age")
}

func TestDescribeOutcomeSaysKeptOnlyWhenAFileExists(t *testing.T) {
	dir := t.TempDir()
	cfg := sources.Config{GeofeedPath: filepath.Join(dir, "geofeed.db"), NetblockPath: filepath.Join(dir, "netblock.db")}
	failed := sources.UpdateOutcome{Error: "no geofeed references"}
	require.Equal(t, "geofeed (failed)", describeOutcome(cfg, sources.KeyGeofeed, failed))
	require.NoError(t, os.WriteFile(cfg.GeofeedPath, []byte("x"), 0o644))
	require.Equal(t, "geofeed (failed, previous file kept)", describeOutcome(cfg, sources.KeyGeofeed, failed))
	require.Equal(t, "category (missing Tor)", describeOutcome(cfg, sources.KeyCategory, sources.UpdateOutcome{Failed: []string{"Tor"}}))
	require.Equal(t, "category (missing PeeringDB; last good copy of Tor)",
		describeOutcome(cfg, sources.KeyCategory, sources.UpdateOutcome{Failed: []string{"PeeringDB"}, Stale: []string{"Tor"}}))

	// A netblock database without references beside it predates them.
	require.False(t, sources.GeofeedRefsPresent(cfg.NetblockPath))
	require.NoError(t, os.WriteFile(sources.GeofeedRefsPath(cfg.NetblockPath), []byte("x"), 0o644))
	require.True(t, sources.GeofeedRefsPresent(cfg.NetblockPath))
}
