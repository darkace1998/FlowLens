package geo

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoadCSV_PrecedenceAndUnknowns(t *testing.T) {
	path := filepath.Join(t.TempDir(), "geo.csv")
	csv := `"0","16777215","-","-","-","-","0","0"
"8.0.0.0","8.255.255.255","US","United States","Colorado","Denver","39.7","-104.9"
"20.0.0.0","19.0.0.0","XX","Reversed","-","-","0","0"
"1.0.0.0","1.255.255.255","AU","Australia","-","-","-33.8","151.2"
`
	if err := os.WriteFile(path, []byte(csv), 0600); err != nil {
		t.Fatal(err)
	}
	l := New()
	if err := l.LoadCSV(path); err != nil {
		t.Fatal(err)
	}
	for ip, want := range map[string]Info{
		"8.8.8.8":     {Country: "US", City: "Denver", Latitude: 39.7, Longitude: -104.9},  // file beats built-in
		"8.8.9.1":     {Country: "US", City: "Denver", Latitude: 39.7, Longitude: -104.9},  // after a nested built-in
		"1.2.3.4":     {Country: "AU", Latitude: -33.8, Longitude: 151.2},                  // "-" is not a city
		"0.0.0.9":     {},                                                                  // "-" is not a country
		"9.9.9.9":     {Country: "CH", City: "Zurich", Latitude: 47.377, Longitude: 8.541}, // built-in fallback
		"169.254.1.1": {Country: "LAN", City: "Private"},
	} {
		if got := l.Find(ip); got != want {
			t.Errorf("Find(%s) = %+v, want %+v", ip, got, want)
		}
	}
}
