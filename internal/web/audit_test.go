package web

import (
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/darkace1998/FlowLens/internal/capture"
	"github.com/darkace1998/FlowLens/internal/config"
	"github.com/darkace1998/FlowLens/internal/geo"
	"github.com/darkace1998/FlowLens/internal/model"
	"github.com/darkace1998/FlowLens/internal/storage"
)

// get sends a GET request through the complete middleware chain.
func get(t *testing.T, s *Server, target string) *httptest.ResponseRecorder {
	t.Helper()
	w := httptest.NewRecorder()
	s.srv.Handler.ServeHTTP(w, httptest.NewRequest(http.MethodGet, target, nil))
	return w
}

func postForm(t *testing.T, s *Server, target string, form url.Values) *httptest.ResponseRecorder {
	t.Helper()
	form.Set("csrf_token", s.csrfToken())
	r := httptest.NewRequest(http.MethodPost, target, strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := httptest.NewRecorder()
	s.srv.Handler.ServeHTTP(w, r)
	return w
}

func TestFlowFilter_Values(t *testing.T) {
	f := makeTestFlow("10.0.1.1", "2001:db8::1", 1234, 443, 58, 100, 1)
	f.InputIface, f.TCPFlags = 7, 0x12
	f.SrcMAC = net.HardwareAddr{0, 1, 2, 3, 4, 5}
	names := map[string]string{"7": "uplink"}
	for query, want := range map[string]bool{
		"protocol=ICMPv6": true, "protocol=58": true, "protocol=gre": false,
		"in_iface=UPLINK": true, "in_iface=7": true, "in_iface=if7": true, "in_iface=8": false,
		"tcp_flags=SYN,ACK": true, "tcp_flags=ack syn": true, "tcp_flags=0x12": true, "tcp_flags=SYN": false,
		"src_mac=00-01-02-03-04-05": true, "src_mac=00:01:02:03:04:06": false,
		"src_ip=10.0.1.": true, "src_ip=10.0.0.0/8": true, "dst_ip=2001:db8::/32": true, "dst_ip=2001:0db8::1": true,
	} {
		q, err := url.ParseQuery(query)
		if err != nil {
			t.Fatal(err)
		}
		ff := newFlowFilter(q, names)
		if msg := ff.errorMessage(); msg != "" {
			t.Errorf("%s: %s", query, msg)
		}
		if got := len(filterFlows([]model.Flow{f}, ff)) == 1; got != want {
			t.Errorf("%s: matched = %v, want %v", query, got, want)
		}
	}
}

func TestFlowFilter_InvalidValuesMatchNothing(t *testing.T) {
	s, rb := newTestServer(t)
	_ = rb.Insert([]model.Flow{makeTestFlow("10.0.1.1", "10.0.1.2", 1, 2, 6, 100, 1)})
	for _, query := range []string{
		"bytes_min=lots", "tcp_flags=SYN,FOO", "in_iface=nosuch", "src_ip=example.com",
		"vlan=70000", "start=yesterday", "ether_type=0xZZ", "src_mac=zz", "rtt_min=-1",
	} {
		name, _, _ := strings.Cut(query, "=")
		body := get(t, s, "/flows?"+query).Body.String()
		if !strings.Contains(body, "Invalid filter value for: "+name) || !strings.Contains(body, "(0 flows)") {
			t.Errorf("/flows?%s does not report the invalid value", query)
		}
		for _, path := range []string{"/api/flows?", "/flows/export?"} {
			if w := get(t, s, path+query); w.Code != http.StatusBadRequest {
				t.Errorf("%s%s: status %d, want 400", path, query, w.Code)
			}
		}
	}
}

// Links for paging and export used to drop most of the filters.
func TestFlows_LinksKeepAllFilters(t *testing.T) {
	s, rb := newTestServer(t)
	for range 25 {
		_ = rb.Insert([]model.Flow{makeTestFlow("10.0.1.1", "10.0.1.2", 1, 2, 6, 100, 1)})
	}
	body := get(t, s, "/flows?tos=0&src_as=65000&app_proto=a%26b%22%3E&unknown=x").Body.String()
	if !strings.Contains(body, `name="tos" value="0"`) {
		t.Error("an explicit 0 is lost in the form")
	}
	if strings.Contains(body, `b">`) || strings.Contains(body, "unknown=x") {
		t.Error("filter values must be escaped and unknown parameters dropped")
	}

	body = get(t, s, "/flows?tos=0&src_as=65000&bytes_min=1").Body.String()
	links := regexp.MustCompile(`href="(/flows(?:/export)?\?(?:page|format)=[^"]*)"`).FindAllStringSubmatch(body, -1)
	if len(links) != 5 { // CSV, JSON, pages 2 and 3, Next
		t.Errorf("found %d paging and export links, want 5", len(links))
	}
	for _, m := range links {
		u, err := url.Parse(strings.ReplaceAll(m[1], "&amp;", "&"))
		if err != nil {
			t.Fatal(err)
		}
		if q := u.Query(); q.Get("tos") != "0" || q.Get("src_as") != "65000" || q.Get("bytes_min") != "1" {
			t.Errorf("link %s lost filters", m[1])
		}
	}
}

func TestPresets_RoundTrip(t *testing.T) {
	t.Chdir(t.TempDir())
	s, _ := newTestServer(t)

	// "Save current" has to submit the filters that are in effect.
	if body := get(t, s, "/flows?vlan=0&exporter=10.0.0.1").Body.String(); !strings.Contains(body, `<input type="hidden" name="vlan" value="0" />`) ||
		!strings.Contains(body, `<input type="hidden" name="exporter" value="10.0.0.1" />`) {
		t.Error("the save form does not contain the current filters")
	}

	expect := func(w *httptest.ResponseRecorder, want string) {
		t.Helper()
		if got := w.Header().Get("Location"); w.Code != http.StatusSeeOther || got != want {
			t.Errorf("got %d %q, want redirect to %q", w.Code, got, want)
		}
	}
	save := func(name string) *httptest.ResponseRecorder {
		return postForm(t, s, "/flows/filter-preset/save", url.Values{"name": {name}, "vlan": {"0"}, "evil": {"x"}})
	}
	expect(save("a & b"), "/flows?preset=saved")
	expect(save("a & b"), "/flows?preset=duplicate")
	expect(save(strings.Repeat("x", 201)), "/flows?preset=toolong")
	expect(postForm(t, s, "/flows/filter-preset/save", url.Values{"name": {"none"}}), "/flows?preset=empty")
	expect(get(t, s, "/flows/filter-preset/load?name=a+%26+b"), "/flows?vlan=0")
	expect(get(t, s, "/flows/filter-preset/load?name=nope"), "/flows?preset=notfound")
	if body := get(t, s, "/flows?preset=saved").Body.String(); !strings.Contains(body, "Preset saved.") {
		t.Error("notice is not shown")
	}
	expect(postForm(t, s, "/flows/filter-preset/delete", url.Values{"name": {"a & b"}}), "/flows?preset=deleted")
	if files, _ := filepath.Glob("data/*"); len(files) != 1 {
		t.Errorf("leftover files: %v", files)
	}
}

func TestPresets_DamagedFileIsNotOverwritten(t *testing.T) {
	t.Chdir(t.TempDir())
	s, _ := newTestServer(t)
	if err := os.MkdirAll("data", 0750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filterPresetsFile, []byte(`[{"name":"precious"`), 0600); err != nil {
		t.Fatal(err)
	}
	w := postForm(t, s, "/flows/filter-preset/save", url.Values{"name": {"new"}, "port": {"1"}})
	if got := w.Header().Get("Location"); got != "/flows?preset=failed" {
		t.Errorf("redirected to %q", got)
	}
	if data, _ := os.ReadFile(filterPresetsFile); !strings.Contains(string(data), "precious") {
		t.Error("damaged presets file was overwritten")
	}
}

// The page's own CSP used to block Leaflet, and the markers were emitted as a
// string, so the map never worked.
func TestMap_IsUsable(t *testing.T) {
	rb := storage.NewRingBuffer(10)
	s := NewServer(config.WebConfig{}, rb, nil, "", nil, geo.New(), nil, nil)
	_ = rb.Insert([]model.Flow{makeTestFlow("8.8.8.8", "10.0.0.1", 1, 2, 6, 100, 1)})

	w := get(t, s, "/map")
	body := w.Body.String()
	if !strings.Contains(body, `[{"ip":"8.8.8.8"`) {
		t.Error("markers are not a JavaScript array")
	}
	if csp := w.Header().Get("Content-Security-Policy"); !strings.Contains(csp, "img-src 'self' data: https://tile.openstreetmap.org;") {
		t.Errorf("CSP blocks the map tiles: %s", csp)
	}
	if csp := get(t, s, "/").Header().Get("Content-Security-Policy"); strings.Contains(csp, "openstreetmap") {
		t.Errorf("tile origin is allowed on other pages: %s", csp)
	}
	for _, m := range regexp.MustCompile(`<(?:script src|link rel="stylesheet"[^>]*href)="([^"]+)"`).FindAllStringSubmatch(body, -1) {
		if code := get(t, s, m[1]).Code; code != http.StatusOK {
			t.Errorf("%s: status %d", m[1], code)
		}
	}
}

func TestSessions_TotalsMatchFilter(t *testing.T) {
	s, rb := newTestServer(t)
	_ = rb.Insert([]model.Flow{
		makeTestFlow("10.0.1.1", "10.0.2.1", 1000, 80, 6, 1024, 1),
		makeTestFlow("10.0.2.1", "10.0.1.1", 80, 1000, 6, 1024, 1),
		makeTestFlow("10.9.9.9", "10.9.9.8", 1, 2, 6, 1<<30, 1),
	})
	body := get(t, s, "/sessions?ip=10.0.1.0/24").Body.String()
	if !strings.Contains(body, `<div class="stat-value">2.0 KB</div>`) || strings.Contains(body, "10.9.9.9") {
		t.Error("totals or rows include sessions outside the filter")
	}
}

func TestAPI_OptionalFields(t *testing.T) {
	s, rb := newTestServer(t)
	tcp := makeTestFlow("10.0.1.1", "10.0.1.2", 1, 2, 6, 100, 1)
	echo := makeTestFlow("10.0.1.1", "10.0.1.2", 0, 0, 1, 100, 1) // type 0 is an echo reply
	_ = rb.Insert([]model.Flow{tcp, echo})

	var resp struct{ Flows []map[string]any }
	if err := json.Unmarshal(get(t, s, "/api/flows").Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	for _, f := range resp.Flows {
		for _, field := range []string{"nat_src_addr", "nat_dst_addr", "gateway", "sys_init_time"} {
			if v, ok := f[field]; ok {
				t.Errorf("unset %s is reported as %v", field, v)
			}
		}
		if _, ok := f["icmp_type"]; ok != (f["protocol"] == "ICMP") {
			t.Errorf("%v flow: icmp_type present = %v", f["protocol"], ok)
		}
	}
}

func TestAPISessions_SortedByBytes(t *testing.T) {
	s, rb := newTestServer(t)
	for i := range 20 {
		_ = rb.Insert([]model.Flow{makeTestFlow("10.0.1.1", "10.0.1.2", uint16(i+1), 80, 6, uint64(i), 1)})
	}
	var resp APISessionsResponse
	if err := json.Unmarshal(get(t, s, "/api/sessions").Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if !slices.IsSortedFunc(resp.Sessions, func(a, b APISession) int { return int(b.Bytes) - int(a.Bytes) }) {
		t.Error("sessions are not sorted")
	}
}

func TestReports_MetricAndValidation(t *testing.T) {
	s, _, sql := newTestServerWithSQL(t)
	big := makeTestFlow("10.0.0.1", "10.0.0.9", 1, 443, 6, 1_000_000, 1)
	small := makeTestFlow("10.0.0.2", "10.0.0.9", 1, 443, 6, 100, 500)
	if err := sql.Insert([]model.Flow{big, small}); err != nil {
		t.Fatal(err)
	}
	const layout = "2006-01-02T15:04"
	from, to := time.Now().UTC().Add(-time.Hour).Format(layout), time.Now().UTC().Add(time.Hour).Format(layout)
	query := func(start, end, metric string) string {
		return "?group_by=src_addr&start=" + start + "&end=" + end + "&metric=" + metric
	}

	for metric, first := range map[string]string{"bytes": "10.0.0.1", "packets": "10.0.0.2"} {
		var rows []struct{ Group string }
		w := get(t, s, "/reports/export"+query(from, to, metric)+"&format=json")
		if err := json.Unmarshal(w.Body.Bytes(), &rows); err != nil || len(rows) != 2 || rows[0].Group != first {
			t.Errorf("metric %s: %v %+v, want %s first", metric, err, rows, first)
		}
	}
	// The tallest trend bar fills the chart.
	if body := get(t, s, "/reports"+query(from, to, "bytes")).Body.String(); !strings.Contains(body, `class="trend-bar" style="height: 100%"`) {
		t.Error("trend bars are not scaled to the peak")
	}
	if body := get(t, s, "/reports"+query(to, from, "bytes")).Body.String(); !strings.Contains(body, "the end time is before the start time") {
		t.Error("a reversed range is accepted")
	}
	if w := get(t, s, "/reports/export"+query(to, from, "bytes")); w.Code != http.StatusBadRequest {
		t.Errorf("export of a reversed range: status %d", w.Code)
	}
	if body := get(t, s, "/reports"+query("2001-01-01T00:00", "2001-01-02T00:00", "bytes")).Body.String(); !strings.Contains(body, "No flows were recorded") {
		t.Error("an empty report shows nothing at all")
	}
}

func TestCaptureStart_OnlyConfiguredInterfaces(t *testing.T) {
	server := func(interfaces ...string) *Server {
		mgr := capture.NewManager(config.CaptureConfig{Dir: t.TempDir(), SnapLen: 65535, Interfaces: interfaces})
		return NewServer(config.WebConfig{}, storage.NewRingBuffer(1), nil, "", nil, nil, mgr, nil)
	}
	if w := postForm(t, server(), "/capture/start", url.Values{"device": {"lo"}}); w.Code != http.StatusForbidden {
		t.Errorf("no interfaces configured: status %d, want 403", w.Code)
	}
	s := server("lo")
	if w := postForm(t, s, "/capture/start", url.Values{"device": {"lo"}, "bpf": {"bogus ("}}); w.Code != http.StatusBadRequest {
		t.Errorf("invalid filter: status %d, want 400", w.Code)
	}
	if w := postForm(t, s, "/capture/stop", url.Values{"id": {"nope"}}); w.Code != http.StatusNotFound {
		t.Errorf("unknown session: status %d, want 404", w.Code)
	}
}

func TestRebaseFlows(t *testing.T) {
	now := time.Now()
	at := func(ago ...time.Duration) []model.Flow {
		flows := make([]model.Flow, 0, len(ago))
		for _, d := range ago {
			flows = append(flows, model.Flow{Timestamp: now.Add(-d)})
		}
		return flows
	}
	if flows := at(time.Minute, 2*time.Minute); rebaseFlows(flows, 10*time.Minute, now) || !flows[0].Timestamp.Equal(now.Add(-time.Minute)) {
		t.Error("a current capture must keep its timestamps")
	}
	flows := at(1000*time.Hour, 1000*time.Hour-30*time.Second)
	if !rebaseFlows(flows, 10*time.Minute, now) || !flows[1].Timestamp.Equal(now) || !flows[0].Timestamp.Equal(now.Add(-30*time.Second)) {
		t.Errorf("old capture was moved to %v and %v", flows[0].Timestamp, flows[1].Timestamp)
	}
}

func TestSessions_ImportNotice(t *testing.T) {
	s, _ := newTestServer(t)
	s.fullCfg.Storage.RingBufferCapacity = 10
	body := get(t, s, "/sessions?imported=50&shifted=1&truncated=1").Body.String()
	for _, want := range []string{"Imported 50 packets", "Only the last 10 fit", "the rest was skipped", "Timestamps were shifted"} {
		if !strings.Contains(body, want) {
			t.Errorf("notice lacks %q", want)
		}
	}
}

// A download has to outlast the server's write timeout.
func TestCaptureDownload_OutlivesWriteTimeout(t *testing.T) {
	dir := t.TempDir()
	const size = 32 << 20
	if err := os.WriteFile(filepath.Join(dir, "big.pcap"), make([]byte, size), 0600); err != nil {
		t.Fatal(err)
	}
	mgr := capture.NewManager(config.CaptureConfig{Dir: dir, SnapLen: 65535})
	s := NewServer(config.WebConfig{}, storage.NewRingBuffer(1), nil, "", nil, nil, mgr, nil)

	srv := httptest.NewUnstartedServer(s.srv.Handler)
	srv.Config.WriteTimeout = 200 * time.Millisecond
	srv.Start()
	defer srv.Close()

	resp, err := http.Get(srv.URL + "/capture/download?file=big.pcap")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	time.Sleep(400 * time.Millisecond) // a slow client
	n, err := io.Copy(io.Discard, resp.Body)
	if err != nil || n != size {
		t.Errorf("received %d of %d bytes: %v", n, size, err)
	}
}

func TestFormatIfSpeed(t *testing.T) {
	for speed, want := range map[uint64]string{
		0: "—", 64_000: "64 Kbps", 100_000_000: "100 Mbps", 2_500_000_000: "2.5 Gbps", 10_000_000_000: "10 Gbps",
	} {
		if got := formatIfSpeed(speed); got != want {
			t.Errorf("formatIfSpeed(%d) = %q, want %q", speed, got, want)
		}
	}
}

func TestTimesAreShownInUTC(t *testing.T) {
	tm := time.Date(2026, 1, 2, 1, 0, 0, 0, time.FixedZone("X", 2*3600))
	if got := formatTime(tm); got != "2026-01-01 23:00:00" {
		t.Errorf("formatTime = %q", got)
	}
}
