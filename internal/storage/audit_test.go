package storage

import (
	"database/sql"
	"math"
	"net"
	"path/filepath"
	"testing"
	"time"

	"github.com/darkace1998/FlowLens/internal/model"
)

func openTestStore(t *testing.T) *SQLiteStore {
	t.Helper()
	s, err := NewSQLiteStore(filepath.Join(t.TempDir(), "flows.db"), time.Hour, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

// One hostile record must not fail its batch or break later queries.
func TestSQLiteStore_ExtremeValues(t *testing.T) {
	s := openTestStore(t)
	now := time.Now()
	huge := makeTestFlow("10.0.0.1", "10.0.0.2", 1, 2, now)
	huge.Bytes, huge.Packets = math.MaxUint64, math.MaxUint64
	huge.SysInitTime = time.UnixMilli(1 << 60)
	farFuture := makeTestFlow("10.0.0.3", "10.0.0.4", 1, 2, time.UnixMilli(1<<60))

	if err := s.Insert([]model.Flow{huge, huge, farFuture}); err != nil {
		t.Fatalf("Insert: %v", err)
	}
	flows, err := s.Recent(time.Minute, 0)
	if err != nil || len(flows) != 3 {
		t.Fatalf("Recent: %d flows, err=%v", len(flows), err)
	}
	rows, err := s.QueryReport(now.Add(-time.Minute), now.Add(time.Minute), "app_proto", "bytes")
	if err != nil || len(rows) != 1 {
		t.Fatalf("QueryReport: %d rows, err=%v", len(rows), err)
	}
	if rows[0].TotalBytes < math.MaxInt64 {
		t.Errorf("TotalBytes = %d, want at least MaxInt64", rows[0].TotalBytes)
	}
	if _, err := s.QueryTimeSeries(now.Add(-time.Minute), now.Add(time.Minute), 60); err != nil {
		t.Errorf("QueryTimeSeries: %v", err)
	}
}

func TestSQLiteStore_OptionalFieldsRoundTrip(t *testing.T) {
	s := openTestStore(t)
	unset := makeTestFlow("10.0.0.1", "10.0.0.2", 1, 2, time.Now().Add(-time.Second))
	unset.SrcMAC, unset.DstMAC = nil, nil
	set := unset
	set.Timestamp = time.Now()
	set.Gateway, set.NatSrcAddr = net.IPv4(192, 0, 2, 1), net.ParseIP("2001:db8::1")
	set.SrcMAC = net.HardwareAddr{1, 2, 3, 4, 5, 6}
	set.SysInitTime = time.Unix(1_700_000_000, 0)
	if err := s.Insert([]model.Flow{unset, set}); err != nil {
		t.Fatal(err)
	}
	flows, err := s.Recent(time.Minute, 0)
	if err != nil || len(flows) != 2 {
		t.Fatalf("Recent: %d flows, err=%v", len(flows), err)
	}
	if f := flows[1]; f.Gateway != nil || f.NatSrcAddr != nil || f.NatDstAddr != nil || f.SrcMAC != nil || !f.SysInitTime.IsZero() {
		t.Errorf("unset optional fields came back as %v %v %v %v %v", f.Gateway, f.NatSrcAddr, f.NatDstAddr, f.SrcMAC, f.SysInitTime)
	}
	if f := flows[0]; !f.Gateway.Equal(set.Gateway) || !f.NatSrcAddr.Equal(set.NatSrcAddr) ||
		f.SrcMAC.String() != set.SrcMAC.String() || !f.SysInitTime.Equal(set.SysInitTime) {
		t.Errorf("optional fields did not round-trip: %+v", f)
	}
}

// Databases created by the first release gain the newer columns on open.
func TestSQLiteStore_MigratesOldSchema(t *testing.T) {
	path := filepath.Join(t.TempDir(), "old.db")
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = db.Exec(`CREATE TABLE flows (id INTEGER PRIMARY KEY AUTOINCREMENT,
		timestamp DATETIME NOT NULL, src_addr TEXT NOT NULL, dst_addr TEXT NOT NULL,
		src_port INTEGER NOT NULL, dst_port INTEGER NOT NULL, protocol INTEGER NOT NULL,
		bytes INTEGER NOT NULL, packets INTEGER NOT NULL, tcp_flags INTEGER NOT NULL,
		tos INTEGER NOT NULL, input_iface INTEGER NOT NULL, output_iface INTEGER NOT NULL,
		src_as INTEGER NOT NULL, dst_as INTEGER NOT NULL, duration_ns INTEGER NOT NULL,
		exporter_ip TEXT NOT NULL)`); err != nil {
		t.Fatal(err)
	}
	if _, err = db.Exec("INSERT INTO flows VALUES (1, ?, '10.0.0.1', '10.0.0.2', 1, 2, 6, 100, 1, 0, 0, 0, 0, 0, 0, 0, '10.0.0.3')",
		time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	if err = db.Close(); err != nil {
		t.Fatal(err)
	}

	for i := 0; i < 2; i++ { // the second open must be a no-op
		s, err := NewSQLiteStore(path, time.Hour, time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		flows, err := s.Recent(time.Minute, 0)
		if err != nil || len(flows) != 1 || flows[0].Bytes != 100 {
			t.Errorf("open %d: flows=%v err=%v", i, flows, err)
		}
		if err := s.Close(); err != nil {
			t.Error(err)
		}
	}
}

func TestSQLiteStore_CloseTwiceAndZeroInterval(t *testing.T) {
	s, err := NewSQLiteStore(filepath.Join(t.TempDir(), "flows.db"), time.Hour, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Error(err)
	}
	if err := s.Close(); err != nil {
		t.Error(err)
	}
}
