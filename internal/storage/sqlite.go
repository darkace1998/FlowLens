package storage

import (
	"database/sql"
	"fmt"
	"math"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/darkace1998/FlowLens/internal/logging"
	"github.com/darkace1998/FlowLens/internal/model"

	_ "modernc.org/sqlite"
)

// SQLiteStore persists flow records in a SQLite database with WAL mode.
//
// Scalability note: SQLite is well-suited for single-node deployments with
// up to ~5–10 million flow records. Beyond that scale, write contention and
// query latency may increase significantly. For higher throughput or
// multi-node deployments, consider migrating to a purpose-built time-series
// database (e.g. InfluxDB, TimescaleDB, or ClickHouse) while keeping the
// FlowService/ReportService interfaces unchanged in the web layer.
type SQLiteStore struct {
	db            *sql.DB
	retention     time.Duration
	pruneInterval time.Duration
	stopPrune     chan struct{}
	closeOnce     sync.Once
	closeErr      error
	pruneWg       sync.WaitGroup
}

// defaultPruneInterval is used when no valid interval is configured.
const defaultPruneInterval = 15 * time.Minute

// column is one column of the flows table.
type column struct {
	name, ddl string
}

// flowColumns defines the flows table. The order matches insertArgs and
// scanFlow. Columns added after the first release must have a DEFAULT so they
// can be added to existing databases.
var flowColumns = []column{
	{"timestamp", "DATETIME NOT NULL"},
	{"src_addr", "TEXT NOT NULL"},
	{"dst_addr", "TEXT NOT NULL"},
	{"src_port", "INTEGER NOT NULL"},
	{"dst_port", "INTEGER NOT NULL"},
	{"protocol", "INTEGER NOT NULL"},
	{"bytes", "INTEGER NOT NULL"},
	{"packets", "INTEGER NOT NULL"},
	{"tcp_flags", "INTEGER NOT NULL"},
	{"tos", "INTEGER NOT NULL"},
	{"input_iface", "INTEGER NOT NULL"},
	{"output_iface", "INTEGER NOT NULL"},
	{"src_as", "INTEGER NOT NULL"},
	{"dst_as", "INTEGER NOT NULL"},
	{"duration_ns", "INTEGER NOT NULL"},
	{"exporter_ip", "TEXT NOT NULL"},
	{"app_proto", "TEXT NOT NULL DEFAULT ''"},
	{"app_category", "TEXT NOT NULL DEFAULT ''"},
	{"rtt_us", "INTEGER NOT NULL DEFAULT 0"},
	{"throughput_bps", "REAL NOT NULL DEFAULT 0"},
	{"retransmissions", "INTEGER NOT NULL DEFAULT 0"},
	{"out_of_order", "INTEGER NOT NULL DEFAULT 0"},
	{"packet_loss", "INTEGER NOT NULL DEFAULT 0"},
	{"jitter_us", "INTEGER NOT NULL DEFAULT 0"},
	{"mos", "REAL NOT NULL DEFAULT 0"},
	{"src_mac", "TEXT NOT NULL DEFAULT ''"},
	{"dst_mac", "TEXT NOT NULL DEFAULT ''"},
	{"vlan_id", "INTEGER NOT NULL DEFAULT 0"},
	{"ether_type", "INTEGER NOT NULL DEFAULT 0"},
	{"nat_src_addr", "TEXT NOT NULL DEFAULT ''"},
	{"nat_dst_addr", "TEXT NOT NULL DEFAULT ''"},
	{"nat_src_port", "INTEGER NOT NULL DEFAULT 0"},
	{"nat_dst_port", "INTEGER NOT NULL DEFAULT 0"},
	{"nat_events", "INTEGER NOT NULL DEFAULT 0"},
	{"ipv6_flow_label", "INTEGER NOT NULL DEFAULT 0"},
	{"src_mask", "INTEGER NOT NULL DEFAULT 0"},
	{"dst_mask", "INTEGER NOT NULL DEFAULT 0"},
	{"is_multicast", "INTEGER NOT NULL DEFAULT 0"},
	{"icmp_type", "INTEGER NOT NULL DEFAULT 0"},
	{"icmp_code", "INTEGER NOT NULL DEFAULT 0"},
	{"ip_total_length", "INTEGER NOT NULL DEFAULT 0"},
	{"ip_header_length", "INTEGER NOT NULL DEFAULT 0"},
	{"ttl", "INTEGER NOT NULL DEFAULT 0"},
	{"udp_length", "INTEGER NOT NULL DEFAULT 0"},
	{"igmp_type", "INTEGER NOT NULL DEFAULT 0"},
	{"gateway", "TEXT NOT NULL DEFAULT ''"},
	{"sys_init_time", "DATETIME NOT NULL DEFAULT '1970-01-01T00:00:00Z'"},
	{"tcp_ack_num", "INTEGER NOT NULL DEFAULT 0"},
	{"tcp_window_size", "INTEGER NOT NULL DEFAULT 0"},
}

// columnNames returns the comma-separated column list for SELECT and INSERT.
func columnNames() string {
	names := make([]string, len(flowColumns))
	for i, c := range flowColumns {
		names[i] = c.name
	}
	return strings.Join(names, ", ")
}

var (
	insertSQL = "INSERT INTO flows (" + columnNames() + ") VALUES (?" +
		strings.Repeat(", ?", len(flowColumns)-1) + ")"
	selectSQL = "SELECT " + columnNames() + " FROM flows"
)

// setupSQLiteSchema creates the flows table, or adds the columns an older
// database is missing.
func setupSQLiteSchema(db *sql.DB) error {
	defs := make([]string, len(flowColumns))
	for i, c := range flowColumns {
		defs[i] = c.name + " " + c.ddl
	}
	if _, err := db.Exec("CREATE TABLE IF NOT EXISTS flows (id INTEGER PRIMARY KEY AUTOINCREMENT, " +
		strings.Join(defs, ", ") + ")"); err != nil {
		return fmt.Errorf("creating flows table: %w", err)
	}

	existing, err := tableColumns(db)
	if err != nil {
		return err
	}
	for _, c := range flowColumns {
		if existing[c.name] {
			continue
		}
		if _, err := db.Exec("ALTER TABLE flows ADD COLUMN " + c.name + " " + c.ddl); err != nil {
			return fmt.Errorf("adding column %s: %w", c.name, err)
		}
		logging.Default().Info("SQLite: added column %s", c.name)
	}

	// Create index on timestamp for efficient time-range queries and pruning.
	if _, err := db.Exec("CREATE INDEX IF NOT EXISTS idx_flows_timestamp ON flows(timestamp)"); err != nil {
		return fmt.Errorf("creating timestamp index: %w", err)
	}
	return nil
}

// tableColumns returns the set of column names currently in the flows table.
func tableColumns(db *sql.DB) (map[string]bool, error) {
	rows, err := db.Query("SELECT name FROM pragma_table_info('flows')")
	if err != nil {
		return nil, fmt.Errorf("reading schema: %w", err)
	}
	defer rows.Close() // nolint:errcheck // error ignored, rows will be closed when done

	names := make(map[string]bool)
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return nil, fmt.Errorf("reading schema: %w", err)
		}
		names[name] = true
	}
	return names, rows.Err()
}

// NewSQLiteStore opens (or creates) a SQLite database at the given path,
// enables WAL mode, creates the flows table, and starts a background
// pruning goroutine based on the configured retention and prune interval.
func NewSQLiteStore(path string, retention, pruneInterval time.Duration) (*SQLiteStore, error) {
	// Create the parent directory if needed (skipped for ":memory:" and bare filenames).
	if dir := filepath.Dir(path); dir != "" && dir != "." {
		_ = os.MkdirAll(dir, 0750) // nolint:errcheck // best-effort; sql.Open reports the real error
	}

	db, err := sql.Open("sqlite", path)
	if err != nil {
		return nil, fmt.Errorf("opening sqlite: %w", err)
	}

	// One connection avoids SQLITE_BUSY errors between writers. It also has to be
	// set first because pragmas apply per connection.
	db.SetMaxOpenConns(1)

	// WAL survives crashes with synchronous=NORMAL and then only syncs at
	// checkpoints, instead of once per received datagram.
	for _, pragma := range []string{"journal_mode=WAL", "synchronous=NORMAL"} {
		if _, err := db.Exec("PRAGMA " + pragma); err != nil {
			_ = db.Close() // nolint:errcheck // error ignored in cleanup path
			return nil, fmt.Errorf("setting %s: %w", pragma, err)
		}
	}

	if err := setupSQLiteSchema(db); err != nil {
		_ = db.Close() // nolint:errcheck // error ignored in cleanup path
		return nil, err
	}

	if pruneInterval <= 0 {
		pruneInterval = defaultPruneInterval // time.NewTicker panics on zero
	}

	s := &SQLiteStore{
		db:            db,
		retention:     retention,
		pruneInterval: pruneInterval,
		stopPrune:     make(chan struct{}),
	}

	// Start background pruning.
	s.pruneWg.Add(1)
	go s.pruneLoop()

	return s, nil
}

// Insert stores one or more flow records in the database.
func (s *SQLiteStore) Insert(flows []model.Flow) error {
	if len(flows) == 0 {
		return nil
	}
	tx, err := s.db.Begin()
	if err != nil {
		return fmt.Errorf("begin tx: %w", err)
	}

	stmt, err := tx.Prepare(insertSQL)
	if err != nil {
		_ = tx.Rollback()
		return fmt.Errorf("prepare insert: %w", err)
	}
	defer stmt.Close() // nolint:errcheck // error ignored, statement will be closed when context is done

	// Reusing an argument slice over dynamic bulk inserts is faster for modernc.org/sqlite
	// and minimizes garbage collection overhead in the loop.
	args := make([]any, len(flowColumns))
	now := time.Now()
	for i := range flows {
		f := &flows[i]
		args[0] = storableTime(f.Timestamp, now)
		args[1] = model.SafeIPString(f.SrcAddr)
		args[2] = model.SafeIPString(f.DstAddr)
		args[3] = f.SrcPort
		args[4] = f.DstPort
		args[5] = f.Protocol
		args[6] = storableInt(f.Bytes)
		args[7] = storableInt(f.Packets)
		args[8] = f.TCPFlags
		args[9] = f.ToS
		args[10] = f.InputIface
		args[11] = f.OutputIface
		args[12] = f.SrcAS
		args[13] = f.DstAS
		args[14] = f.Duration.Nanoseconds()
		args[15] = model.SafeIPString(f.ExporterIP)
		args[16] = f.AppProto
		args[17] = f.AppCat
		args[18] = f.RTTMicros
		args[19] = f.ThroughputBPS
		args[20] = f.Retransmissions
		args[21] = f.OutOfOrder
		args[22] = f.PacketLoss
		args[23] = f.JitterMicros
		args[24] = f.MOS
		args[25] = f.SrcMAC.String()
		args[26] = f.DstMAC.String()
		args[27] = f.VLAN
		args[28] = f.EtherType
		// NAT fields
		args[29] = optionalIP(f.NatSrcAddr)
		args[30] = optionalIP(f.NatDstAddr)
		args[31] = f.NatSrcPort
		args[32] = f.NatDstPort
		args[33] = f.NatEvents
		// IPv6 fields
		args[34] = f.IPv6FlowLabel
		// Network addressing fields
		args[35] = f.SrcMask
		args[36] = f.DstMask
		args[37] = f.IsMulticast
		// ICMP fields
		args[38] = f.ICMPType
		args[39] = f.ICMPCode
		// IP header fields
		args[40] = f.IPTotalLength
		args[41] = f.IPHeaderLength
		args[42] = f.TTL
		// UDP fields
		args[43] = f.UDPLength
		// IGMP fields
		args[44] = f.IGMPType
		// Routing fields
		args[45] = optionalIP(f.Gateway)
		// Timing fields
		args[46] = storableTime(f.SysInitTime, time.Time{})
		// TCP details
		args[47] = f.TCPAckNum
		args[48] = f.TCPWindowSize

		if _, err := stmt.Exec(args...); err != nil {
			_ = tx.Rollback()
			return fmt.Errorf("insert flow: %w", err)
		}
	}

	return tx.Commit()
}

// storableInt clamps v to SQLite's signed 64-bit range; the driver rejects
// larger values, which would fail the whole batch.
func storableInt(v uint64) int64 {
	if v > math.MaxInt64 {
		return math.MaxInt64
	}
	return int64(v)
}

// storableTime converts t to the stored form. Years outside 0–9999 cannot be
// parsed back and would break every later query, so fallback is stored instead.
func storableTime(t, fallback time.Time) time.Time {
	t = t.UTC()
	if y := t.Year(); y < 0 || y > 9999 {
		t = fallback.UTC()
	}
	return t.Round(0) // drop the monotonic clock reading
}

// optionalIP stores an address that may be absent; nil becomes "".
func optionalIP(ip net.IP) string {
	if ip == nil {
		return ""
	}
	return ip.String()
}

// parseOptionalIP is the inverse of optionalIP. Older databases stored
// "0.0.0.0" for absent addresses.
func parseOptionalIP(s string) net.IP {
	if s == "" || s == "0.0.0.0" {
		return nil
	}
	return net.ParseIP(s)
}

// Recent returns flow records from the last duration d, most recent first.
// If limit > 0, at most limit records are returned.
func (s *SQLiteStore) Recent(d time.Duration, limit int) ([]model.Flow, error) {
	cutoff := time.Now().UTC().Add(-d)

	query := selectSQL + " WHERE timestamp >= ? ORDER BY timestamp DESC"

	var rows *sql.Rows
	var err error
	if limit > 0 {
		query += " LIMIT ?"
		rows, err = s.db.Query(query, cutoff, limit)
	} else {
		rows, err = s.db.Query(query, cutoff)
	}
	if err != nil {
		return nil, fmt.Errorf("query recent: %w", err)
	}
	defer rows.Close() // nolint:errcheck // error ignored, rows will be closed when done

	var flows []model.Flow //nolint:prealloc // row count unknown until iteration
	for rows.Next() {
		var f model.Flow
		var ts time.Time
		var srcAddr, dstAddr, exporterIP string
		var srcMAC, dstMAC string
		var durationNs int64
		// NAT fields
		var natSrcAddr, natDstAddr, gateway string
		var isMulticastBit uint8

		err := rows.Scan(
			&ts,
			&srcAddr, &dstAddr,
			&f.SrcPort, &f.DstPort, &f.Protocol,
			&f.Bytes, &f.Packets, &f.TCPFlags, &f.ToS,
			&f.InputIface, &f.OutputIface,
			&f.SrcAS, &f.DstAS,
			&durationNs,
			&exporterIP,
			&f.AppProto, &f.AppCat,
			&f.RTTMicros, &f.ThroughputBPS,
			&f.Retransmissions, &f.OutOfOrder, &f.PacketLoss,
			&f.JitterMicros, &f.MOS,
			&srcMAC, &dstMAC,
			&f.VLAN, &f.EtherType,
			// NAT fields
			&natSrcAddr, &natDstAddr,
			&f.NatSrcPort, &f.NatDstPort, &f.NatEvents,
			// IPv6 fields
			&f.IPv6FlowLabel,
			// Network addressing fields
			&f.SrcMask, &f.DstMask, &isMulticastBit,
			// ICMP fields
			&f.ICMPType, &f.ICMPCode,
			// IP header fields
			&f.IPTotalLength, &f.IPHeaderLength, &f.TTL,
			// UDP fields
			&f.UDPLength,
			// IGMP fields
			&f.IGMPType,
			// Routing fields
			&gateway,
			// Timing fields
			&f.SysInitTime,
			// TCP details
			&f.TCPAckNum, &f.TCPWindowSize,
		)
		if err != nil {
			return nil, fmt.Errorf("scan row: %w", err)
		}

		f.Timestamp = ts
		f.SrcAddr = net.ParseIP(srcAddr)
		f.DstAddr = net.ParseIP(dstAddr)
		f.ExporterIP = net.ParseIP(exporterIP)
		f.Duration = time.Duration(durationNs)
		if srcMAC != "" && srcMAC != "—" {
			f.SrcMAC, _ = net.ParseMAC(srcMAC)
		}
		if dstMAC != "" && dstMAC != "—" {
			f.DstMAC, _ = net.ParseMAC(dstMAC)
		}
		// NAT fields
		f.NatSrcAddr = parseOptionalIP(natSrcAddr)
		f.NatDstAddr = parseOptionalIP(natDstAddr)
		// Network addressing fields
		f.IsMulticast = isMulticastBit != 0
		// Routing fields
		f.Gateway = parseOptionalIP(gateway)
		if f.SysInitTime.Unix() == 0 {
			f.SysInitTime = time.Time{} // column default: unknown
		}
		flows = append(flows, f)
	}

	return flows, rows.Err()
}

// Prune deletes flow records older than the retention period.
func (s *SQLiteStore) Prune() (int64, error) {
	cutoff := time.Now().UTC().Add(-s.retention)
	result, err := s.db.Exec("DELETE FROM flows WHERE timestamp < ?", cutoff)
	if err != nil {
		return 0, fmt.Errorf("prune: %w", err)
	}
	return result.RowsAffected()
}

// pruneLoop runs periodic TTL-based cleanup until stopped.
func (s *SQLiteStore) pruneLoop() {
	defer s.pruneWg.Done()

	ticker := time.NewTicker(s.pruneInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ticker.C:
			deleted, err := s.Prune()
			if err != nil {
				logging.Default().Error("SQLite prune error: %v", err)
			} else if deleted > 0 {
				logging.Default().Info("SQLite pruned %d expired flow records", deleted)
			}
		case <-s.stopPrune:
			return
		}
	}
}

// ReportRow holds a single aggregated row from a report query.
type ReportRow struct {
	GroupKey     string
	TotalBytes   uint64
	TotalPackets uint64
	FlowCount    int64
	AvgBytes     float64
}

// TimeSeriesPoint holds one bucket of a time-series aggregation.
type TimeSeriesPoint struct {
	Bucket       string
	TotalBytes   uint64
	TotalPackets uint64
	FlowCount    int64
}

// totalToUint64 converts a TOTAL() aggregate. TOTAL is used rather than SUM
// because SUM fails the whole query on integer overflow; the result is exact up
// to 2^53 (9 PB).
func totalToUint64(v float64) uint64 {
	if v <= 0 {
		return 0
	}
	if v >= math.MaxUint64 {
		return math.MaxUint64
	}
	return uint64(v)
}

// QueryReport runs an aggregated query over historical flows in SQLite.
// groupBy must be one of: "src_addr", "dst_addr", "protocol", "app_proto",
// "app_category", "dst_port", "src_as", "dst_as".
// Results are sorted by total bytes descending, limited to 100 rows.
func (s *SQLiteStore) QueryReport(start, end time.Time, groupBy, metric string) ([]ReportRow, error) {
	// Whitelist allowed group-by columns to prevent SQL injection.
	allowed := map[string]string{
		"src_addr":     "src_addr",
		"dst_addr":     "dst_addr",
		"protocol":     "protocol",
		"app_proto":    "app_proto",
		"app_category": "app_category",
		"dst_port":     "dst_port",
		"src_as":       "src_as",
		"dst_as":       "dst_as",
	}

	safeColumn, ok := allowed[groupBy]
	if !ok {
		return nil, fmt.Errorf("invalid group-by column: %q", groupBy)
	}
	order, ok := map[string]string{
		"":        "TOTAL(bytes)",
		"bytes":   "TOTAL(bytes)",
		"packets": "TOTAL(packets)",
		"flows":   "COUNT(*)",
	}[metric]
	if !ok {
		return nil, fmt.Errorf("invalid metric: %q", metric)
	}

	query := fmt.Sprintf(
		`SELECT %s, TOTAL(bytes), TOTAL(packets), COUNT(*), AVG(bytes)
		 FROM flows WHERE timestamp >= ? AND timestamp <= ?
		 GROUP BY %s ORDER BY %s DESC LIMIT 100`,
		safeColumn, safeColumn, order,
	)

	rows, err := s.db.Query(query, start.UTC(), end.UTC())
	if err != nil {
		return nil, fmt.Errorf("report query: %w", err)
	}
	defer rows.Close() // nolint:errcheck // error ignored, rows will be closed when done

	var results []ReportRow //nolint:prealloc // row count unknown before iteration
	for rows.Next() {
		var r ReportRow
		var bytes, packets float64
		if err := rows.Scan(&r.GroupKey, &bytes, &packets, &r.FlowCount, &r.AvgBytes); err != nil {
			return nil, fmt.Errorf("scan report row: %w", err)
		}
		r.TotalBytes, r.TotalPackets = totalToUint64(bytes), totalToUint64(packets)
		results = append(results, r)
	}
	return results, rows.Err()
}

// QueryTimeSeries returns traffic aggregated into time buckets over the given range.
// bucketSec controls bucket width in seconds (e.g. 300 for 5-minute buckets).
func (s *SQLiteStore) QueryTimeSeries(start, end time.Time, bucketSec int) ([]TimeSeriesPoint, error) {
	if bucketSec < 1 {
		bucketSec = 300
	}

	// SQLite's strftime can't parse Go's nanosecond timestamps directly, so we
	// truncate to the first 19 characters (YYYY-MM-DDTHH:MM:SS) for bucketing.
	query := fmt.Sprintf(
		`SELECT datetime(
		    (CAST(strftime('%%s', substr(timestamp, 1, 19)) AS INTEGER) / %d) * %d,
		    'unixepoch') AS bucket,
		  TOTAL(bytes), TOTAL(packets), COUNT(*)
		 FROM flows WHERE timestamp >= ? AND timestamp <= ?
		 GROUP BY bucket ORDER BY bucket`, bucketSec, bucketSec,
	)

	rows, err := s.db.Query(query, start.UTC(), end.UTC())
	if err != nil {
		return nil, fmt.Errorf("timeseries query: %w", err)
	}
	defer rows.Close() // nolint:errcheck // error ignored, rows will be closed when done

	var points []TimeSeriesPoint //nolint:prealloc // row count unknown before iteration
	for rows.Next() {
		var p TimeSeriesPoint
		var bytes, packets float64
		if err := rows.Scan(&p.Bucket, &bytes, &packets, &p.FlowCount); err != nil {
			return nil, fmt.Errorf("scan timeseries: %w", err)
		}
		p.TotalBytes, p.TotalPackets = totalToUint64(bytes), totalToUint64(packets)
		points = append(points, p)
	}
	return points, rows.Err()
}

// Close stops the pruning goroutine and closes the database. It is safe to call
// more than once.
func (s *SQLiteStore) Close() error {
	s.closeOnce.Do(func() {
		close(s.stopPrune)
		s.pruneWg.Wait()
		s.closeErr = s.db.Close()
	})
	return s.closeErr
}
