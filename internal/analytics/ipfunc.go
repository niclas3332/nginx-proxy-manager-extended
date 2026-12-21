package analytics

import (
	"database/sql/driver"

	"modernc.org/sqlite"
)

// init registers the SQLite function npme_ip_in(stored, prefix): 1 when the stored IP text (an address or a CIDR)
// lies inside the CIDR prefix (an address in it, or a stored prefix inside it), else 0. Postgres uses inet instead.
func init() {
	sqlite.MustRegisterDeterministicScalarFunction("npme_ip_in", 2, func(_ *sqlite.FunctionContext, args []driver.Value) (driver.Value, error) {
		if ipInside(sqlText(args[0]), sqlText(args[1])) {
			return int64(1), nil
		}
		return int64(0), nil
	})
}

// sqlText is a text or blob argument as a string; anything else is "".
func sqlText(v driver.Value) string {
	switch t := v.(type) {
	case string:
		return t
	case []byte:
		return string(t)
	}
	return ""
}
