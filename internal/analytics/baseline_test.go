package analytics

import (
	"context"
	"testing"
	"time"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/config"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/metrics"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store/storetest"
)

func TestHostHoursAndRequests(t *testing.T) {
	storetest.ForEachDSN(t, func(t *testing.T, driver config.DBDriver, dsn string) {
		d := openTestDB(t, driver, dsn)
		ctx := context.Background()
		w := NewWriter(d, metrics.New(), nil)
		startWriter(t, w)
		hour := time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC)
		for i, st := range []int{200, 200, 502, 404} {
			w.Enqueue(Row{Request: Request{TS: hour.Add(time.Duration(i) * time.Minute).UnixMilli(), HostID: "h1", Domain: "example.com", Method: "GET", Path: "/", Status: st}})
		}
		w.Enqueue(Row{Request: Request{TS: hour.Add(time.Hour).UnixMilli(), HostID: "h2", Domain: "example.com", Method: "GET", Path: "/", Status: 500}})
		syncWriter(t, w)
		if err := NewJobs(d, w, nil, nil, nil).Rollup(ctx); err != nil {
			t.Fatal(err)
		}
		q := NewQuery(d, func() time.Time { return hour.Add(2 * time.Hour) }, nil)
		all, err := q.HostHours(ctx, "", hour, hour.Add(2*time.Hour))
		if err != nil || len(all) != 2 || all[0] != (HostHour{"h1", hour.UnixMilli(), 4, 1}) || all[1].HostID != "h2" || all[1].Errors != 1 {
			t.Fatalf("all hosts = %+v %v", all, err)
		}
		one, err := q.HostHours(ctx, "h2", hour, hour.Add(2*time.Hour))
		if err != nil || len(one) != 1 || one[0].Hour != hour.Add(time.Hour).UnixMilli() {
			t.Fatalf("h2 = %+v %v", one, err)
		}
		n, err := q.HostRequests(ctx, "h1", hour.Add(time.Minute), hour.Add(3*time.Minute))
		if err != nil || n != 2 {
			t.Fatalf("h1 minutes 1-2 = %d %v", n, err)
		}
	})
}
