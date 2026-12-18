package backup

import (
	"strconv"
	"time"
)

// nextRun returns when the next scheduled backup is due (Ruling 13); a time that is not after now means due now.
// lastScheduled is the time of the newest scheduled backup attempt (zero = none yet), started the process start.
// It uses the location of now. A schedule that is off gives the zero time.
func nextRun(st Settings, lastScheduled, started, now time.Time) time.Time {
	if st.Schedule != "daily" && st.Schedule != "weekly" {
		return time.Time{}
	}
	hh, _ := strconv.Atoi(st.Time[:2])
	mm, _ := strconv.Atoi(st.Time[3:])
	loc := now.Location()
	at := func(y int, m time.Month, d int) time.Time { return time.Date(y, m, d, hh, mm, 0, 0, loc) }
	y, mo, d := now.Date()
	prev, period := at(y, mo, d), 24*time.Hour
	if st.Schedule == "weekly" {
		period = 7 * 24 * time.Hour
		prev = at(y, mo, d-(int(now.Weekday())-st.Weekday+7)%7)
		if prev.After(now) {
			prev = at(prev.Year(), prev.Month(), prev.Day()-7)
		}
	} else if prev.After(now) {
		prev = at(y, mo, d-1)
	}
	next := time.Date(prev.Year(), prev.Month(), prev.Day()+int(period/(24*time.Hour)), hh, mm, 0, 0, loc)
	if lastScheduled.IsZero() {
		return next // nothing to catch up on a fresh instance
	}
	if now.Sub(lastScheduled) > period+time.Hour {
		return started.Add(5 * time.Minute) // after downtime
	}
	if lastScheduled.Before(prev) {
		return prev // the slot passed without a backup
	}
	return next
}
