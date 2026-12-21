package events

// SegmentAlert is raised when the alert of a saved analytics filter (segment) holds: the request count or a status
// share of the last window_minutes is above or below its threshold. Key = the segment ID; resolved after one
// evaluation (every 5 minutes) in which the condition does not hold. A fleet segment names the instances it could not
// count in the field skipped.
const SegmentAlert = "analytics.segment_alert"

func init() {
	Register(Type{
		ID: SegmentAlert, Name: "Saved filter alert", Severity: Warning,
		Description: "The request count or a status share (2xx, 4xx, 403, 404, 5xx) of a saved analytics filter crossed its threshold. Resolved when it is back on the other side for one evaluation (every 5 minutes).",
		Fields:      []string{"segment", "metric", "value", "threshold", "skipped"},
	})
}
