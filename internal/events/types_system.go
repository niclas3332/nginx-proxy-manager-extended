package events

// SystemResourceHigh is raised when the memory or the data disk of the instance stayed at 90 % or more for 5 minutes.
// Key = memory or disk; resolved below 85 %.
const SystemResourceHigh = "system.resource_high"

func init() {
	Register(Type{
		ID: SystemResourceHigh, Name: "Resource use high", Severity: Warning,
		Description: "The memory use or the data disk of this instance stayed at 90 % or more for 5 minutes. Resolved when the use is below 85 % again.",
		Fields:      []string{"resource", "percent"},
	})
}
