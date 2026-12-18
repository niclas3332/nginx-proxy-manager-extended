package events

const BackupFailed = "backup.failed"

func init() {
	Register(Type{
		ID: BackupFailed, Name: "Backup failed", Severity: Warning,
		Description: "A scheduled or manual backup failed: The <kind> backup failed: <error>. Resolved by the next successful backup. " +
			"Stage upload: the backup was written, but its copy to the remote target failed; resolved by the next successful upload.",
		Fields: []string{"kind", "error", "stage"},
	})
}
